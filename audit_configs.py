"""Audit Northlake Cisco IOS-style configs for anti-spoofing and management rules.

Rules
  1. Every CUSTOMER-SINGLE interface has strict uRPF (reachable-via rx).
  2. Every CUSTOMER-MULTI interface has an inbound access-group. Loose uRPF
     alone does not count, and strict uRPF is not allowed there.
  3. No telnet (or "all") in vty transport input, and no "ip http server".
  4. The vty lines have an inbound access-class.
  5. Every customer BGP neighbor has an inbound prefix-list that does not
     permit 10/8, 172.16/12, 192.168/16, or the default route 0.0.0.0/0.

Each rule only inspects its own interface / line / router bgp section. When
a section names an ACL or prefix-list, that named object is looked up too,
because IOS treats a reference to an undefined ACL or prefix-list as
"permit everything".

Usage:  python audit_configs.py [config_folder]     (default: ./configs)
Exit code 1 if any rule fails, 0 if everything passes.
"""

import ipaddress
import re
import sys
from pathlib import Path

RULES = {
    1: "CUSTOMER-SINGLE has strict uRPF",
    2: "CUSTOMER-MULTI has inbound source ACL",
    3: "No telnet / no ip http server",
    4: "vty lines have access-class",
    5: "Customer BGP neighbors have safe inbound prefix-list",
}
PRIVATE_RANGES = [ipaddress.ip_network(p) for p in
                  ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
DEFAULT_ROUTE = ipaddress.ip_network("0.0.0.0/0")

STRICT_URPF = re.compile(r"^ip verify unicast source reachable-via rx\b")
LOOSE_URPF = re.compile(r"^ip verify unicast source reachable-via any\b")
ACCESS_GROUP_IN = re.compile(r"^ip access-group (\S+) in\b")
PREFIX_LIST_LINE = re.compile(
    r"^ip prefix-list (\S+) (?:seq (\d+) )?(permit|deny) (\S+)"
    r"(?: ge (\d+))?(?: le (\d+))?\s*$")


# --------------------------------------------------------------------------
# Parsing
# --------------------------------------------------------------------------
def parse_blocks(text):
    """Split a config into (header, [child lines]) blocks.

    A header is a line that starts at column 0; its children are the indented
    lines that follow it (nested sub-sections such as address-family are
    flattened into the same list). Banners are skipped.
    """
    blocks = []
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        raw = lines[i].rstrip()
        i += 1
        if not raw.strip() or raw.strip().startswith("!"):
            continue
        if raw.startswith("banner "):
            parts = raw.split(maxsplit=2)
            if len(parts) == 3:
                delim = parts[2][:2] if parts[2].startswith("^") else parts[2][0]
                if delim not in parts[2][len(delim):]:
                    while i < len(lines) and delim not in lines[i]:
                        i += 1
                    i += 1
            continue
        if raw[0] in " \t":
            if blocks:
                blocks[-1][1].append(raw.strip())
            continue
        blocks.append((raw.strip(), []))
    return blocks


def defined_acls(blocks):
    names = set()
    for header, _ in blocks:
        m = re.match(r"^ip access-list (?:standard|extended) (\S+)", header)
        if m:
            names.add(m[1])
        m = re.match(r"^access-list (\S+) ", header)
        if m:
            names.add(m[1])
    return names


def prefix_lists(blocks):
    """Return {name: [(seq, action, network, min_len, max_len, line), ...]} sorted by seq."""
    lists, last_seq = {}, {}
    for header, _ in blocks:
        m = PREFIX_LIST_LINE.match(header)
        if not m:
            continue
        name, seq, action, prefix, ge, le = m.groups()
        net = ipaddress.ip_network(prefix)
        seq = int(seq) if seq else last_seq.get(name, 0) + 5  # IOS auto-numbers by 5
        last_seq[name] = seq
        if ge is None and le is None:
            lo = hi = net.prefixlen
        else:
            lo = int(ge) if ge else net.prefixlen
            hi = int(le) if le else net.max_prefixlen
        lists.setdefault(name, []).append((seq, action, net, lo, hi, header))
    for entries in lists.values():
        entries.sort(key=lambda e: e[0])
    return lists


def first_match(entries, route):
    """IOS prefix-list evaluation: first matching entry wins, else implicit deny."""
    for entry in entries:
        _, _, net, lo, hi, _ = entry
        if route.version == net.version and route.subnet_of(net) and lo <= route.prefixlen <= hi:
            return entry
    return None


def forbidden_permits(entries):
    """Find routes in the forbidden ranges that this prefix-list would accept.

    For every permit entry that overlaps a forbidden range, test the first and
    last route of the overlap at every prefix length the entry allows, running
    each through the whole list in order (so earlier deny lines count).
    """
    problems = []
    if (hit := first_match(entries, DEFAULT_ROUTE)) and hit[1] == "permit":
        problems.append((DEFAULT_ROUTE, DEFAULT_ROUTE, hit[5]))
    for bad in PRIVATE_RANGES:
        found = None
        for _, action, net, lo, hi, _ in entries:
            if action != "permit" or found:
                continue
            if net.subnet_of(bad):
                base = net
            elif bad.subnet_of(net):
                base = bad
            else:
                continue
            for length in range(max(lo, base.prefixlen), hi + 1):
                for addr in (base.network_address, base.broadcast_address):
                    probe = ipaddress.ip_interface(f"{addr}/{length}").network
                    hit = first_match(entries, probe)
                    if hit and hit[1] == "permit":
                        found = (bad, probe, hit[5])
                        break
                if found:
                    break
        if found:
            problems.append(found)
    return problems


# --------------------------------------------------------------------------
# Rules
# --------------------------------------------------------------------------
def audit(text):
    """Return a list of (rule_number, message) findings for one config."""
    blocks = parse_blocks(text)
    acls = defined_acls(blocks)
    plists = prefix_lists(blocks)
    findings = []

    customer_subnets = []  # (network, interface, description)

    # Rules 1 and 2: look only inside each interface block.
    for header, kids in blocks:
        if not header.startswith("interface "):
            continue
        intf = header.split(maxsplit=1)[1]
        desc = next((k[len("description "):] for k in kids if k.startswith("description ")), "")
        single = re.search(r"\bCUSTOMER-SINGLE\b", desc)
        multi = re.search(r"\bCUSTOMER-MULTI\b", desc)
        if not (single or multi):
            continue
        label = f"{intf} ({desc})"

        for k in kids:
            m = re.match(r"^ip address (\S+) (\S+)", k)
            if m:
                net = ipaddress.ip_interface(f"{m[1]}/{m[2]}").network
                customer_subnets.append((net, intf, desc))

        has_strict = any(STRICT_URPF.match(k) for k in kids)
        has_loose = any(LOOSE_URPF.match(k) for k in kids)
        acl_in = next((m[1] for k in kids if (m := ACCESS_GROUP_IN.match(k))), None)

        if single and not has_strict:
            why = "has only loose uRPF (reachable-via any)" if has_loose else "has no uRPF"
            findings.append((1, f"{label}: {why}"))

        if multi:
            if acl_in is None:
                why = "only loose uRPF, no inbound access-group" if has_loose else "no inbound access-group"
                findings.append((2, f"{label}: {why}"))
            elif acl_in not in acls:
                findings.append((2, f"{label}: access-group {acl_in} is not defined "
                                    "(IOS then permits all traffic)"))
            if has_strict:
                findings.append((2, f"{label}: strict uRPF on a multihomed interface "
                                    "(drops legitimate asymmetric traffic)"))

    # Rule 3 (http part): top-level command.
    if any(header == "ip http server" for header, _ in blocks):
        findings.append((3, "ip http server is enabled"))

    # Rules 3 and 4: look only inside each line vty block.
    vty_blocks = [(h, k) for h, k in blocks if h.startswith("line vty ")]
    if not vty_blocks:
        findings.append((4, "no line vty section found"))
    for header, kids in vty_blocks:
        transports = [k.split()[2:] for k in kids if k.startswith("transport input")]
        if not transports:
            findings.append((3, f"{header}: no transport input line "
                                "(older IOS defaults allow telnet)"))
        for protocols in transports:
            if "telnet" in protocols or "all" in protocols:
                findings.append((3, f"{header}: transport input {' '.join(protocols)}"))

        acl = next((m[1] for k in kids if (m := re.match(r"^access-class (\S+) in\b", k))), None)
        if acl is None:
            findings.append((4, f"{header}: no access-class ... in"))
        elif acl not in acls:
            findings.append((4, f"{header}: access-class {acl} is not defined "
                                "(IOS then permits all)"))

    # Rule 5: look only inside router bgp, then at the prefix-list it names.
    for header, kids in blocks:
        if not header.startswith("router bgp "):
            continue
        neighbors = {}
        for k in kids:
            m = re.match(r"^neighbor (\S+) (.+)$", k)
            if not m:
                continue
            name, rest = m.groups()
            info = neighbors.setdefault(name, {})
            if m2 := re.match(r"^peer-group (\S+)$", rest):
                info["group"] = m2[1]
            elif m2 := re.match(r"^prefix-list (\S+) in$", rest):
                info["pl_in"] = m2[1]

        for name, info in neighbors.items():
            try:
                addr = ipaddress.ip_address(name)
            except ValueError:
                continue  # a peer-group name, not a neighbor
            match = next(((intf, desc) for net, intf, desc in customer_subnets if addr in net), None)
            if match is None:
                continue  # not a customer neighbor
            label = f"neighbor {name} on {match[0]} ({match[1]})"
            plist = info.get("pl_in") or neighbors.get(info.get("group"), {}).get("pl_in")
            if plist is None:
                findings.append((5, f"{label}: no inbound prefix-list"))
            elif plist not in plists:
                findings.append((5, f"{label}: prefix-list {plist} is not defined "
                                    "(IOS then accepts all routes)"))
            else:
                for bad, probe, line in forbidden_permits(plists[plist]):
                    what = str(probe) if probe == bad else f"{probe} (inside {bad})"
                    findings.append((5, f"{label}: prefix-list {plist} permits {what} "
                                        f"via '{line}'"))
    return findings


# --------------------------------------------------------------------------
# Report
# --------------------------------------------------------------------------
def main():
    folder = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).parent / "configs"
    files = sorted(folder.glob("*.cfg"))
    if not files:
        sys.exit(f"No .cfg files found in {folder}")

    results = {f.name: audit(f.read_text()) for f in files}

    width = max(len(n) for n in results)
    print(f"Audited {len(files)} configs in {folder}\n")
    print(f"{'config':<{width}}  " + "  ".join(f"R{r}  " for r in RULES))
    for name, findings in results.items():
        failed = {r for r, _ in findings}
        print(f"{name:<{width}}  " + "  ".join("FAIL" if r in failed else "ok  " for r in RULES))
    print("\n" + "\n".join(f"  R{r} = {text}" for r, text in RULES.items()))

    total = sum(len(f) for f in results.values())
    print(f"\nFindings ({total}):")
    for name, findings in results.items():
        for rule, message in sorted(findings):
            print(f"  {name:<{width}}  R{rule}  {message}")
    sys.exit(1 if total else 0)


if __name__ == "__main__":
    main()
