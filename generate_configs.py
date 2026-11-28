"""Generate synthetic Cisco IOS-style router configs for six Northlake sites.

Reads announcements.csv (run generate_data.py first) so every customer's AS
number and prefixes match the RPKI test data, then writes one config per site
into the configs folder.

By default every config is clean. Run with --plant to add the deliberate
problems listed in PLANTED_PROBLEMS, so audit_configs.py has something to find:

    python generate_configs.py            # clean configs
    python generate_configs.py --plant    # configs with planted problems

These are made-up configs for testing only, not for real devices.
"""

import csv
import ipaddress
import sys
from pathlib import Path

NORTHLAKE_AS = 64500
SITES = ["north", "south", "east", "west", "central", "harbor"]
CORE_SITES = ["north", "south"]          # hubs; every other site links to both
CUSTOMERS_PER_SITE = 10
MULTI_SLOTS = {7, 8, 9}                  # last 3 customers per site are multihomed
NOC_SUBNET = ipaddress.ip_network("198.18.1.0/24")  # allowed to reach the vty lines
OUT_DIR = Path("configs")

# --- Planted problems (only with --plant): (site, customer slot) -----------
PLANTED_PROBLEMS = {
    "telnet_on_vty":         "north",
    "http_server_enabled":   "south",
    "no_urpf_single":        ("east", 2),     # a CUSTOMER-SINGLE slot
    "no_acl_multi":          ("west", 8),     # a CUSTOMER-MULTI slot
    "no_inbound_prefixlist": ("central", 4),
}
# "harbor" is left clean as a control.
PLANTED = PLANTED_PROBLEMS if "--plant" in sys.argv[1:] else {}


def read_csv_data():
    customers = {}  # origin AS -> list of prefixes, in file order
    northlake = []
    used_asns = set()
    with open("announcements.csv", newline="") as f:
        for row in csv.DictReader(f):
            asn = int(row["origin_as"])
            used_asns.add(asn)
            net = ipaddress.ip_network(row["prefix"])
            if row["source"] == "customer":
                customers.setdefault(asn, []).append(net)
            elif row["source"] == "northlake":
                northlake.append(net)
    with open("roas.csv", newline="") as f:
        used_asns.update(int(row["origin_as"]) for row in csv.DictReader(f))
    customers = list(customers.items())
    assert len(customers) == len(SITES) * CUSTOMERS_PER_SITE, len(customers)
    return customers, northlake, used_asns


def main():
    customers, northlake, used_asns = read_csv_data()

    # Two transit providers with private AS numbers not used anywhere in the CSVs.
    free = [a for a in range(64512, 65535) if a not in used_asns]
    transit = {"north": ("upstream-a", free[0]), "south": ("upstream-b", free[1])}

    # Core links: north-south, plus every other site to both hubs. 10.0.N.0/31.
    pairs = [("north", "south")] + [(hub, s) for s in SITES if s not in CORE_SITES
                                    for hub in CORE_SITES]
    core_links = {pair: ipaddress.ip_network(f"10.0.{n}.0/31") for n, pair in enumerate(pairs)}

    loopbacks = {site: ipaddress.ip_address(f"198.18.0.{i + 1}") for i, site in enumerate(SITES)}

    OUT_DIR.mkdir(exist_ok=True)
    planted_rows = []

    for i, site in enumerate(SITES):
        site_no = i + 1
        host = f"nlk-{site}-rtr1"
        site_customers = customers[i * CUSTOMERS_PER_SITE:(i + 1) * CUSTOMERS_PER_SITE]
        L = []
        add = L.append

        add("! Synthetic config for the Northlake routing prototype -- not a real device")
        add(f"hostname {host}")
        add("!")

        # ---- Management ----
        add("service timestamps log datetime msec")
        add("ip ssh version 2")
        if PLANTED.get("http_server_enabled") == site:
            add("ip http server")
            planted_rows.append((host, "HTTP server enabled", "ip http server"))
        else:
            add("no ip http server")
        add("no ip http secure-server")
        add("!")
        add("ip access-list standard MGMT-ACCESS")
        add(" remark NOC management subnet only")
        add(f" permit {NOC_SUBNET.network_address} {NOC_SUBNET.hostmask}")
        add(" deny any log")
        add("!")

        # ---- Interfaces ----
        add("interface Loopback0")
        add(" description Router ID and iBGP source")
        add(f" ip address {loopbacks[site]} 255.255.255.255")
        add("!")

        te_port = 0
        if site in transit:
            name, asn = transit[site]
            net = ipaddress.ip_network(f"10.{site_no}.0.0/31")
            add(f"interface TenGigabitEthernet0/1/{te_port}")
            add(f" description TRANSIT {name} AS{asn}")
            add(f" ip address {net[0]} {net.netmask}")
            add(" no ip redirects")
            add(" no ip proxy-arp")
            add(" no shutdown")
            add("!")
            te_port += 1

        for (a, b), net in core_links.items():
            if site not in (a, b):
                continue
            mine, peer = (net[0], b) if site == a else (net[1], a)
            add(f"interface TenGigabitEthernet0/1/{te_port}")
            add(f" description CORE to nlk-{peer}-rtr1")
            add(f" ip address {mine} {net.netmask}")
            add(" no ip redirects")
            add(" no shutdown")
            add("!")
            te_port += 1

        cust_info = []  # (slot, name, asn, prefixes, multi, our_ip, cust_ip, intf)
        for slot, (asn, prefixes) in enumerate(site_customers):
            name = f"cust-{i * CUSTOMERS_PER_SITE + slot + 1:03d}"
            multi = slot in MULTI_SLOTS
            net = ipaddress.ip_network(f"10.{site_no}.1.{slot * 2}/31")
            intf = f"GigabitEthernet0/0/{slot}"
            cust_info.append((slot, name, asn, prefixes, multi, net[0], net[1], intf))

            tag = "CUSTOMER-MULTI" if multi else "CUSTOMER-SINGLE"
            add(f"interface {intf}")
            add(f" description {tag} {name} AS{asn} " + " ".join(map(str, prefixes)))
            add(f" ip address {net[0]} {net.netmask}")
            if multi:
                if PLANTED.get("no_acl_multi") == (site, slot):
                    planted_rows.append((host, "Missing anti-spoofing (CUSTOMER-MULTI)",
                                         f"{intf} {name}: no ip access-group "
                                         f"(ACL {name.upper()}-ANTISPOOF exists but is not applied)"))
                else:
                    add(f" ip access-group {name.upper()}-ANTISPOOF in")
            else:
                if PLANTED.get("no_urpf_single") == (site, slot):
                    planted_rows.append((host, "Missing anti-spoofing (CUSTOMER-SINGLE)",
                                         f"{intf} {name}: no ip verify unicast source"))
                else:
                    add(" ip verify unicast source reachable-via rx")
            add(" no ip redirects")
            add(" no ip proxy-arp")
            add(" no shutdown")
            add("!")

        # ---- Anti-spoofing ACLs for multihomed customers ----
        for slot, name, asn, prefixes, multi, our_ip, cust_ip, intf in cust_info:
            if not multi:
                continue
            add(f"ip access-list extended {name.upper()}-ANTISPOOF")
            add(f" remark Allow only {name} (AS{asn}) source addresses")
            add(f" permit ip host {cust_ip} any")
            for net in ipaddress.collapse_addresses(prefixes):
                add(f" permit ip {net.network_address} {net.hostmask} any")
            add(" deny ip any any log")
            add("!")

        # ---- Prefix-lists ----
        for slot, name, asn, prefixes, multi, our_ip, cust_ip, intf in cust_info:
            for seq, net in enumerate(prefixes, start=1):
                add(f"ip prefix-list {name.upper()}-IN seq {seq * 5} permit {net}")
        if site in transit:
            add("ip prefix-list NLK-TO-TRANSIT seq 5 permit 198.18.0.0/15 le 24")
        add("!")

        # ---- Static routes so Northlake's own prefixes exist to announce ----
        if site in transit:
            for net in northlake:
                add(f"ip route {net.network_address} {net.netmask} Null0 254")
            add("!")

        # ---- BGP ----
        add(f"router bgp {NORTHLAKE_AS}")
        add(f" bgp router-id {loopbacks[site]}")
        add(" bgp log-neighbor-changes")
        add(" neighbor IBGP peer-group")
        add(f" neighbor IBGP remote-as {NORTHLAKE_AS}")
        add(" neighbor IBGP update-source Loopback0")
        add(" neighbor IBGP next-hop-self")
        for other in SITES:
            if other != site:
                add(f" neighbor {loopbacks[other]} peer-group IBGP")
                add(f" neighbor {loopbacks[other]} description iBGP nlk-{other}-rtr1")
        if site in transit:
            name, asn = transit[site]
            peer_ip = ipaddress.ip_network(f"10.{site_no}.0.0/31")[1]
            add(f" neighbor {peer_ip} remote-as {asn}")
            add(f" neighbor {peer_ip} description TRANSIT {name}")
            add(f" neighbor {peer_ip} remove-private-as")
            add(f" neighbor {peer_ip} prefix-list NLK-TO-TRANSIT out")
            for net in northlake:
                add(f" network {net.network_address} mask {net.netmask}")
        for slot, name, asn, prefixes, multi, our_ip, cust_ip, intf in cust_info:
            add(f" neighbor {cust_ip} remote-as {asn}")
            add(f" neighbor {cust_ip} description {name}")
            if PLANTED.get("no_inbound_prefixlist") == (site, slot):
                planted_rows.append((host, "Customer BGP neighbor without inbound prefix-list",
                                     f"neighbor {cust_ip} ({name}, AS{asn}) "
                                     f"(prefix-list {name.upper()}-IN exists but is not applied)"))
            else:
                add(f" neighbor {cust_ip} prefix-list {name.upper()}-IN in")
            add(f" neighbor {cust_ip} maximum-prefix {len(prefixes) + 5}")
        add("!")

        # ---- vty lines ----
        add("line con 0")
        add(" login local")
        telnet = PLANTED.get("telnet_on_vty") == site
        if telnet:
            planted_rows.append((host, "Telnet allowed on vty lines",
                                 "line vty 0 4 and 5 15: transport input ssh telnet"))
        for lines in ("0 4", "5 15"):
            add(f"line vty {lines}")
            add(" access-class MGMT-ACCESS in")
            add(" login local")
            add(" transport input ssh telnet" if telnet else " transport input ssh")
        add("!")
        add("end")

        (OUT_DIR / f"{host}.cfg").write_text("\n".join(L) + "\n")

    print(f"Wrote {len(SITES)} configs to {OUT_DIR}/\n")
    print("Planted problems:" if planted_rows else "Planted problems: none (use --plant to add them)")
    for host, problem, where in planted_rows:
        print(f"  {host:<20} {problem:<52} {where}")


if __name__ == "__main__":
    main()
