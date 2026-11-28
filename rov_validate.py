"""Route Origin Validation (RFC 6811) for the Northlake Fiber prototype.

Reads roas.csv and announcements.csv, labels every announcement as
Valid, Invalid, or NotFound, prints a summary table and the reason for every
Invalid route, and exits with code 1 if any northlake or customer
announcement is not Valid.

Usage:  python rov_validate.py [roas.csv] [announcements.csv]
"""

import csv
import ipaddress
import sys

OUR_SOURCES = {"northlake", "customer"}  # routes Northlake itself would announce
STATUSES = ["Valid", "Invalid", "NotFound"]


def load_roas(path):
    roas = []
    with open(path, newline="") as f:
        for line_no, row in enumerate(csv.DictReader(f), start=2):
            try:
                prefix = ipaddress.ip_network(row["prefix"].strip())
                max_length = int(row["max_length"])
                origin_as = int(row["origin_as"])
            except (ValueError, KeyError) as e:
                sys.exit(f"{path} line {line_no}: bad row {row}: {e}")
            if not prefix.prefixlen <= max_length <= prefix.max_prefixlen:
                sys.exit(f"{path} line {line_no}: max_length {max_length} "
                         f"is not between {prefix.prefixlen} and {prefix.max_prefixlen}")
            roas.append((prefix, max_length, origin_as))
    return roas


def load_announcements(path):
    routes = []
    with open(path, newline="") as f:
        for line_no, row in enumerate(csv.DictReader(f), start=2):
            try:
                prefix = ipaddress.ip_network(row["prefix"].strip())
                origin_as = int(row["origin_as"])
                source = row["source"].strip()
            except (ValueError, KeyError) as e:
                sys.exit(f"{path} line {line_no}: bad row {row}: {e}")
            routes.append((line_no, prefix, origin_as, source))
    return routes


def validate(route_prefix, route_origin, roas):
    """Return (status, list of reasons). Reasons are only filled for Invalid."""
    covering = [roa for roa in roas
                if roa[0].version == route_prefix.version
                and route_prefix.subnet_of(roa[0])]
    if not covering:
        return "NotFound", []

    reasons = []
    for roa_prefix, max_length, roa_origin in covering:
        problems = []
        # AS 0 in a ROA means "nobody may originate this", so it never matches.
        if roa_origin == 0 or roa_origin != route_origin:
            problems.append(f"origin AS{route_origin} is not the authorized AS{roa_origin}")
        if route_prefix.prefixlen > max_length:
            problems.append(f"length {route_prefix.prefixlen} exceeds max length {max_length}")
        if not problems:
            return "Valid", []  # one matching ROA is enough
        reasons.append(f"covered by {roa_prefix} but " + " and ".join(problems))
    return "Invalid", reasons


def main():
    roa_path = sys.argv[1] if len(sys.argv) > 1 else "roas.csv"
    ann_path = sys.argv[2] if len(sys.argv) > 2 else "announcements.csv"
    roas = load_roas(roa_path)
    routes = load_announcements(ann_path)

    counts = {}       # (source, status) -> count
    invalid = []      # (line_no, prefix, origin, source, reasons)
    our_problems = [] # northlake/customer routes that are not Valid

    for line_no, prefix, origin, source in routes:
        status, reasons = validate(prefix, origin, roas)
        counts[(source, status)] = counts.get((source, status), 0) + 1
        if status == "Invalid":
            invalid.append((line_no, prefix, origin, source, reasons))
        if source in OUR_SOURCES and status != "Valid":
            our_problems.append((line_no, prefix, origin, source, status))

    # Summary table
    sources = sorted({s for s, _ in counts})
    print(f"Checked {len(routes)} announcements against {len(roas)} ROAs\n")
    print(f"{'source':<10}" + "".join(f"{s:>10}" for s in STATUSES) + f"{'total':>10}")
    for src in sources + ["TOTAL"]:
        row = [sum(n for (s, st), n in counts.items()
                   if st == status and (src == "TOTAL" or s == src))
               for status in STATUSES]
        print(f"{src:<10}" + "".join(f"{n:>10}" for n in row) + f"{sum(row):>10}")

    # Reasons for every Invalid route
    print(f"\nInvalid routes ({len(invalid)}):")
    for line_no, prefix, origin, source, reasons in invalid:
        print(f"  line {line_no:>3}  {str(prefix):<18} AS{origin:<6} {source:<9} "
              + "; ".join(reasons))

    # Pass/fail for the routes we announce
    print()
    if our_problems:
        print(f"FAIL: {len(our_problems)} northlake/customer announcement(s) are not Valid:")
        for line_no, prefix, origin, source, status in our_problems:
            print(f"  line {line_no:>3}  {prefix} AS{origin} ({source}) is {status}")
        sys.exit(1)
    print("OK: all northlake and customer announcements are Valid.")


if __name__ == "__main__":
    main()
