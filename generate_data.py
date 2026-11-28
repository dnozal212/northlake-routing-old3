"""Generate sample RPKI data for the Northlake Fiber routing prototype.

Writes two CSV files in the current folder:

  roas.csv           - Route Origin Authorizations: which AS may originate a
                       prefix, and the longest prefix length it may announce.
  announcements.csv  - BGP announcements seen by Northlake, tagged with where
                       they came from (internet, northlake, customer).

Every run produces exactly the same files because the random seed is fixed.
"""

import csv
import ipaddress
import random

SEED = 42
NORTHLAKE_AS = 64500  # Northlake's own AS number (given)
NUM_CUSTOMERS = 60
NUM_INTERNET = 134  # internet announcements; brings the total to about 200

rng = random.Random(SEED)

# ---------------------------------------------------------------------------
# AS numbers: 64512-65534 is the 16-bit private-use range (RFC 6996).
# Each customer and each internet network gets its own, with no repeats.
# ---------------------------------------------------------------------------
private_asns = rng.sample(range(64512, 65535), NUM_CUSTOMERS + NUM_INTERNET)
customer_asns = private_asns[:NUM_CUSTOMERS]
internet_asns = private_asns[NUM_CUSTOMERS:]

roas = []           # rows: (prefix, max_length, origin_as)
announcements = []  # rows: (prefix, origin_as, source)

# ---------------------------------------------------------------------------
# Northlake's own space: 198.18.0.0/17 (first half of the benchmarking /15).
# One ROA lets AS64500 announce the /17 and anything down to /20.
# ---------------------------------------------------------------------------
roas.append(("198.18.0.0/17", 20, NORTHLAKE_AS))
for prefix in ["198.18.0.0/17", "198.18.0.0/20", "198.18.16.0/20",
               "198.18.32.0/20", "198.18.48.0/20"]:
    announcements.append((prefix, NORTHLAKE_AS, "northlake"))

# ---------------------------------------------------------------------------
# Customer space: 198.18.128.0/17, carved into blocks for customers.
# Customers 1-59 each get one /24 with a matching ROA (max length /24).
# Customer 60 gets a /22 with a ROA whose max length is /22. They announce
# the /22 and also a /24 inside it. On its own the /22 ROA would make that
# /24 Invalid (too long). Following RFC 9319, we do NOT widen the /22's max
# length (that would authorize every /23 and /24 in the block, which a
# hijacker could then announce with the customer's AS). Instead we add a
# separate ROA for exactly the /24 that is announced.
# ---------------------------------------------------------------------------
customer_block = ipaddress.ip_network("198.18.128.0/17")
customer_24s = list(customer_block.subnets(new_prefix=24))

for i, asn in enumerate(customer_asns[:-1]):
    prefix = str(customer_24s[i])
    roas.append((prefix, 24, asn))
    announcements.append((prefix, asn, "customer"))

special_asn = customer_asns[-1]
roas.append(("198.18.252.0/22", 22, special_asn))
roas.append(("198.18.253.0/24", 24, special_asn))  # RFC 9319 fix: exact-match ROA
announcements.append(("198.18.252.0/22", special_asn, "customer"))
announcements.append(("198.18.253.0/24", special_asn, "customer"))

# ---------------------------------------------------------------------------
# Internet space: the three documentation /24s plus 198.19.0.0/16
# (second half of the benchmarking /15). Each internet route uses its own /24.
# ---------------------------------------------------------------------------
internet_pool = [ipaddress.ip_network(p) for p in
                 ["192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"]]
internet_pool += list(ipaddress.ip_network("198.19.0.0/16").subnets(new_prefix=24))
rng.shuffle(internet_pool)

n_wrong_origin = round(NUM_INTERNET * 0.10)  # ~10% wrong origin AS
n_too_long = round(NUM_INTERNET * 0.10)      # ~10% longer than max length
n_no_roa = round(NUM_INTERNET * 0.10)        # ~10% with no covering ROA
categories = (["wrong_origin"] * n_wrong_origin
              + ["too_long"] * n_too_long
              + ["no_roa"] * n_no_roa)
categories += ["valid"] * (NUM_INTERNET - len(categories))
rng.shuffle(categories)

internet_rows = []
for net, asn, kind in zip(internet_pool, internet_asns, categories):
    prefix = str(net)
    if kind == "valid":
        roas.append((prefix, 24, asn))
        internet_rows.append((prefix, asn, "internet"))
    elif kind == "wrong_origin":
        roas.append((prefix, 24, asn))
        wrong_asn = rng.choice([a for a in internet_asns if a != asn])
        internet_rows.append((prefix, wrong_asn, "internet"))
    elif kind == "too_long":
        roas.append((prefix, 24, asn))
        half = rng.choice(list(net.subnets(new_prefix=25)))  # a /25 inside the /24
        internet_rows.append((str(half), asn, "internet"))
    elif kind == "no_roa":
        internet_rows.append((prefix, asn, "internet"))  # no ROA written

rng.shuffle(internet_rows)
announcements += internet_rows

# ---------------------------------------------------------------------------
# Write the CSV files.
# ---------------------------------------------------------------------------
with open("roas.csv", "w", newline="") as f:
    writer = csv.writer(f)
    writer.writerow(["prefix", "max_length", "origin_as"])
    writer.writerows(roas)

with open("announcements.csv", "w", newline="") as f:
    writer = csv.writer(f)
    writer.writerow(["prefix", "origin_as", "source"])
    writer.writerows(announcements)


# ---------------------------------------------------------------------------
# Self-check: run simple route origin validation (RFC 6811) on the data and
# print a summary, so you can see the files contain what we intended.
# ---------------------------------------------------------------------------
def validate(prefix, origin):
    net = ipaddress.ip_network(prefix)
    covering = [(ipaddress.ip_network(p), ml, a) for p, ml, a in roas
                if net.subnet_of(ipaddress.ip_network(p))]
    if not covering:
        return "not-found"
    if any(a == origin and net.prefixlen <= ml for _, ml, a in covering):
        return "valid"
    if any(a == origin for _, _, a in covering):
        return "invalid (too long)"
    return "invalid (wrong origin)"


summary = {}
for prefix, origin, source in announcements:
    key = (source, validate(prefix, origin))
    summary[key] = summary.get(key, 0) + 1

print(f"Wrote roas.csv ({len(roas)} ROAs) and "
      f"announcements.csv ({len(announcements)} announcements)\n")
print(f"{'source':<10} {'result':<24} count")
for (source, result), count in sorted(summary.items()):
    print(f"{source:<10} {result:<24} {count}")
