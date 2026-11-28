"""Hand-worked RFC 6811 cases for the classifier in rov_validate.py."""

import ipaddress

import pytest

from rov_validate import validate


def roa(prefix, max_length, origin_as):
    """Build a ROA in the same shape rov_validate.load_roas() produces."""
    return (ipaddress.ip_network(prefix), max_length, origin_as)


def classify(prefix, origin_as, roas):
    return validate(ipaddress.ip_network(prefix), origin_as, roas)


# The ROAs from cases 1-3, used together for case 4.
ROA_CASE_1 = roa("203.0.112.0/22", 22, 64500)
ROA_CASE_3 = roa("198.51.100.0/24", 24, 64501)


def test_case1_exact_match_is_valid():
    status, reasons = classify("203.0.112.0/22", 64500, [ROA_CASE_1])
    assert status == "Valid"
    assert reasons == []


def test_case2_longer_than_max_length_is_invalid():
    status, reasons = classify("203.0.113.0/24", 64500, [ROA_CASE_1])
    assert status == "Invalid"
    assert reasons == ["covered by 203.0.112.0/22 but length 24 exceeds max length 22"]


def test_case3_wrong_origin_is_invalid():
    status, reasons = classify("198.51.100.0/24", 64510, [ROA_CASE_3])
    assert status == "Invalid"
    assert reasons == ["covered by 198.51.100.0/24 but origin AS64510 "
                       "is not the authorized AS64501"]


def test_case4_no_covering_roa_is_notfound():
    status, reasons = classify("192.0.2.0/24", 64502, [ROA_CASE_1, ROA_CASE_3])
    assert status == "NotFound"
    assert reasons == []


def test_case5_one_matching_roa_is_enough():
    # The /22 ROA alone would make this Invalid (too long), but the
    # exact /24 ROA matches -- this is the RFC 9319-style fix.
    roas = [roa("203.0.112.0/22", 22, 64500), roa("203.0.113.0/24", 24, 64500)]
    status, reasons = classify("203.0.113.0/24", 64500, roas)
    assert status == "Valid"
    assert reasons == []


def test_case6_length_ok_but_wrong_origin_is_invalid():
    status, reasons = classify("203.0.113.0/24", 64999,
                               [roa("203.0.112.0/22", 24, 64500)])
    assert status == "Invalid"
    assert reasons == ["covered by 203.0.112.0/22 but origin AS64999 "
                       "is not the authorized AS64500"]


@pytest.mark.parametrize("roas", [[ROA_CASE_1], [ROA_CASE_1, roa("203.0.113.0/24", 24, 64500)]])
def test_roa_order_does_not_matter(roas):
    # Same answer whichever order the ROAs are listed in.
    forward = classify("203.0.113.0/24", 64500, roas)
    backward = classify("203.0.113.0/24", 64500, list(reversed(roas)))
    assert forward == backward
