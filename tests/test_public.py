"""Public tests for the SNMP community request checks."""

from __future__ import annotations

import pytest

from snmpc.check import (
    check_source,
    check_type_perm,
    lookup_community,
    parse_request,
    pdu_batch,
)

STORE = {
    "public": {"perm": "ro", "sources": ["10.0.0.0/8"]},
    "private": {"perm": "rw", "sources": ["10.0.0.0/8"]},
}


def test_public_parse_request():
    request = parse_request(
        {"type": "GET", "community": "public", "src": "10.1.2.3"}
    )
    assert request == {
        "type": "get",
        "community": "public",
        "src": "10.1.2.3",
    }

    with pytest.raises(ValueError):
        parse_request({"type": "get", "community": "abc", "src": "10.1.2.3"})


def test_public_lookup_community():
    entry = lookup_community(STORE, "public")
    assert entry == {"perm": "ro", "sources": ["10.0.0.0/8"]}
    assert lookup_community(STORE, "missing") is None


def test_public_check_type_perm():
    assert check_type_perm("get", {"perm": "ro"}) is True
    assert check_type_perm("set", {"perm": "ro"}) is False
    assert check_type_perm("set", {"perm": "rw"}) is True


def test_public_check_source():
    assert check_source("10.1.1.8", ["10.0.0.0/8"]) is True
    assert check_source("192.168.1.8", ["10.0.0.0/8"]) is False


def test_public_pdu_batch_requests_are_independent():
    result = pdu_batch(
        [
            {"type": "get", "community": "public", "src": "10.1.1.8"},
            {"type": "get", "community": "ghost", "src": "10.1.1.8"},
        ],
        STORE,
        {},
    )

    assert result["results"][0]["status"] == "ok"
    assert result["results"][1]["status"] == "dropped"