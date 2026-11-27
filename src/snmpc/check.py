"""Community-string checks for a small SNMP request pipeline.

Store entries are mappings with a permission level and the source networks that
may use the community.  The public helpers are intentionally small so the
request path stays easy to audit.
"""

from __future__ import annotations

import hmac
import ipaddress
from collections.abc import Iterable, Mapping
from typing import Any

_READ_TYPES = frozenset(("get", "getnext"))
_WRITE_TYPES = frozenset(("set",))
_KNOWN_TYPES = _READ_TYPES | _WRITE_TYPES
_MIN_COMMUNITY_LEN = 4
_MAX_COMMUNITY_LEN = 64


def _ct_equal(left: str, right: str) -> bool:
    """Compare two strings without leaking the first differing position."""
    if not isinstance(left, str) or not isinstance(right, str):
        return False
    return hmac.compare_digest(left.encode("utf-8"), right.encode("utf-8"))


def _normalize_perm(raw: Any) -> str:
    text = str(raw or "").strip().lower()
    if text == "rw":
        return "rw"
    return "ro"


def parse_request(pdu: Mapping[str, Any]) -> dict:
    """Return the normalized type, community, and source of a request."""
    if not isinstance(pdu, Mapping):
        raise ValueError("request must be a mapping")

    pdu_type = pdu.get("type")
    community = pdu.get("community")
    src = pdu.get("src")

    if not isinstance(pdu_type, str) or not pdu_type:
        raise ValueError("request type is required")
    if not isinstance(community, str) or not community:
        raise ValueError("community is required")
    if len(community) < _MIN_COMMUNITY_LEN:
        raise ValueError("community is too short")
    if len(community) > _MAX_COMMUNITY_LEN:
        raise ValueError("community is too long")
    if not isinstance(src, str) or not src:
        raise ValueError("source address is required")

    return {
        "type": pdu_type.strip().lower(),
        "community": community,
        "src": src.strip(),
    }


def lookup_community(store: Mapping[str, Any], value: str) -> dict | None:
    """Look up a community and return its permission and source policy."""
    if not isinstance(value, str) or not isinstance(store, Mapping):
        return None

    entry: dict | None = None
    for key, raw_entry in store.items():
        # Exact, constant-time comparison; keep scanning so lookup timing does
        # not reveal which key matched (or whether any key matched at all).
        if _ct_equal(value, str(key)):
            data = dict(raw_entry) if isinstance(raw_entry, Mapping) else {}
            entry = {
                "perm": _normalize_perm(data.get("perm")),
                "sources": list(data.get("sources") or []),
            }
    return entry


def check_type_perm(pdu_type: str, perms: Any) -> bool:
    """Check whether the request type is compatible with the permission."""
    if isinstance(perms, Mapping):
        perm = _normalize_perm(perms.get("perm"))
    else:
        perm = _normalize_perm(perms)

    if perm == "rw":
        return pdu_type in _KNOWN_TYPES
    return pdu_type in _READ_TYPES


def check_source(src: str, allowed: Iterable[str]) -> bool:
    """Check whether a source address belongs to one of the allowed networks."""
    try:
        address = ipaddress.ip_address(str(src))
    except ValueError:
        return False

    networks = list(allowed or ())
    for network in networks:
        try:
            if address in ipaddress.ip_network(str(network), strict=False):
                return True
        except ValueError:
            continue
    return False


def check_community(value: str, store: Mapping[str, Any]) -> bool:
    """Return whether the community exists in the store."""
    if not isinstance(value, str) or not isinstance(store, Mapping):
        return False

    found = False
    for key in store:
        if _ct_equal(value, str(key)):
            found = True
    return found


def handle(
    pdu: Mapping[str, Any],
    store: Mapping[str, Any],
    policy: Mapping[str, Any] | None = None,
) -> dict:
    """Handle one request, returning a result mapping."""
    request = parse_request(pdu)
    entry = lookup_community(store, request["community"])
    if entry is None:
        return {"status": "dropped"}

    if not check_source(request["src"], entry.get("sources", [])):
        return {"status": "denied", "reason": "source not allowed"}

    if not check_type_perm(request["type"], entry):
        return {"status": "denied", "reason": "permission denied"}

    return {"status": "ok", "type": request["type"]}


def validate_store(store: Mapping[str, Any]) -> list[str]:
    """Return a list of configuration problems found in the community store."""
    problems: list[str] = []

    if not isinstance(store, Mapping) or not store:
        return ["store must be a non-empty mapping"]

    for community, entry in store.items():
        if not isinstance(community, str) or len(community) < _MIN_COMMUNITY_LEN:
            problems.append("community is too short")

        if not isinstance(entry, Mapping):
            problems.append("community entry must be a mapping")
            continue

        perm_text = str(entry.get("perm") or "").strip().lower()
        if perm_text not in ("ro", "rw"):
            problems.append(
                "community permission is missing or invalid "
                "(expected 'ro' or 'rw')"
            )

        sources = entry.get("sources")
        if not sources:
            problems.append("community has no source restriction")

    return problems


def pdu_batch(
    pdus: Iterable[Mapping[str, Any]],
    store: Mapping[str, Any],
    policy: Mapping[str, Any] | None = None,
) -> dict:
    """Handle a sequence of requests and return one result per request."""
    results: list[dict] = []

    for pdu in pdus:
        request = parse_request(pdu)
        entry = lookup_community(store, request["community"])

        if entry is None:
            results.append({"status": "dropped"})
            continue

        if not check_source(request["src"], entry.get("sources", [])):
            results.append({"status": "denied", "reason": "source not allowed"})
            continue

        if not check_type_perm(request["type"], entry):
            results.append({"status": "denied", "reason": "permission denied"})
            continue

        results.append({"status": "ok", "type": request["type"]})

    return {"results": results}