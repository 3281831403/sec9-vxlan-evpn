"""EVPN type two route intake with VXLAN VNI and route target import.

A route record is a semicolon separated ``key=value`` list carrying the MAC,
the host IP, the VNI, a list of route targets and a digest.  A route target is
written ``asn:nn``.  Import succeeds when the route carries at least one
target from the local import list.

``evaluate`` walks parse, mac, ip, vni, rt, digest, state and settle.
"""

from __future__ import annotations

import hashlib
import hmac

VERSION = "1"
MAX_FIELDS = 5
MAX_RTS = 8
MAX_VNI = 16777215
MAX_ASN = 4294967295
MAX_NN = 65535
STATES = ("idle", "imported", "withdrawn", "conflict")
EVENTS = ("import", "withdraw", "conflict", "reset")
TERMINAL = ("conflict",)
_REQUIRED = ("mac", "ip", "vni", "rt", "digest")
_HEX = set("0123456789abcdef")
_TRANSITIONS = {
    ("idle", "import"): "imported",
    ("imported", "withdraw"): "withdrawn",
    ("imported", "conflict"): "conflict",
    ("withdrawn", "reset"): "idle",
}
_NEED_STATE = {"import": ("idle",), "withdraw": ("imported",),
               "conflict": ("imported",), "reset": ("withdrawn",)}
_ERROR = "invalid evpn route"
_EMPTY = {
    "verdict": "none",
    "stage": "parse",
    "reason": "malformed",
    "mac": None,
    "ip": None,
    "vni": None,
    "imported": False,
    "digest_ok": False,
    "state": None,
}


def _ip(text):
    parts = text.split(".")
    if len(parts) != 4:
        raise ValueError(_ERROR)
    for part in parts:
        if not part.isdigit() or len(part) > 3 or int(part) > 255:
            raise ValueError(_ERROR)
        if len(part) > 1 and part[0] == "0":
            raise ValueError(_ERROR)
    return text


def normalize_mac(text):
    """Return the colon form of a unicast, non zero MAC address."""
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    value = text.strip().lower()
    groups = value.split(":")
    if len(groups) != 6:
        raise ValueError(_ERROR)
    for group in groups:
        if len(group) != 2 or not set(group) <= _HEX:
            raise ValueError(_ERROR)
    digits = "".join(groups)
    if digits == "00" * 6:
        raise ValueError(_ERROR)
    if int(groups[0], 16) & 1:
        raise ValueError(_ERROR)
    return ":".join(digits[index:index + 2] for index in (0, 2, 4, 6, 8, 10))


def parse_vni(value):
    """Return the VNI as an integer inside the 24 bit range."""
    if isinstance(value, bool):
        raise ValueError(_ERROR)
    if isinstance(value, int):
        number = value
    elif isinstance(value, str):
        text = value.strip()
        if not text.isdigit():
            raise ValueError(_ERROR)
        if len(text) > 1 and text[0] == "0":
            raise ValueError(_ERROR)
        number = int(text)
    else:
        raise ValueError(_ERROR)
    if not 1 <= number <= MAX_VNI:
        raise ValueError(_ERROR)
    return number


def parse_rt(text):
    """Return one route target as an (asn, nn) pair."""
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    head, separator, tail = text.strip().partition(":")
    if not separator or not head or not tail:
        raise ValueError(_ERROR)
    if not head.isdigit() or not tail.isdigit():
        raise ValueError(_ERROR)
    if len(head) > 1 and head[0] == "0":
        raise ValueError(_ERROR)
    if len(tail) > 1 and tail[0] == "0":
        raise ValueError(_ERROR)
    asn = int(head)
    nn = int(tail)
    if not 1 <= asn <= MAX_ASN:
        raise ValueError(_ERROR)
    if not 0 <= nn <= MAX_NN:
        raise ValueError(_ERROR)
    return (asn, nn)


def parse_route(text):
    """Split the route and parse its target list; other fields stay raw."""
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    fields = {}
    seen = []
    for part in (item.strip() for item in text.split(";")):
        if not part:
            continue
        key, separator, value = part.partition("=")
        key = key.strip().lower()
        value = value.strip()
        if not separator or not key or not value:
            raise ValueError(_ERROR)
        if key in fields:
            raise ValueError(_ERROR)
        fields[key] = value
        seen.append(key)
    if len(seen) > MAX_FIELDS:
        raise ValueError(_ERROR)
    for key in _REQUIRED:
        if key not in fields:
            raise ValueError(_ERROR)
    raw_rts = [item.strip() for item in fields["rt"].split(",")]
    raw_rts = [item for item in raw_rts if item]
    if not 1 <= len(raw_rts) <= MAX_RTS:
        raise ValueError(_ERROR)
    targets = []
    for item in raw_rts:
        target = parse_rt(item)
        if target in targets:
            raise ValueError(_ERROR)
        targets.append(target)
    digest = fields["digest"].lower()
    if len(digest) != 64 or not set(digest) <= _HEX:
        raise ValueError(_ERROR)
    return {
        "mac": fields["mac"],
        "ip": fields["ip"],
        "vni": fields["vni"],
        "rt": tuple(targets),
        "digest": digest,
        "fields": tuple(sorted(seen)),
    }


def rt_import(route_rts, import_rts):
    """Return True when the route carries a locally imported target."""
    if not isinstance(route_rts, (tuple, list)):
        raise ValueError(_ERROR)
    if not isinstance(import_rts, (tuple, list)):
        raise ValueError(_ERROR)
    for item in route_rts:
        if not isinstance(item, tuple) or len(item) != 2:
            raise ValueError(_ERROR)
    for item in import_rts:
        if not isinstance(item, tuple) or len(item) != 2:
            raise ValueError(_ERROR)
    if not import_rts:
        return False
    wanted = set(import_rts)
    return any(item in wanted for item in route_rts)


def route_digest(route):
    """Return the order independent SHA-256 of the route fields."""
    parts = [route["mac"], route["ip"], str(route["vni"])]
    parts.extend("%d:%d" % item for item in sorted(route["rt"]))
    return hashlib.sha256("\n".join(parts).encode("utf-8")).hexdigest()


def verify_digest(route, digest=None):
    """Return True only when the pinned digest equals the computed one."""
    given = route["digest"] if digest is None else digest
    if not isinstance(given, str) or not given:
        raise ValueError(_ERROR)
    value = given.strip().lower()
    if len(value) != 64 or not set(value) <= _HEX:
        return False
    return hmac.compare_digest(value, route_digest(route))


def evpn_step(state, event):
    """Return the successor state; conflict is terminal."""
    if state not in STATES or event not in EVENTS:
        raise ValueError(_ERROR)
    if state in TERMINAL:
        raise ValueError(_ERROR)
    if state not in _NEED_STATE[event]:
        raise ValueError(_ERROR)
    try:
        return _TRANSITIONS[(state, event)]
    except KeyError:
        raise ValueError(_ERROR) from None


def evaluate(text, ctx):
    """Walk the ordered stages and return one atomic import verdict."""
    result = dict(_EMPTY)
    try:
        route = parse_route(text)
        state = ctx["state"]
        event = ctx["event"]
        import_rts = ctx["import_rts"]
        digest = ctx["digest"]
    except (ValueError, KeyError, TypeError):
        return result
    if state not in STATES or event not in EVENTS:
        return result
    result["state"] = state
    result["stage"] = "mac"
    result["reason"] = "bad_mac"
    try:
        mac = normalize_mac(route["mac"])
    except ValueError:
        return result
    result["mac"] = mac
    result["stage"] = "ip"
    result["reason"] = "bad_ip"
    try:
        address = _ip(route["ip"])
    except ValueError:
        return result
    result["ip"] = address
    result["stage"] = "vni"
    result["reason"] = "bad_vni"
    try:
        vni = parse_vni(route["vni"])
    except ValueError:
        return result
    result["vni"] = vni
    result["stage"] = "rt"
    result["reason"] = "no_import"
    try:
        imported = rt_import(route["rt"], import_rts)
    except (ValueError, KeyError, TypeError):
        return result
    if not imported:
        return result
    result["imported"] = True
    result["stage"] = "digest"
    result["reason"] = "unsigned"
    try:
        pinned = verify_digest(route, digest)
    except (ValueError, KeyError, TypeError):
        return result
    if not pinned:
        result["reason"] = "bad_digest"
        return result
    result["digest_ok"] = True
    result["stage"] = "state"
    result["reason"] = "event_mismatch"
    if state not in _NEED_STATE[event]:
        return result
    result["stage"] = "transition"
    result["reason"] = "bad_transition"
    try:
        settled = evpn_step(state, event)
    except ValueError:
        return result
    result["state"] = settled
    result["stage"] = "settle"
    result["reason"] = ""
    result["verdict"] = "allow"
    return result


__all__ = [
    "VERSION",
    "MAX_VNI",
    "MAX_RTS",
    "STATES",
    "EVENTS",
    "normalize_mac",
    "parse_vni",
    "parse_rt",
    "parse_route",
    "rt_import",
    "route_digest",
    "verify_digest",
    "evpn_step",
    "evaluate",
]