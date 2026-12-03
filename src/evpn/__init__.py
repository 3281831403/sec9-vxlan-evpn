"""Public interface, re-exported from the implementation module."""

from .routes import (
    VERSION,
    MAX_VNI,
    MAX_RTS,
    STATES,
    EVENTS,
    normalize_mac,
    parse_vni,
    parse_rt,
    parse_route,
    rt_import,
    route_digest,
    verify_digest,
    evpn_step,
    evaluate,
)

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
