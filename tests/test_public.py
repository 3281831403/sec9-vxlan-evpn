"""Public smoke tests for EVPN route import."""

from __future__ import annotations

import hashlib

import pytest

from evpn import (
    evpn_step,
    evaluate,
    normalize_mac,
    parse_route,
    parse_rt,
    parse_vni,
    route_digest,
    rt_import,
    verify_digest,
)

MAC = "aa:bb:cc:dd:ee:01"
RTS = ((65000, 100), (65000, 200))
CTX = {"import_rts": ((65000, 100),), "state": "idle", "event": "import"}


def digest_for(mac=MAC, ip="10.0.0.5", vni=100, rts=RTS):
    parts = [mac, ip, str(vni)] + ["%d:%d" % item for item in sorted(rts)]
    return hashlib.sha256("\n".join(parts).encode("utf-8")).hexdigest()


def route(mac=MAC, ip="10.0.0.5", vni=100, rts=RTS, digest=None, tail=""):
    body = "; ".join([
        "mac=" + mac,
        "ip=" + ip,
        "vni=" + str(vni),
        "rt=" + ",".join("%d:%d" % item for item in rts),
    ])
    if digest is None:
        digest = digest_for(mac, ip, vni, rts)
    return body + "; digest=" + digest + tail


def test_route_structure_and_targets() -> None:
    record = parse_route(route())
    assert record["rt"] == RTS
    assert record["fields"] == ("digest", "ip", "mac", "rt", "vni")
    with pytest.raises(ValueError):
        parse_route(route() + "; vni=200")
    with pytest.raises(ValueError):
        parse_route(route(rts=tuple((65000, index) for index in range(1, 10))))
    with pytest.raises(ValueError):
        parse_route(route(rts=((65000, 100), (65000, 100))))
    with pytest.raises(ValueError):
        parse_route(route(digest="0" * 63))
    with pytest.raises(ValueError):
        parse_route(route().replace("65000:200", "65000:99999"))
    with pytest.raises(ValueError):
        parse_route(route() + "; extra=1")


def test_mac_must_be_unicast_and_non_zero() -> None:
    assert normalize_mac("AA:BB:CC:DD:EE:01") == "aa:bb:cc:dd:ee:01"
    assert normalize_mac("02:00:00:00:00:01") == "02:00:00:00:00:01"
    for bad in ("ff:ff:ff:ff:ff:ff", "01:00:5e:00:00:01", "00:00:00:00:00:00",
                "aa:bb:cc:dd:ee", "aa-bb-cc-dd-ee-01", "zz:bb:cc:dd:ee:01"):
        with pytest.raises(ValueError):
            normalize_mac(bad)


def test_vni_and_route_target_bounds() -> None:
    assert parse_vni(1) == 1
    assert parse_vni("16777215") == 16777215
    assert parse_vni(" 100 ") == 100
    for bad in (0, 16777216, "0100", "x", True):
        with pytest.raises(ValueError):
            parse_vni(bad)
    assert parse_rt("65000:100") == (65000, 100)
    assert parse_rt("4294967295:65535") == (4294967295, 65535)
    for bad in ("0:100", "65000:65536", "65000:99999", "65000", ":100", "65000:0100"):
        with pytest.raises(ValueError):
            parse_rt(bad)


def test_import_and_digest() -> None:
    record = parse_route(route())
    assert rt_import(record["rt"], ((65000, 100),)) is True
    assert rt_import(record["rt"], ((65000, 999),)) is False
    assert rt_import(record["rt"], ()) is False
    assert rt_import((), ((65000, 100),)) is False
    swapped = parse_route(route(rts=tuple(reversed(RTS))))
    assert route_digest(record) == route_digest(swapped)
    assert verify_digest(record, route_digest(record)) is True
    good = route_digest(record)
    assert verify_digest(record, good[:32] + "f" * 32) is False
    assert verify_digest(record, good[:63]) is False
    with pytest.raises(ValueError):
        verify_digest(record, "")


def test_state_machine_and_pipeline() -> None:
    assert evpn_step("idle", "import") == "imported"
    assert evpn_step("imported", "withdraw") == "withdrawn"
    assert evpn_step("imported", "conflict") == "conflict"
    assert evpn_step("withdrawn", "reset") == "idle"
    with pytest.raises(ValueError):
        evpn_step("conflict", "reset")
    with pytest.raises(ValueError):
        evpn_step("idle", "withdraw")
    out = evaluate(route(), dict(CTX, digest=digest_for()))
    assert out == {
        "verdict": "allow",
        "stage": "settle",
        "reason": "",
        "mac": MAC,
        "ip": "10.0.0.5",
        "vni": 100,
        "imported": True,
        "digest_ok": True,
        "state": "imported",
    }