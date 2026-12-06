"""Public smoke tests for the IS-IS pdu authentication pipeline."""

from __future__ import annotations

import copy
import hashlib
import hmac
import json

import pytest

from isis import (
    STAGES,
    auth_message,
    canonical_pdu,
    check_hmac,
    check_sequence,
    check_tlvs,
    isis_profile,
    parse_pdu,
    pdu_digest,
    run_isis,
)

KEY = "0f" * 32


def net(area="0001", first="1111", second="2222", third="3333"):
    return "49.%s.%s.%s.%s.00" % (area, first, second, third)


def tlvs(*pairs):
    return [{"type": kind, "value": value} for kind, value in pairs]


def pdu(**over):
    raw = {
        "pdu": "lsp",
        "level": 2,
        "source": net(),
        "sequence": 0x80000010,
        "lifetime": 1200,
        "overload": False,
        "tlvs": tlvs((2, "aabb"), (1, "0102")),
        "auth": {"type": "hmac", "key_id": 3, "key": KEY, "digest": ""},
    }
    raw.update(over)
    return raw


def covered(raw):
    return {
        "pdu": raw["pdu"],
        "level": raw["level"],
        "source": raw["source"],
        "sequence": raw["sequence"],
        "lifetime": raw["lifetime"],
        "overload": raw["overload"],
        "tlvs": sorted(raw["tlvs"], key=lambda item: item["type"]),
    }


def sign(raw):
    raw = copy.deepcopy(raw)
    material = raw["auth"]
    if material["type"] == "none":
        material["digest"] = ""
        return raw
    body = json.dumps(covered(raw), sort_keys=True, ensure_ascii=True,
                      separators=(",", ":")).encode("ascii")
    material["digest"] = hmac.new(
        bytes.fromhex(material["key"]), body, hashlib.sha256
    ).hexdigest()
    return raw


def test_profile_vocabulary_and_limits():
    front = isis_profile()
    assert front["pdu_types"] == ["iih", "lsp", "snp"]
    assert front["levels"] == [1, 2]
    assert front["auth_types"] == ["none", "hmac"]
    assert front["max_seq"] == 0xFFFFFFFF
    assert front["max_lifetime"] == 65535
    assert front["max_tlvs"] == 12
    assert front["auth_tlv"] == 10
    assert front["stages"] == list(STAGES)


def test_envelope_net_and_counters():
    state = parse_pdu(sign(pdu()))
    assert state["source_net"] == net() and state["level"] == 2
    assert state["stage"] == "pdu" and state["stages"] == ["pdu"]
    for bad in (
        net(area="000"),
        net(first="11111"),
        net(third="1111 "),
        "49.0001.1111.1111.1111.0",
        "48.0001.1111.1111.1111.00",
    ):
        with pytest.raises(ValueError):
            parse_pdu(sign(pdu(source=bad)))
    for bad in (0, -1):
        with pytest.raises(ValueError):
            parse_pdu(sign(pdu(sequence=bad)))
    with pytest.raises(ValueError):
        parse_pdu(sign(pdu(level=3)))


def test_tlv_shape_and_ordering():
    state = check_tlvs(parse_pdu(sign(pdu())))
    assert [item["type"] for item in state["tlvs"]] == [1, 2]
    assert state["stage"] == "tlv" and state["stages"] == ["pdu", "tlv"]
    many = [{"type": index, "value": "0a"} for index in range(1, 14)]
    for bad in (
        tlvs((10, "0102")),
        tlvs((1, "010")),
        tlvs((1, "01"), (1, "ff")),
        tlvs((0, "01")),
        many,
    ):
        with pytest.raises(ValueError):
            check_tlvs(parse_pdu(sign(pdu(tlvs=bad))))


def test_auth_material_width_and_digest():
    state = parse_pdu(sign(pdu()))
    assert state["auth"]["key"] == KEY and state["auth"]["key_id"] == 3
    plain = {"type": "none", "key_id": 0, "key": "", "digest": ""}
    assert parse_pdu(sign(pdu(auth=plain)))["auth"]["type"] == "none"
    for bad in ("0f" * 31, "0f" * 33, "0F" * 32, "0f" * 32 + "00"):
        with pytest.raises(ValueError):
            parse_pdu(pdu(auth={"type": "hmac", "key_id": 3, "key": bad,
                                "digest": "0f" * 32}))


def test_rejection_truncates_stages_and_clears():
    out = run_isis(pdu(source=net(area="000")))
    assert out["state"] == "rejected" and out["stage"] == "pdu"
    assert out["stages"] == ["pdu"]
    assert out["pdu"] == "" and out["source"] == ""
    assert out["sequence"] == 0 and out["authenticated"] is False
    assert out["digest"] == ""