"""IS-IS pdu authentication: net, tlvs, lifetime, sequence and hmac digest."""

from __future__ import annotations

import hashlib
import hmac
import json
import re

ERROR = "invalid isis pdu"
STAGES = ("pdu", "tlv", "sequence", "hmac", "verdict")
PDU_TYPES = ("iih", "lsp", "snp")
LEVELS = (1, 2)
AUTH_TYPES = ("none", "hmac")
MAX_SEQ = 0xFFFFFFFF
MAX_LIFETIME = 65535
MAX_TLVS = 12
AUTH_TLV = 10
HEX = "0123456789abcdef"
NET_RE = re.compile(r"^49\.[0-9]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}\.00$")


def _text(value, limit):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not 1 <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _integer(value):
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(ERROR)
    return value


def _hex(value, width):
    text = _text(value, width)
    if len(text) != width or any(char not in HEX for char in text):
        raise ValueError(ERROR)
    return text


def _auth(value, pdu):
    if not isinstance(value, dict) or set(value) != {"type", "key_id", "key", "digest"}:
        raise ValueError(ERROR)
    kind = _text(value["type"], 8)
    if kind not in AUTH_TYPES:
        raise ValueError(ERROR)
    key_id = _integer(value["key_id"])
    key = value["key"]
    digest = value["digest"]
    if kind == "none":
        if key_id != 0 or key != "" or digest != "":
            raise ValueError(ERROR)
    else:
        if not 1 <= key_id <= 255:
            raise ValueError(ERROR)
        key = _hex(key, 64)
        digest = _hex(digest, 64)
    return {"type": kind, "key_id": key_id, "key": key, "digest": digest}


def canonical_pdu(raw):
    """Serialize a submission into compact canonical bytes."""
    return json.dumps(raw, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode(
        "ascii"
    )


def pdu_digest(raw):
    """Return the lowercase digest of the canonical submission."""
    return hashlib.sha256(canonical_pdu(raw)).hexdigest()


def auth_message(fields):
    """Return the canonical bytes covered by the authentication digest."""
    return json.dumps(fields, sort_keys=True, ensure_ascii=True,
                      separators=(",", ":")).encode("ascii")


def isis_profile():
    """Report the vocabulary, the limits and the stage list."""
    return {
        "pdu_types": list(PDU_TYPES),
        "levels": list(LEVELS),
        "auth_types": list(AUTH_TYPES),
        "stages": list(STAGES),
        "max_seq": MAX_SEQ,
        "max_lifetime": MAX_LIFETIME,
        "max_tlvs": MAX_TLVS,
        "auth_tlv": AUTH_TLV,
    }


def parse_pdu(raw):
    """Check the envelope, the pdu type, the net and the counters."""
    if not isinstance(raw, dict):
        raise ValueError(ERROR)
    if set(raw) != {"pdu", "level", "source", "sequence", "lifetime", "overload",
                    "tlvs", "auth"}:
        raise ValueError(ERROR)
    pdu = _text(raw["pdu"], 8)
    if pdu not in PDU_TYPES:
        raise ValueError(ERROR)
    level = _integer(raw["level"])
    if level not in LEVELS:
        raise ValueError(ERROR)
    source = _text(raw["source"], 32)
    if not NET_RE.match(source):
        raise ValueError(ERROR)
    sequence = _integer(raw["sequence"])
    if not 1 <= sequence <= MAX_SEQ:
        raise ValueError(ERROR)
    lifetime = _integer(raw["lifetime"])
    if not 0 <= lifetime <= MAX_LIFETIME:
        raise ValueError(ERROR)
    if not isinstance(raw["overload"], bool):
        raise ValueError(ERROR)
    if not isinstance(raw["tlvs"], list):
        raise ValueError(ERROR)
    auth = _auth(raw["auth"], pdu)
    return {
        "state": "pdu",
        "stage": "pdu",
        "stages": list(STAGES[:1]),
        "source": raw,
        "pdu": pdu,
        "level": level,
        "source_net": source,
        "sequence": sequence,
        "lifetime": lifetime,
        "overload": raw["overload"],
        "tlvs": [],
        "auth": auth,
        "digest": "",
    }


def check_tlvs(state):
    """Validate tlv types, values and uniqueness, then order them."""
    if state.get("state") != "pdu":
        return state
    raw = state["source"]["tlvs"]
    if len(raw) > MAX_TLVS:
        raise ValueError(ERROR)
    tlvs = []
    seen_types = set()
    for item in raw:
        if not isinstance(item, dict) or set(item) != {"type", "value"}:
            raise ValueError(ERROR)
        kind = _integer(item["type"])
        if not 1 <= kind <= 255 or kind == AUTH_TLV:
            raise ValueError(ERROR)
        value = item["value"]
        if not isinstance(value, str) or len(value) % 2 or len(value) > 32:
            raise ValueError(ERROR)
        if any(char not in HEX for char in value):
            raise ValueError(ERROR)
        if kind in seen_types:
            raise ValueError(ERROR)
        seen_types.add(kind)
        tlvs.append({"type": kind, "value": value})
    tlvs.sort(key=lambda item: item["type"])
    if state["pdu"] == "lsp" and state["auth"]["type"] != "hmac":
        raise ValueError(ERROR)
    out = dict(state)
    out["tlvs"] = tlvs
    out["state"] = "tlvs"
    out["stage"] = "tlv"
    out["stages"] = list(STAGES[:2])
    return out


def check_sequence(state):
    """Apply lifetime purge and overload rules against the pdu type."""
    if state.get("state") != "tlvs":
        return state
    if state["lifetime"] == 0 and state["pdu"] != "lsp":
        raise ValueError(ERROR)
    if state["overload"] and state["pdu"] != "lsp":
        raise ValueError(ERROR)
    out = dict(state)
    out["state"] = "sequenced"
    out["stage"] = "sequence"
    out["stages"] = list(STAGES[:3])
    return out


def check_hmac(state):
    """Verify the digest over the sorted pdu fields."""
    if state.get("state") != "sequenced":
        return state
    if state["auth"]["type"] == "none":
        out = dict(state)
        out["state"] = "authenticated"
        out["stage"] = "hmac"
        out["stages"] = list(STAGES[:4])
        return out
    fields = {
        "pdu": state["pdu"],
        "level": state["level"],
        "source": state["source_net"],
        "sequence": state["sequence"],
        "lifetime": state["lifetime"],
        "overload": state["overload"],
        "tlvs": state["tlvs"],
    }
    expected = hmac.new(
        bytes.fromhex(state["auth"]["key"]), auth_message(fields), hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(state["auth"]["digest"], expected):
        raise ValueError(ERROR)
    out = dict(state)
    out["digest"] = expected
    out["state"] = "authenticated"
    out["stage"] = "hmac"
    out["stages"] = list(STAGES[:4])
    return out


def _reject(stage, reason):
    index = STAGES.index(stage)
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: index + 1]),
        "pdu": "",
        "source": "",
        "sequence": 0,
        "authenticated": False,
        "digest": "",
    }


def run_isis(raw):
    """Walk pdu, tlv, sequence, hmac and verdict with rollback."""
    if not isinstance(raw, dict):
        return _reject("pdu", "malformed_pdu")
    try:
        parsed = parse_pdu(raw)
    except ValueError:
        return _reject("pdu", "malformed_pdu")
    try:
        tlvs = check_tlvs(parsed)
    except ValueError:
        return _reject("tlv", "tlv_refused")
    try:
        sequenced = check_sequence(tlvs)
    except ValueError:
        return _reject("sequence", "sequence_refused")
    try:
        checked = check_hmac(sequenced)
    except ValueError:
        return _reject("hmac", "hmac_refused")
    return {
        "state": "published",
        "stage": "verdict",
        "reason": "",
        "stages": list(STAGES),
        "pdu": checked["pdu"],
        "source": checked["source_net"],
        "sequence": checked["sequence"],
        "authenticated": checked["auth"]["type"] == "hmac",
        "tlvs": list(checked["tlvs"]),
        "digest": pdu_digest(raw),
    }