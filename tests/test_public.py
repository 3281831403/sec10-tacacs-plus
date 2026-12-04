"""Public smoke tests for TACACS+ authorization."""

from __future__ import annotations

import pytest

from tacacsp import (
    authorize,
    evaluate,
    mask_body,
    normalize_session,
    parse_argv,
    parse_header,
    parse_user,
    session_step,
)

KEY = "tacacs-key-1"
HEADER = "version=192; type=author; seq=3; flags=1; session=7; length=48"
WIDE = "version=193; type=author; seq=5; flags=0; session=305419896; length=32"
PLAIN = "user=alice,service=shell,cmd=show-version"
BODY = ("040b27369c071977434eacdbf3dca3d7de07d4504f0008b4e0355572383cce39"
        "95e9a139f416ddbee4")
DENY_BODY = "040b27369c071977434eaccbfbcae8ccd80e864243"
RULES = (("deny", "reload"), ("permit", "show"))
CTX = {"state": "continued", "event": "pass", "key": KEY, "user": "alice",
       "rules": RULES, "plain": PLAIN}


def test_header_fields_and_ranges() -> None:
    header = parse_header(HEADER)
    assert header["fields"] == ("flags", "length", "seq", "session", "type",
                                "version")
    assert (header["version"], header["type"], header["seq"], header["flags"]) == (
        192, "author", 3, 1)
    assert header["session"] == 7
    assert parse_header(HEADER.replace("version=192", "version=193"))["version"] == 193
    assert parse_header(HEADER.replace("flags=1", "flags=15"))["flags"] == 15
    assert parse_header(HEADER.replace("length=48", "length=65535"))["length"] == 65535
    for bad in (
        HEADER.replace("version=192", "version=191"),
        HEADER.replace("type=author", "type=authorize"),
        HEADER.replace("seq=3", "seq=0"),
        HEADER.replace("flags=1", "flags=16"),
        HEADER.replace("length=48", "length=65536"),
        HEADER.replace("length=48", "length=-1"),
        HEADER.replace("session=7", "session=07"),
        HEADER.replace("session=7", "session=4294967296"),
        HEADER + "; extra=1",
    ):
        with pytest.raises(ValueError):
            parse_header(bad)


def test_session_spelling_and_bounds() -> None:
    assert normalize_session(7) == 7
    assert normalize_session("4294967295") == 4294967295
    assert normalize_session(" 12 ") == 12
    for bad in (0, 4294967296, "07", "00", "0", "-1", "1.5", True, None):
        with pytest.raises(ValueError):
            normalize_session(bad)


def test_body_mask_pad_chain() -> None:
    header = parse_header(HEADER)
    assert mask_body(KEY, header, "00" * 16) == "71784244a166751e202b80a896aed5be"
    assert mask_body(KEY, header, "71784244a166751e202b80a896aed5be") == "00" * 16
    wide = parse_header(WIDE)
    assert mask_body(KEY, wide, "ab" * 32) == (
        "63b5ab568f6f43775bf60dfb40b354e6f7366540a8f4395a410af50c2c00db71")
    assert mask_body(KEY, wide, "ab" * 32) == mask_body(KEY, dict(wide), "ab" * 32)
    with pytest.raises(ValueError):
        mask_body("short", header, "00" * 16)
    with pytest.raises(ValueError):
        mask_body(KEY, header, "0" * 15)
    with pytest.raises(ValueError):
        mask_body(KEY, header, "zz")


def test_argv_and_rule_order() -> None:
    argv = parse_argv("user=alice,service=shell,cmd=show-version")
    assert argv == (("user", "alice"), ("service", "shell"),
                    ("cmd", "show-version"))
    assert parse_argv("user=alice,cmd") == (("user", "alice"), ("cmd", None))
    assert parse_user("Alice") == "alice"
    assert authorize(argv, RULES) == ("permit", 1)
    assert authorize(parse_argv("user=alice,cmd=reload"),
                     (("permit", "show"), ("deny", "reload"))) == ("deny", 1)
    assert authorize(parse_argv("user=alice,cmd=debug"), RULES) == ("deny", -1)
    assert authorize(parse_argv("user=alice,cmd=show-version"),
                     (("permit", "show"), ("deny", "show"))) == ("permit", 0)
    with pytest.raises(ValueError):
        parse_argv("user=alice,cmd=show,cmd=reload")
    with pytest.raises(ValueError):
        parse_argv("user=alice,")
    with pytest.raises(ValueError):
        parse_argv(",".join("a%d=1" % n for n in range(1, 10)))


def test_session_ladder_and_final_states() -> None:
    assert session_step("idle", "start") == "started"
    assert session_step("started", "continue") == "continued"
    assert session_step("continued", "pass") == "passed"
    assert session_step("started", "fail") == "failed"
    assert session_step("continued", "fail") == "failed"
    for event in ("start", "continue", "pass", "fail"):
        with pytest.raises(ValueError):
            session_step("passed", event)
        with pytest.raises(ValueError):
            session_step("failed", event)
    with pytest.raises(ValueError):
        session_step("idle", "continue")
    out = evaluate(HEADER, BODY, dict(CTX))
    assert out == {
        "verdict": "allow",
        "stage": "settle",
        "reason": "",
        "version": 192,
        "seq": 3,
        "session": 7,
        "user": "alice",
        "mask_ok": True,
        "rule": 1,
        "state": "passed",
    }
    denied = evaluate(HEADER, DENY_BODY, dict(CTX, plain="user=alice,cmd=reload"))
    assert denied["stage"] == "policy"
    assert denied["reason"] == "denied"
    assert denied["rule"] == 0
    assert denied["mask_ok"] is True
    assert evaluate(HEADER, BODY, dict(CTX, plain="user=alice,cmd=reload"))[
        "reason"] == "bad_body"
    assert evaluate(HEADER.replace("type=author", "type=authen"), BODY,
                    dict(CTX))["stage"] == "type"
    assert evaluate(HEADER, BODY, dict(CTX, state="idle"))["reason"] == "event_mismatch"