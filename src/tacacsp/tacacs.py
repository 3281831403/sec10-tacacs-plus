"""TACACS+ authorization: header, body masking, argv policy and session.

A header is a semicolon separated key value string carrying ``version``,
``type``, ``seq``, ``flags``, ``session`` and ``length``.  The body is a hex
string masked with an MD5 pad derived from the session id, the key, the
version and the sequence number.  Cleartext argv is a comma separated list of
``name=value`` tokens.

``evaluate`` walks parse, type, seq, mask, argv, user, policy, state and
settle.
"""

from __future__ import annotations

import hashlib

VERSION = "1"
MAX_FIELDS = 6
MAX_SEQ = 255
SEQ_MIN = 1
MAX_FLAGS = 15
MAX_SESSION = 4294967295
SESSION_MIN = 1
MAX_LENGTH = 65535
MAX_ARGS = 8
MIN_KEY = 8
MAX_KEY = 64
VERSIONS = (192, 193)
TYPES = ("acct", "authen", "author")
STATES = ("idle", "started", "continued", "passed", "failed")
EVENTS = ("start", "continue", "pass", "fail")
TERMINAL = ("passed", "failed")
_HEADER = ("version", "type", "seq", "flags", "session", "length")
_NAME_CHARS = set("abcdefghijklmnopqrstuvwxyz0123456789.-_")
_VALUE_CHARS = set("abcdefghijklmnopqrstuvwxyz0123456789._-/:")
_USER_CHARS = set("abcdefghijklmnopqrstuvwxyz0123456789._-")
_HEX = set("0123456789abcdef")
_TRANSITIONS = {
    ("idle", "start"): "started",
    ("started", "continue"): "continued",
    ("continued", "pass"): "passed",
    ("started", "fail"): "failed",
    ("continued", "fail"): "failed",
}
_NEED_STATE = {
    "start": ("idle",),
    "continue": ("started",),
    "pass": ("continued",),
    "fail": ("started", "continued"),
}
_ERROR = "invalid tacacs header"
_EMPTY = {
    "verdict": "none",
    "stage": "parse",
    "reason": "malformed",
    "version": None,
    "seq": None,
    "session": None,
    "user": None,
    "mask_ok": False,
    "rule": None,
    "state": None,
}


def _fields(text):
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
    return fields, tuple(sorted(seen))


def _number(text, maximum):
    if not isinstance(text, str) or not text.isdigit():
        raise ValueError(_ERROR)
    if len(text) > 1 and text[0] == "0":
        raise ValueError(_ERROR)
    value = int(text)
    if not 0 <= value <= maximum:
        raise ValueError(_ERROR)
    return value


def normalize_session(value):
    """Return the session id as an integer inside the valid range."""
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
    if not SESSION_MIN <= number <= MAX_SESSION:
        raise ValueError(_ERROR)
    return number


def parse_header(text):
    """Return one header with checked version, type, sequence and length."""
    fields, seen = _fields(text)
    if set(fields) != set(_HEADER):
        raise ValueError(_ERROR)
    version = _number(fields["version"], 255)
    if version not in VERSIONS:
        raise ValueError(_ERROR)
    kind = fields["type"].lower()
    if kind not in TYPES:
        raise ValueError(_ERROR)
    seq = _number(fields["seq"], MAX_SEQ)
    if seq < SEQ_MIN:
        raise ValueError(_ERROR)
    flags = _number(fields["flags"], MAX_FLAGS)
    session = normalize_session(fields["session"])
    length = _number(fields["length"], MAX_LENGTH)
    return {
        "version": version,
        "type": kind,
        "seq": seq,
        "flags": flags,
        "session": session,
        "length": length,
        "fields": seen,
    }


def mask_body(key, header, body):
    """Return the hex body masked or unmasked by the MD5 pad chain."""
    if not isinstance(key, str) or not MIN_KEY <= len(key) <= MAX_KEY:
        raise ValueError(_ERROR)
    if not isinstance(header, dict):
        raise ValueError(_ERROR)
    if not isinstance(body, str) or len(body) % 2 or not set(body.lower()) <= _HEX:
        raise ValueError(_ERROR)
    pool = (str(header["session"]) + key + str(header["version"]) +
            str(header["seq"])).encode("utf-8")
    raw = bytearray(bytes.fromhex(body))
    start = 0
    index = 0
    while start < len(raw):
        digest = hashlib.md5(pool + bytes((index,))).digest()
        for offset in range(min(16, len(raw) - start)):
            raw[start + offset] ^= digest[offset]
        start += 16
        index += 1
    return raw.hex()


def parse_user(value):
    """Return the lower case user name, or raise when unusable."""
    if not isinstance(value, str):
        raise ValueError(_ERROR)
    text = value.strip().lower()
    if not 1 <= len(text) <= 32:
        raise ValueError(_ERROR)
    if text[0] not in "abcdefghijklmnopqrstuvwxyz":
        raise ValueError(_ERROR)
    for char in text:
        if char not in _USER_CHARS:
            raise ValueError(_ERROR)
    return text


def parse_argv(text):
    """Return the ordered argv pairs, rejecting repeats and bad tokens."""
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    if text == "":
        return ()
    items = []
    names = []
    for part in (item.strip() for item in text.split(",")):
        if not part:
            raise ValueError(_ERROR)
        name, separator, value = part.partition("=")
        name = name.strip().lower()
        if not name or len(name) > 24:
            raise ValueError(_ERROR)
        for char in name:
            if char not in _NAME_CHARS:
                raise ValueError(_ERROR)
        if separator:
            value = value.strip()
            if not 1 <= len(value) <= 32:
                raise ValueError(_ERROR)
            for char in value:
                if char not in _VALUE_CHARS:
                    raise ValueError(_ERROR)
            pair = (name, value)
        else:
            pair = (name, None)
        if name in names:
            raise ValueError(_ERROR)
        names.append(name)
        items.append(pair)
    if len(items) > MAX_ARGS:
        raise ValueError(_ERROR)
    return tuple(items)


def authorize(argv, rules):
    """Return the action and the index of the first matching rule."""
    if not isinstance(rules, (tuple, list)) or not rules:
        raise ValueError(_ERROR)
    for rule in rules:
        if not isinstance(rule, tuple) or len(rule) != 2:
            raise ValueError(_ERROR)
        action, verb = rule
        if action not in ("deny", "permit"):
            raise ValueError(_ERROR)
        if not isinstance(verb, str) or not verb:
            raise ValueError(_ERROR)
    command = None
    for pair in argv:
        if not isinstance(pair, tuple) or len(pair) != 2:
            raise ValueError(_ERROR)
        if pair[0] == "cmd":
            if pair[1] is None:
                raise ValueError(_ERROR)
            command = pair[1]
    if command is None:
        raise ValueError(_ERROR)
    for index, (action, verb) in enumerate(rules):
        if command == verb or command.startswith(verb + "-"):
            return action, index
    return "deny", -1


def session_step(state, event):
    """Return the successor authorization state; passed and failed are final."""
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


def evaluate(text, body_hex, ctx):
    """Walk the ordered stages and return one atomic authorization verdict."""
    result = dict(_EMPTY)
    try:
        header = parse_header(text)
        state = ctx["state"]
        event = ctx["event"]
        key = ctx["key"]
        user = parse_user(ctx["user"])
        rules = ctx["rules"]
        plain = ctx["plain"]
    except (ValueError, KeyError, TypeError):
        return result
    if state not in STATES or event not in EVENTS:
        return result
    result["state"] = state
    result["version"] = header["version"]
    result["seq"] = header["seq"]
    result["session"] = header["session"]
    result["stage"] = "type"
    result["reason"] = "bad_type"
    if header["type"] != "author":
        return result
    result["stage"] = "seq"
    result["reason"] = "bad_seq"
    if header["seq"] % 2 == 0:
        return result
    result["stage"] = "mask"
    result["reason"] = "bad_body"
    try:
        unmasked = mask_body(key, header, body_hex)
    except (ValueError, KeyError, TypeError):
        return result
    try:
        cleartext = bytes.fromhex(unmasked).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return result
    if cleartext != plain:
        return result
    result["mask_ok"] = True
    result["stage"] = "argv"
    result["reason"] = "malformed"
    try:
        argv = parse_argv(cleartext)
    except (ValueError, TypeError):
        return result
    result["stage"] = "user"
    result["reason"] = "user_mismatch"
    command_user = None
    for name, value in argv:
        if name == "user":
            command_user = value
    if command_user != user:
        return result
    result["user"] = command_user
    result["stage"] = "policy"
    result["reason"] = "denied"
    try:
        action, index = authorize(argv, rules)
    except (ValueError, KeyError, TypeError):
        return result
    result["rule"] = index
    if action != "permit":
        return result
    result["stage"] = "state"
    result["reason"] = "event_mismatch"
    if state not in _NEED_STATE[event]:
        return result
    result["stage"] = "transition"
    result["reason"] = "bad_transition"
    try:
        settled = session_step(state, event)
    except ValueError:
        return result
    result["state"] = settled
    result["stage"] = "settle"
    result["reason"] = ""
    result["verdict"] = "allow"
    return result


__all__ = [
    "VERSION",
    "MAX_SEQ",
    "MAX_FLAGS",
    "MAX_SESSION",
    "MAX_LENGTH",
    "MAX_ARGS",
    "VERSIONS",
    "TYPES",
    "STATES",
    "EVENTS",
    "normalize_session",
    "parse_header",
    "mask_body",
    "parse_user",
    "parse_argv",
    "authorize",
    "session_step",
    "evaluate",
]