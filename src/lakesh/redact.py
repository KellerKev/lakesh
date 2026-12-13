"""Credential redaction — one place that knows what a secret looks like.

Two consumers, with different stakes:

* The CLI's `config show` / `profiles show`, which advertise "secrets
  redacted" and are read by a human.
* The MCP server's `list_profiles` and every tool's error payload, which
  are read by an LLM. Whatever goes out there lands in a model's context
  and in whatever transcript or telemetry sits behind it, so a leak is
  not recoverable by deleting a scrollback buffer.

For several ADBC drivers the connection URI *is* the credential — a
gosnowflake DSN is `USER:PAT@ACCOUNT`, a libpq URI is
`postgresql://user:password@host/db` — so printing `profile.uri`
verbatim ships a live token. `redact_uri` is the fix; `scrub` is the
backstop for free text (driver errors love to quote the whole DSN).
"""
from __future__ import annotations

import re
from typing import TYPE_CHECKING, Iterable

if TYPE_CHECKING:  # pragma: no cover - typing only
    from .config import Profile

MASK = "***"

# What a credential-shaped option key looks like. Deliberately broad: a
# false positive costs a human one `grep` in their own config file, a
# false negative ships a token to a model.
SECRET_OPTION_RE = re.compile(r"password|secret|token|key|passcode", re.IGNORECASE)

# A libpq keyword/value DSN (`dbname=lake host=/tmp password=hunter2`) —
# no userinfo to split on, so it needs its own pass. DuckLake profiles
# authenticate this way.
_LIBPQ_PAIR_RE = re.compile(r"(\S+?)=(\S*)")


def redact_option(key: str, value: str) -> str:
    """Mask a value whose *key* looks credential-shaped."""
    return MASK if SECRET_OPTION_RE.search(key) else value


def _split_userinfo(uri: str) -> tuple[str, str | None, str]:
    """(scheme_with_sep, userinfo or None, host_and_tail).

    Handles both `scheme://…` URIs and bare DSNs like the gosnowflake
    `USER:PAT@ACCOUNT/db?role=R`, which carry no scheme at all.

    The userinfo ends at the LAST '@' — that is how gosnowflake parses its
    own DSN, and it is the only reading that survives real tokens: a PAT
    is base64 and can contain '/' or '=', and a Snowflake login name is
    often an email with an '@' of its own. Cutting at the first '/' or '?'
    instead (the RFC 3986 authority) left those tokens unmasked. For a
    `scheme://` URI the search stops at the query, so an '@' inside a
    query parameter is not mistaken for credentials.
    """
    scheme, sep, rest = uri.partition("://")
    if not sep:
        scheme, rest = "", uri
        at = rest.rfind("@")
    else:
        stops = [i for i in (rest.find("?"), rest.find("#")) if i != -1]
        at = rest.rfind("@", 0, min(stops) if stops else len(rest))
    if at == -1:
        return f"{scheme}{sep}", None, rest
    return f"{scheme}{sep}", rest[:at], rest[at + 1:]


def _host_and_tail(after: str) -> tuple[str, str]:
    cut = min([i for i in (after.find(c) for c in "/?#") if i != -1] or [len(after)])
    return after[:cut], after[cut:]


def _redact_query(tail: str) -> str:
    """Mask credential-shaped query params (`?sslpassword=…&token=…`)."""
    if not tail.startswith("?") and "?" not in tail:
        return tail
    path, sep, query = tail.partition("?")
    if not sep:
        return tail
    parts = []
    for part in query.split("&"):
        key, eq, _value = part.partition("=")
        parts.append(f"{key}{eq}{MASK}" if eq and SECRET_OPTION_RE.search(key) else part)
    return f"{path}{sep}{'&'.join(parts)}"


def _redact_libpq(dsn: str) -> str:
    return _LIBPQ_PAIR_RE.sub(
        lambda m: f"{m.group(1)}={MASK}" if SECRET_OPTION_RE.search(m.group(1))
        else m.group(0),
        dsn,
    )


def _libpq_password(dsn: str) -> str | None:
    for key, value in _LIBPQ_PAIR_RE.findall(dsn):
        if SECRET_OPTION_RE.search(key) and value:
            return value
    return None


# A libpq keyword/value DSN begins with `keyword=`. Merely containing '='
# is not enough: a gosnowflake DSN whose PAT carries base64 '=' padding
# (`ME:abc==@acct`) contains one too, and misreading it as libpq left the
# token unmasked.
_LIBPQ_HEAD_RE = re.compile(r"\s*[A-Za-z_]\w*\s*=")


def _looks_libpq(uri: str) -> bool:
    return "://" not in uri and bool(_LIBPQ_HEAD_RE.match(uri))


def redact_uri(uri: str) -> str:
    """Strip the userinfo password and credential-shaped query params.

    Keeps the username and host: those identify the connection without
    authenticating it, and dropping them makes the output useless for
    the debugging it exists to support.
    """
    if not uri:
        return uri
    if _looks_libpq(uri):
        return _redact_libpq(uri)

    prefix, userinfo, after = _split_userinfo(uri)
    head = ""
    if userinfo is not None:
        user, colon, _password = userinfo.partition(":")
        head = f"{user}:{MASK}@" if colon else f"{userinfo}@"
    host, tail = _host_and_tail(after)
    return f"{prefix}{head}{host}{_redact_query(tail)}"


def uri_password(uri: str) -> str | None:
    """The password `redact_uri` would mask, so callers can build a
    deny-list for `scrub`. None when the URI carries no password."""
    if not uri:
        return None
    if _looks_libpq(uri):
        return _libpq_password(uri)
    _prefix, userinfo, _after = _split_userinfo(uri)
    if userinfo is None:
        return None
    _user, colon, password = userinfo.partition(":")
    return password if colon and password else None


def _query_secrets(uri: str | None) -> list[str]:
    """Credential-shaped query-param values (`?password=…`), which
    `redact_uri` masks for display but `uri_password` does not return."""
    if not uri or _looks_libpq(uri):
        return []
    _prefix, _userinfo, after = _split_userinfo(uri)
    _path, sep, query = after.partition("?")
    if not sep:
        return []
    out = []
    for part in query.split("#", 1)[0].split("&"):
        key, eq, value = part.partition("=")
        if eq and value and SECRET_OPTION_RE.search(key):
            out.append(value)
    return out


def profile_secrets(profile: "Profile") -> set[str]:
    """Every literal credential the profile carries, for `scrub`."""
    secrets: set[str] = set()

    def add(value: str | None) -> None:
        # One- and two-character "secrets" would turn scrubbed text into
        # confetti; a real credential is never that short.
        if value and len(value) > 3:
            secrets.add(value)

    add(uri_password(profile.uri))
    add(uri_password(profile.postgres_dsn))
    add(_libpq_password(profile.postgres_dsn) if profile.postgres_dsn else None)
    for value in _query_secrets(profile.uri) + _query_secrets(profile.postgres_dsn):
        add(value)
    for key, value in profile.options.items():
        if SECRET_OPTION_RE.search(key):
            add(value)
    add(profile.s3.secret_key)
    add(profile.s3.session_token)
    add(profile.oauth.client_secret)
    signing = getattr(profile, "signing", None)
    if signing is not None:
        # The key itself, not just the path: a driver error can quote a
        # statement, and a signing key that reaches an error string has
        # already left the machine.
        add(_signing_secret(profile, signing))
    return secrets


# Signing-key lookups that FAILED, so the scrub path does not retry them
# on every config load: an unreachable keychain waits up to 15s per try.
# Successes are cached in attest; this only remembers failures. Minting
# does not consult it, so a real signing attempt still retries and
# surfaces its own error.
_UNREADABLE_SIGNING_KEYS: set[tuple] = set()


def _signing_secret(profile: "Profile", signing) -> str | None:
    ref = (profile.name, getattr(signing, "key_file", None),
           getattr(signing, "key_env", None),
           getattr(signing, "key_keychain", None))
    if ref in _UNREADABLE_SIGNING_KEYS:
        return None
    try:
        from .attest import load_private_key

        return load_private_key(profile)[1]
    except Exception:
        # Only the keychain is slow; a file or env var is cheap to re-check
        # and may legitimately appear later in the process.
        if getattr(signing, "key_keychain", None):
            _UNREADABLE_SIGNING_KEYS.add(ref)
        return None                         # the caller's problem, not ours


def scrub(text: str, secrets: Iterable[str]) -> str:
    """Replace literal secret values wherever they appear in free text.

    The path this closes: a failed ATTACH or a driver error quotes the
    whole statement, DSN inline, and that string is what we hand back to
    the caller.
    """
    for secret in secrets:
        if secret:
            text = text.replace(secret, MASK)
    return text
