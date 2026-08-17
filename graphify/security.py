# Security helpers - URL validation, safe fetch, path guards, label sanitisation
from __future__ import annotations

import hashlib
import html
import http.client
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import ipaddress
import socket

from graphify.paths import GRAPHIFY_OUT, GRAPHIFY_OUT_NAME

_ALLOWED_SCHEMES = {"http", "https"}
_MAX_FETCH_BYTES = 52_428_800   # 50 MB hard cap for binary downloads
_MAX_TEXT_BYTES  = 10_485_760   # 10 MB hard cap for HTML / text

# Graph-load memory-bomb cap: reject .json files larger than this before
# JSON-parsing them into a dict. Without this, a multi-gigabyte (or
# specifically crafted) graph.json can exhaust process memory during
# json.loads + node_link_graph rehydration.
# Default fallback cap. Kept as a module-level constant so the value is
# discoverable and so existing callers/tests that reference it directly keep
# working; the effective cap is resolved at call time by
# ``_max_graph_file_bytes`` (which lets ``GRAPHIFY_MAX_GRAPH_BYTES`` override it).
_MAX_GRAPH_FILE_BYTES = 512 * 1024 * 1024   # 512 MiB


def _max_graph_file_bytes() -> int:
    """Return the graph.json size cap in bytes.

    Honors the ``GRAPHIFY_MAX_GRAPH_BYTES`` environment variable so users with
    large codebases can raise the limit without editing source. The value may
    be plain bytes (``671088640``) or carry an ``MB`` / ``GB`` suffix
    (``640MB``, ``2GB`` — case-insensitive, binary multipliers: ``MB`` is
    1024*1024 and ``GB`` is 1024*1024*1024, i.e. MiB / GiB).
    Falls back to ``_MAX_GRAPH_FILE_BYTES`` (512 MiB) when the env var is unset,
    blank, or unparseable.

    Read fresh on every call so the env var can be set before import and still
    take effect.
    """
    raw = os.environ.get("GRAPHIFY_MAX_GRAPH_BYTES", "").strip()
    if not raw:
        return _MAX_GRAPH_FILE_BYTES
    text = raw.upper()
    multiplier = 1
    if text.endswith("GB"):
        multiplier = 1024 * 1024 * 1024
        text = text[:-2].strip()
    elif text.endswith("MB"):
        multiplier = 1024 * 1024
        text = text[:-2].strip()
    try:
        value = int(text)
    except ValueError:
        return _MAX_GRAPH_FILE_BYTES
    if value <= 0:
        return _MAX_GRAPH_FILE_BYTES
    return value * multiplier

# AWS metadata, link-local, and common cloud metadata endpoints
_BLOCKED_HOSTS = {"metadata.google.internal", "metadata.google.com"}

# RFC 6598 Shared Address Space (CGN) -- is_private misses this on Python <3.11
_CGN_NETWORK = ipaddress.ip_network("100.64.0.0/10")

# RFC 6052 NAT64 Well-Known Prefix -- is_reserved=True in Python but these embed
# public IPv4 addresses and are legitimate public internet traffic, not SSRF vectors.
_NAT64_WKP = ipaddress.ip_network("64:ff9b::/96")


# ---------------------------------------------------------------------------
# URL validation
# ---------------------------------------------------------------------------

def _ip_is_blocked(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True if *ip* falls in a private/reserved/internal range.

    Shared by validate_url (pre-flight DNS check) and the SSRF-guarded
    connection classes (connect-time check) so both use identical logic.
    NAT64 well-known-prefix addresses are unwrapped to their embedded IPv4
    before the check, since those carry legitimate public traffic.
    """
    # For NAT64 addresses, check the embedded IPv4 instead of the wrapper
    if isinstance(ip, ipaddress.IPv6Address) and ip in _NAT64_WKP:
        ip = ipaddress.ip_address(int(ip) & 0xFFFFFFFF)
    return (
        ip.is_private
        or ip.is_reserved
        or ip.is_loopback
        or ip.is_link_local
        or ip in _CGN_NETWORK
    )


def validate_url(url: str) -> str:
    """Raise ValueError if *url* is not http or https, or targets a private/internal IP.

    Blocks file://, ftp://, data:, and any other scheme that could be used
    for SSRF or local file access. Also blocks requests to private/reserved
    IP ranges (127.x, 10.x, 169.254.x, etc.) and cloud metadata endpoints
    to prevent SSRF in cloud environments.
    """
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme.lower() not in _ALLOWED_SCHEMES:
        raise ValueError(
            f"Blocked URL scheme '{parsed.scheme}' - only http and https are allowed. "
            f"Got: {url!r}"
        )

    hostname = parsed.hostname
    if hostname:
        # Block known cloud metadata hostnames
        if hostname.lower() in _BLOCKED_HOSTS:
            raise ValueError(
                f"Blocked cloud metadata endpoint '{hostname}'. "
                f"Got: {url!r}"
            )

        # Resolve hostname and block private/reserved IP ranges
        try:
            infos = socket.getaddrinfo(hostname, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
            for info in infos:
                addr = info[4][0]
                ip = ipaddress.ip_address(addr)
                if _ip_is_blocked(ip):
                    raise ValueError(
                        f"Blocked private/internal IP {addr} (resolved from '{hostname}'). "
                        f"Got: {url!r}"
                    )
        except socket.gaierror as exc:
            raise ValueError(
                f"DNS resolution failed for '{hostname}': {exc}. Got: {url!r}"
            ) from exc

    return url


# ---------------------------------------------------------------------------
# SSRF-guarded connections
#
# Instead of monkey-patching the process-global socket.getaddrinfo (a
# non-thread-safe TOCTOU hazard when multiple fetches run concurrently),
# we subclass the HTTP(S) connection so each connection resolves DNS exactly
# once, validates the resulting IP, and then connects to that exact IP. There
# is no second resolution, so a DNS-rebind attack cannot swap in a private
# address (e.g. 169.254.169.254) between validation and connection.
# ---------------------------------------------------------------------------


def _resolve_and_validate(host: str, port: int) -> tuple[int, str]:
    """Resolve *host* once and return (family, validated_ip) for the first
    address that is not in a blocked range.

    Raises OSError if every resolved address is private/reserved/internal,
    matching the failure mode urllib/http.client expect from connect().
    """
    infos = socket.getaddrinfo(host, port, socket.AF_UNSPEC, socket.SOCK_STREAM)
    for family, _type, _proto, _canon, sockaddr in infos:
        addr = sockaddr[0]
        try:
            ip = ipaddress.ip_address(addr)
        except ValueError:
            continue
        if _ip_is_blocked(ip):
            raise OSError(
                f"SSRF blocked: IP {addr} resolved from '{host}' is private/reserved"
            )
        return family, addr
    raise OSError(f"SSRF blocked: no usable address resolved from '{host}'")


class _SSRFGuardedHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection that resolves + validates DNS once, then connects to the
    exact validated IP (no second resolution = no DNS-rebind TOCTOU)."""

    def connect(self) -> None:
        family, ip = _resolve_and_validate(self.host, self.port)
        self.sock = socket.create_connection(
            (ip, self.port),
            self.timeout,
            self.source_address,
        )
        if self._tunnel_host:
            self._tunnel()


class _SSRFGuardedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection variant of _SSRFGuardedHTTPConnection.

    Connects to the validated IP but performs the TLS handshake with
    server_hostname set to the original hostname so SNI / certificate
    validation work correctly (validating against the IP would break TLS).
    """

    def connect(self) -> None:
        family, ip = _resolve_and_validate(self.host, self.port)
        sock = socket.create_connection(
            (ip, self.port),
            self.timeout,
            self.source_address,
        )
        if self._tunnel_host:
            self.sock = sock
            self._tunnel()
            sock = self.sock
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


class _SSRFGuardedHTTPHandler(urllib.request.HTTPHandler):
    """urllib handler that routes http:// through _SSRFGuardedHTTPConnection."""

    def http_open(self, req):
        return self.do_open(_SSRFGuardedHTTPConnection, req)


class _SSRFGuardedHTTPSHandler(urllib.request.HTTPSHandler):
    """urllib handler that routes https:// through _SSRFGuardedHTTPSConnection."""

    def https_open(self, req):
        return self.do_open(_SSRFGuardedHTTPSConnection, req)


class _NoFileRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Redirect handler that re-validates every redirect target.

    Prevents open-redirect SSRF attacks where an http:// URL redirects
    to file:// or an internal address.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        validate_url(newurl)          # raises ValueError if scheme is wrong
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _build_opener() -> urllib.request.OpenerDirector:
    # build_opener replaces the default HTTP(S)Handlers with our SSRF-guarded
    # subclasses, so every connection resolves+validates DNS once and connects
    # to that exact IP. Thread-safe: no process-global state is mutated.
    return urllib.request.build_opener(
        _SSRFGuardedHTTPHandler,
        _SSRFGuardedHTTPSHandler,
        _NoFileRedirectHandler,
    )


# ---------------------------------------------------------------------------
# Safe fetch
# ---------------------------------------------------------------------------

def safe_fetch(url: str, max_bytes: int = _MAX_FETCH_BYTES, timeout: int = 30) -> bytes:
    """Fetch *url* and return raw bytes.

    Protections applied:
    - URL scheme validated (http / https only)
    - Redirects re-validated via _NoFileRedirectHandler
    - Response body capped at *max_bytes* (streaming read)
    - Non-2xx status raises urllib.error.HTTPError
    - Network errors propagate as urllib.error.URLError / OSError

    Raises:
        ValueError        - disallowed scheme or redirect target
        urllib.error.HTTPError  - non-2xx HTTP status
        urllib.error.URLError   - DNS / connection failure
        OSError               - size cap exceeded
    """
    validate_url(url)
    opener = _build_opener()
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 graphify/1.0"})

    with opener.open(req, timeout=timeout) as resp:
        # urllib raises HTTPError for non-2xx when using urlopen directly;
        # with a custom opener we check manually to be safe.
        status = getattr(resp, "status", None) or getattr(resp, "code", None)
        if status is not None and not (200 <= status < 300):
            raise urllib.error.HTTPError(url, status, f"HTTP {status}", {}, None)

        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = resp.read(65_536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise OSError(
                    f"Response from {url!r} exceeds size limit "
                    f"({max_bytes // 1_048_576} MB). Aborting download."
                )
            chunks.append(chunk)

    return b"".join(chunks)


def safe_fetch_text(url: str, max_bytes: int = _MAX_TEXT_BYTES, timeout: int = 15) -> str:
    """Fetch *url* and return decoded text (UTF-8, replacing bad bytes).

    Wraps safe_fetch with tighter defaults for HTML / text content.
    """
    raw = safe_fetch(url, max_bytes=max_bytes, timeout=timeout)
    return raw.decode("utf-8", errors="replace")


# ---------------------------------------------------------------------------
# Path validation
# ---------------------------------------------------------------------------

def validate_graph_path(path: str | Path, base: Path | None = None) -> Path:
    """Resolve *path* and verify it stays inside *base*.

    *base* defaults to the `graphify-out` directory relative to CWD.
    Also requires the base directory to exist, so a caller cannot
    trick graphify into reading files before any graph has been built.

    Raises:
        ValueError  - path escapes base, or base does not exist
        FileNotFoundError - resolved path does not exist
    """
    if base is None:
        resolved_hint = Path(path).resolve()
        for candidate in [resolved_hint, *resolved_hint.parents]:
            if candidate.name == GRAPHIFY_OUT_NAME:
                base = candidate
                break
        if base is None:
            base = Path(GRAPHIFY_OUT).resolve()

    base = base.resolve()
    if not base.exists():
        raise ValueError(
            f"Graph base directory does not exist: {base}. "
            "Run /graphify first to build the graph."
        )

    resolved = Path(path).resolve()
    try:
        resolved.relative_to(base)
    except ValueError:
        raise ValueError(
            f"Path {path!r} escapes the allowed directory {base}. "
            "Only paths inside graphify-out/ are permitted."
        )

    if not resolved.exists():
        raise FileNotFoundError(f"Graph file not found: {resolved}")

    return resolved


def check_graph_file_size_cap(path: Path) -> None:
    """Reject *path* if its size exceeds the configured graph-file cap.

    Protects callers from memory bombs by failing fast before a multi-GiB
    graph.json is read into memory and JSON-parsed. Silently returns when
    ``path.stat()`` cannot be read — the caller's own existence/path check
    is expected to surface a clearer error in that case.

    The cap is resolved on every call via :func:`_max_graph_file_bytes`, so the
    ``GRAPHIFY_MAX_GRAPH_BYTES`` env var can be set before import and still
    apply.

    Raises:
        ValueError - file size exceeds the cap. The message includes the
        observed size, the cap, and how to raise the limit.
    """
    cap = _max_graph_file_bytes()
    try:
        size = path.stat().st_size
    except OSError:
        return
    if size > cap:
        raise ValueError(
            f"graph file {path} is {size:_d} bytes, exceeds {cap:_d}-byte cap\n"
            f"(set GRAPHIFY_MAX_GRAPH_BYTES=<bytes> or "
            f"GRAPHIFY_MAX_GRAPH_BYTES=<N>GB to raise the limit)"
        )


# ---------------------------------------------------------------------------
# Label sanitisation (mirrors code-review-graph's _sanitize_name pattern)
# ---------------------------------------------------------------------------

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_MAX_LABEL_LEN = 256


def sanitize_label(text: str | None) -> str:
    """Strip control characters and cap length.

    Safe for embedding in JSON data (inside <script> tags) and plain text.
    For direct HTML injection, wrap the result with html.escape().
    """
    if text is None:
        return ""
    text = _CONTROL_CHAR_RE.sub("", str(text))
    if len(text) > _MAX_LABEL_LEN:
        text = text[:_MAX_LABEL_LEN]
    return text


# ---------------------------------------------------------------------------
# Metadata sanitisation (recursive, bounded, HTML-safe)
# ---------------------------------------------------------------------------

_METADATA_MAX_VALUE_LEN = 512
_METADATA_MAX_LIST_ITEMS = 50


def _sanitize_metadata_string(value: object) -> str:
    """Return a control-character-free, HTML-escaped, bounded string."""
    text = _CONTROL_CHAR_RE.sub("", str(value))
    text = html.escape(text, quote=True)
    if len(text) > _METADATA_MAX_VALUE_LEN:
        text = text[:_METADATA_MAX_VALUE_LEN]
    return text  # html is imported at module level (line 5)


def _sanitize_metadata_value(value: object) -> object:
    """Sanitize a metadata value while preserving simple JSON-compatible types."""
    if isinstance(value, bool):
        # bool is a subclass of int — must be checked first to avoid coercion.
        return value
    if isinstance(value, str):
        return _sanitize_metadata_string(value)
    if isinstance(value, dict):
        return sanitize_metadata(value)
    if isinstance(value, (list, tuple)):
        return [_sanitize_metadata_value(item) for item in value[:_METADATA_MAX_LIST_ITEMS]]
    if isinstance(value, (int, float)) or value is None:
        return value
    return _sanitize_metadata_string(value)


def sanitize_metadata(metadata: Mapping[str, Any] | None) -> dict[str, object]:
    """Sanitize metadata keys and values before graph export.

    Metadata is less constrained than node labels: it can contain nested
    dicts, lists, source snippets, external index symbols, and docstring
    text. This helper keeps the data JSON-compatible, strips control
    characters, escapes HTML-sensitive characters in strings, caps long
    strings/lists, and drops entries whose key becomes empty after
    sanitization.
    """
    if metadata is None:
        return {}

    result: dict[str, object] = {}
    for key, value in metadata.items():
        clean_key = _sanitize_metadata_string(key)
        if not clean_key:
            continue
        result[clean_key] = _sanitize_metadata_value(value)
    return result


# ---------------------------------------------------------------------------
# Outbound secret redaction (semantic pass)
# ---------------------------------------------------------------------------
# The AST engine is local, but the semantic pass ships document text to whichever
# backend `detect_backend()` picks up from the environment.
#
# `_is_sensitive()` in detect.py already keeps credential FILES out of the corpus.
# It decides on the path and never reads the file, so what it cannot cover is a
# credential inside a file whose name carries no signal — deploy.md, ci.yaml, an
# onboarding PDF — and `DOC_EXTENSIONS` puts `.yaml`/`.yml` in the corpus by
# design. This is the complementary content-level layer: credential-shaped
# substrings are redacted where file text becomes prompt text, so a secret in a
# file that was legitimately kept never enters the request body.
#
# Two deliberate limits keep the rule from eating the corpus it protects:
#
#   * A redacted value is replaced by a short SHA-256 marker rather than deleted.
#     The same credential yields the same marker everywhere, so the graph keeps
#     "these two documents reference one thing" without keeping the thing.
#   * Only credential *shapes* are matched. Blanket URL / absolute-path redaction
#     was considered and rejected: a knowledge graph over docs is mostly links and
#     paths, and redacting those destroys the edges the graph exists to record.
#     Set ``GRAPHIFY_REDACT_STRICT=1`` for the aggressive high-entropy rule, which
#     also catches commit SHAs and checksums — correct for a paranoid run, wrong
#     as a default.

_REDACTION_MARKER_CHARS = 8

# Values that look like a secret assignment but carry no secret. Redacting these
# costs documentation meaning for no privacy gain: `password: <your-password>` in
# a README is instructions, not a credential.
# The tail may only be built from further placeholder words. A free tail such as
# `(?:[-_.][\w.\-]*)?` classified `password=my-Str0ngP4ssw0rd` and
# `api_key=test_9f8e7d6c5b4a39281706` as placeholders and waved real credentials
# straight through — the rule meant to protect documentation was the single
# largest source of leaks.
_PLACEHOLDER_WORD = (
    r"(?:your|my|our|the|example|examples|sample|placeholder|dummy|fake|"
    r"test|todo|tbd|changeme|change_me|redacted|none|null|nil|empty|"
    r"here|value|values|goes|string|pass|password|secret|token|key|user|username|"
    r"host|hostname|dbname|database|xxx+|yyy+|zzz+|\.\.\.)"
)
_PLACEHOLDER_VALUE_RE = re.compile(
    r"""(?ix)
    ^(?:
        """ + _PLACEHOLDER_WORD + r"""(?:[-_. ]""" + _PLACEHOLDER_WORD + r""")*
        (?:[-_.](?:token|key|secret|password|pass|credential|id|uri|url|name))*
      | <[^>]*>                     # <your-token-here>
      | \$\{[^}]*\}                 # ${API_TOKEN}
      | \{[A-Za-z_][A-Za-z0-9_]*\}  # {nonce} — подстановка f-строки и str.format;
                                    # значение подставляется в момент выполнения,
                                    # в тексте его нет
      | (?-i:\$[A-Z_][A-Z0-9_]*)    # $API_TOKEN — uppercase only, so that a real
                                    # value like $uperSecret2024 is not excused.
                                    # The (?-i:…) is load-bearing: the whole
                                    # pattern is case-insensitive, so a plain
                                    # [A-Z_] here matched lowercase as well and
                                    # excused exactly the value it must not.
      | %[A-Za-z_][A-Za-z0-9_]*%    # %API_TOKEN%
      | \{\{[^}]*\}\}               # {{ api_token }}
      | os\.environ.*
      | process\.env.*
      | System\.getenv.*
    )$
    """
)

# Private keys are the only multi-line shape here, so they are matched first:
# every later rule is line-bounded and would otherwise shred the body.
#
# The body is restricted to base64 and header characters rather than `.*?` under
# DOTALL. With a free body, a page of prose that merely MENTIONS the two markers
# — "the key starts with -----BEGIN PRIVATE KEY----- and ends with -----END
# PRIVATE KEY-----" — had everything between them deleted, and the report claimed
# a successful redaction. Verified on a TLS how-to: ten lines became nine.
# Restricting to base64 CHARACTERS was not enough — prose is made of those too,
# plus spaces. The body must be whole LINES that are either a long unbroken
# base64 run or an RFC 1421 header; English between two marker mentions is
# neither.
#
# Two shapes of a real key were rejected by the first version of this body, and
# both were measured, not imagined:
#
#   * The LAST base64 line is short — its length is whatever the key size leaves
#     over. Requiring 16+ characters on every line let a real key through: a
#     final line of 8 characters was not redacted, a final line of 4 was not
#     redacted, and only 16 was. Key size is not something the document author
#     chooses for us.
#   * An encrypted key carries `Proc-Type:` / `DEK-Info:` headers followed by a
#     BLANK line before the body. A body that admits no empty lines stopped at
#     that gap and matched nothing at all.
#
# The strictness that remains is the part that earns its keep: every non-empty
# body line must be a whole line of base64 or an RFC 1421 header, so English
# prose between two marker mentions is still not a key. At least one such line
# is required, so a blank line alone cannot open the body.
_PEM_LINE = r"[ \t]*(?:[A-Za-z0-9+/=]{16,}|[A-Za-z0-9\-]+:[^\r\n]*)[ \t]*\r?\n"
_PEM_BLANK = r"[ \t]*\r?\n"
_PEM_TAIL = r"(?:[ \t]*[A-Za-z0-9+/]{2,15}={0,2}[ \t]*\r?\n)?"
_PEM_BODY = (
    r"\s*(?:" + _PEM_BLANK + r"|" + _PEM_LINE + r")*"
    + _PEM_LINE
    + _PEM_TAIL
    + r"[ \t]*"
)
_PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----" + _PEM_BODY +
    r"-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----"
)

# A key that lost its footer — truncated by `_FILE_CHAR_CAP` or split by
# `bisect_slice` — is still a key. For a SEC1 EC key the first base64 line IS the
# private scalar, so "half the key survived" means full compromise.
_PEM_UNCLOSED_RE = re.compile(
    r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----"
    r"(?![\s\S]*?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY)"
    r"[\s\S]*"
)

# scheme://user:password@host — the password is the target; the host stays, since
# the host is a real edge in the graph. The user part is optional: `redis://:pw@`
# is the canonical Redis form, and requiring a username let it through.
_URL_CREDENTIALS_RE = re.compile(r"(?i)\b([a-z][a-z0-9+.\-]*://)([^\s/:@]*):([^\s/@]+)@")

# Vendor-issued tokens carry their own prefix, so they can be matched on shape
# alone with essentially no false-positive risk. Longest-prefix alternatives come
# first (`sk-ant-` before `sk-`).
_KNOWN_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_\-])(?:"
    r"A(?:KIA|SIA|GPA|IDA|ROA|IPA|NPA|NVA)[0-9A-Z]{16}"                  # AWS key id
    r"|github_pat_[A-Za-z0-9_]{22,255}"                                  # GitHub fine-grained
    r"|gh[pousr]_[A-Za-z0-9]{36,255}"                                    # GitHub classic
    r"|glpat-[A-Za-z0-9_\-]{20,}"                                        # GitLab
    r"|xox[abprs]-[A-Za-z0-9\-]{10,}"                                    # Slack
    r"|AIza[0-9A-Za-z_\-]{35}"                                           # Google
    r"|sk-ant-[A-Za-z0-9_\-]{20,}"                                       # Anthropic
    r"|sk-(?:proj-)?[A-Za-z0-9_\-]{20,}"                                 # OpenAI
    r"|[sr]k_(?:live|test)_[A-Za-z0-9]{16,}"                             # Stripe
    r"|eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}"    # JWT
    # Measured gap: of fourteen credential families written out in prose — with
    # no `name =` next to them, so only this rule can see them — eleven were not
    # matched at all. Each of the additions below carries a vendor-issued prefix,
    # which is why shape alone is enough and the false-positive risk is near zero.
    r"|npm_[A-Za-z0-9]{36,}"                                             # npm
    r"|pypi-[A-Za-z0-9_\-]{16,}"                                         # PyPI
    r"|SG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}"                     # SendGrid
    r"|dop_v1_[a-f0-9]{64}"                                              # DigitalOcean
    r"|hv[bsr]\.[A-Za-z0-9_\-]{24,}"                                     # HashiCorp Vault
    r"|shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}"                               # Shopify
    r"|sq0(?:atp|csp|idp)-[A-Za-z0-9_\-]{22,}"                           # Square
    r"|key-[0-9a-f]{32}"                                                 # Mailgun
    r"|[0-9]{8,10}:AA[A-Za-z0-9_\-]{32,}"                                # Telegram bot
    r"|[AS][CK][0-9a-fA-F]{32}"                                          # Twilio SID / key
    r")(?![A-Za-z0-9_\-])"
)

_SECRET_NAME = (
    # Bare `pass` is out of the vocabulary on purpose: with the corrected
# lookbehind it matched ordinary hyphenated English — `post-pass:` in a
# changelog became a redaction. `password`/`passwd`/`passphrase` carry the
# meaning; `pass` alone as a config key is rare enough to lose.
    r"(?:pass(?:word|wd|phrase)|secret|token|nonce|proof"
    # `account` covers the Azure storage form `AccountKey=…`, which has no vendor
    # prefix of its own and so was reachable by no rule at all.
    r"|(?:api|access|secret|private|signing|encryption|session|account)[_\-]?key"
    r"|(?:client|app|application)[_\-]?secret"
    r"|(?:auth|access|refresh|bearer|id|admin|api|app|user|session)[_\-]?token"
    r"|credentials?|authorization)"
)

# `name: value` / `name=value`, quoted or bare. The name and the separator are
# preserved so a YAML or TOML document keeps its structure — the model still sees
# that the key exists, only the value is gone.
#
# The bracketed forms are matched explicitly rather than left to the bare run:
# the bare run has to stop at `}` and `]` so it does not swallow the rest of an
# inline table, which would otherwise clip `${API_TOKEN}` to `${API_TOKEN` and
# defeat the placeholder check below.
# The lookbehind excludes only letters and digits. It used to exclude `_` and `-`
# as well, which blocked every prefixed name there is — DB_PASSWORD,
# AWS_SECRET_ACCESS_KEY, X-API-KEY, db-password, _authToken. Measured: eight of
# nine secrets in a realistic deploy.md reached the prompt while the counter
# reported two successful redactions. That single character class was the
# difference between a working rule and a decorative one.
#
# The name may carry a suffix (`SECRET_KEY_BASE`), the separator may be preceded
# by a closing quote (JSON) and may be followed by an auth scheme, because
# `Authorization: Bearer <token>` otherwise redacted the word "Bearer" and left
# the token — a leak reported as a success.
_SECRET_ASSIGNMENT_RE = re.compile(
    r"""(?ix)
    # No general lookbehind: PGPASSWORD and MYSQLPASSWORD glue the vocabulary
    # word to a prefix with no separator, and excluding word characters before
    # the name lost every one of them.
    #
    # `NO` is the single exception, and it was found in the wild: a sudoers line
    # `arxwerk ALL=(root) NOPASSWD: /usr/bin/systemctl restart …` had the command
    # path redacted, because NOPASSWD ends in the vocabulary word. Two characters
    # is the narrowest exclusion that covers it; `casino_password` is unaffected,
    # since what precedes the name there is `o_`, not `no`.
    (?<![Nn][Oo])
    (""" + _SECRET_NAME + r"""(?:[_\-]\w+)*)            # 1: name (+ _SUFFIX)
    ("?\s*[:=]\s*                                      # 2: separator
        (?:(?:Bearer|Basic|Digest|Token|SSWS)[ \t]+)?
    )
    (?![|>][+\-]?[ \t]*(?:\r?\n|$))                    # YAML block scalar: handled
                                                       # by its own rule below, and
                                                       # redacting the `|` alone
                                                       # both broke the YAML and
                                                       # left the secret in place
    (                                                  # 3: value
        "[^"\r\n]*"
      | '[^'\r\n]*'
      | \$\{[^}\r\n]*\}
      | \{\{[^}\r\n]*\}\}
      | %[A-Za-z_][A-Za-z0-9_]*%
      | <[^>\r\n]*>
      | [^\s)\]}\r\n]+
    )
    """
)

# `password: |` followed by indented lines — the secret lives below the key, so a
# line-bounded rule cannot see it at all.
_SECRET_BLOCK_RE = re.compile(
    r"""(?ix)
    (?<![A-Za-z0-9])
    (""" + _SECRET_NAME + r"""(?:[_\-]\w+)*)
    (\s*:\s*[|>][+\-]?[ \t]*\r?\n)
    ((?:[ \t]+\S[^\r\n]*\r?\n?)+)
    """
)

_MAC_ADDRESS_RE = re.compile(
    r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f:])"
)

# Opt-in only. 64 hex also matches a SHA-256 checksum and 48+ base64 matches many
# legitimate blobs, both of which are ordinary documentation content.
_HIGH_ENTROPY_RE = re.compile(
    r"(?<![A-Za-z0-9+/=_\-])(?:[0-9a-fA-F]{64,}|[A-Za-z0-9+/]{48,}={0,2})(?![A-Za-z0-9+/=_\-])"
)


_optout_announced = False


# ---------------------------------------------------------------------------
# Outbound image metadata
# ---------------------------------------------------------------------------
# Text redaction does not reach pixels, but it does not have to: what leaves with
# a photograph and is not visible in it lives in the metadata containers, and
# those are structured. A phone screenshot pasted into documentation carries the
# device model; a photograph carries GPS coordinates of wherever it was taken,
# which for a developer's desk is a home address. Nobody chose to send that, and
# nobody can see it in the image they attached.
#
# Stripping is done by walking the container, not by decoding the image: no
# dependency is added, nothing is re-encoded, and the pixels are byte-identical
# afterwards. Any surprise in the structure returns the original bytes untouched
# — a corrupted image would be a worse outcome than a retained EXIF block.

# APP1 carries EXIF and XMP, APP13 carries the Photoshop/IPTC block, COM is a
# free-text comment. APP0 (JFIF) and APP2 (ICC colour profile) are left alone:
# they are how the image renders, not what it remembers.
_JPEG_DROP = {0xE1: "APP1/Exif", 0xED: "APP13/IPTC", 0xFE: "COM"}
_JPEG_STANDALONE = {0x01, 0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7}
_PNG_DROP = {b"tEXt", b"zTXt", b"iTXt", b"eXIf", b"tIME"}
_PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


def _strip_jpeg(raw: bytes) -> "tuple[bytes, list[str]]":
    if not raw.startswith(b"\xff\xd8"):
        return raw, []
    out = bytearray(b"\xff\xd8")
    removed: list[str] = []
    i, n = 2, len(raw)
    while i < n:
        if raw[i] != 0xFF:
            return raw, []                       # expected a marker, found data
        while i < n and raw[i] == 0xFF:          # fill bytes are legal padding
            i += 1
        if i >= n:
            return raw, []
        marker = raw[i]
        i += 1
        if marker in _JPEG_STANDALONE:
            out += bytes((0xFF, marker))
            continue
        if marker == 0xD9:                       # EOI
            out += b"\xff\xd9"
            return bytes(out), removed
        if i + 2 > n:
            return raw, []
        seg_len = int.from_bytes(raw[i : i + 2], "big")
        if seg_len < 2 or i + seg_len > n:
            return raw, []
        if marker in _JPEG_DROP:
            removed.append(_JPEG_DROP[marker])
        else:
            out += bytes((0xFF, marker)) + raw[i : i + seg_len]
        i += seg_len
        if marker == 0xDA:                       # SOS: entropy data to the end
            out += raw[i:]
            return bytes(out), removed
    return bytes(out), removed


def _strip_png(raw: bytes) -> "tuple[bytes, list[str]]":
    if not raw.startswith(_PNG_SIGNATURE):
        return raw, []
    out = bytearray(_PNG_SIGNATURE)
    removed: list[str] = []
    i, n = len(_PNG_SIGNATURE), len(raw)
    while i + 8 <= n:
        length = int.from_bytes(raw[i : i + 4], "big")
        ctype = raw[i + 4 : i + 8]
        end = i + 12 + length                    # length + type + data + crc
        if end > n:
            return raw, []
        if ctype in _PNG_DROP:
            removed.append(ctype.decode("ascii", "replace"))
        else:
            out += raw[i:end]                    # whole chunks only: CRC stays valid
        i = end
        if ctype == b"IEND":
            break
    return bytes(out), removed


def _strip_webp(raw: bytes) -> "tuple[bytes, list[str]]":
    if len(raw) < 12 or raw[:4] != b"RIFF" or raw[8:12] != b"WEBP":
        return raw, []
    declared = int.from_bytes(raw[4:8], "little")
    n = min(len(raw), 8 + declared)
    body = bytearray()
    removed: list[str] = []
    i = 12
    while i + 8 <= n:
        fourcc = raw[i : i + 4]
        size = int.from_bytes(raw[i + 4 : i + 8], "little")
        end = i + 8 + size + (size & 1)          # chunks are padded to even
        if end > n:
            return raw, []
        if fourcc in (b"EXIF", b"XMP "):
            removed.append(fourcc.decode("ascii", "replace").strip())
        else:
            body += raw[i:end]
        i = end
    if not removed:
        return raw, []
    # The VP8X header advertises which optional chunks exist. Leaving the Exif
    # and XMP flags set after removing the chunks makes the file inconsistent,
    # and strict decoders reject it.
    if body[:4] == b"VP8X" and len(body) >= 9:
        body[8] &= ~0b00001100
    return b"RIFF" + (len(body) + 4).to_bytes(4, "little") + b"WEBP" + bytes(body), removed


_IMAGE_STRIPPERS = {
    "image/jpeg": _strip_jpeg,
    "image/png": _strip_png,
    "image/webp": _strip_webp,
}


def strip_image_metadata(raw: bytes, media_type: str = "") -> "tuple[bytes, list[str]]":
    """Remove metadata containers from *raw*; return the bytes and what went.

    An empty list means nothing was found to remove OR the format is not one this
    function walks. The caller is expected to say which, because "no metadata" and
    "not inspected" are different facts and only one of them is reassuring.
    GIF is deliberately absent: its comment and application extensions require a
    full block walk, and a half-parse that guesses wrong corrupts the file.
    """
    stripper = _IMAGE_STRIPPERS.get((media_type or "").lower())
    if stripper is None or not raw:
        return raw, []
    try:
        return stripper(raw)
    except (IndexError, ValueError):
        # Never hand back something that might not decode.
        return raw, []


def image_metadata_supported(media_type: str) -> bool:
    """True when :func:`strip_image_metadata` walks this format at all."""
    return (media_type or "").lower() in _IMAGE_STRIPPERS


def images_enabled() -> bool:
    """False when the user asked that pixels stay on this machine."""
    return os.environ.get("GRAPHIFY_NO_IMAGES", "").strip().lower() not in {"1", "true", "yes", "on"}


def redaction_enabled() -> bool:
    """Return False only when the user has explicitly opted out.

    The opt-out says it out loud, once per process. A security control with a
    silent off switch is indistinguishable from a working one, and the person
    reading the output is the one who has to know that document text is now
    leaving the machine verbatim.
    """
    global _optout_announced
    disabled = os.environ.get("GRAPHIFY_NO_REDACT", "").strip().lower() in {"1", "true", "yes", "on"}
    if disabled and not _optout_announced:
        _optout_announced = True
        print(
            "[graphify] WARNING: GRAPHIFY_NO_REDACT is set - outbound secret redaction is OFF. "
            "Document text is dispatched to the backend exactly as written, credentials included.",
            file=sys.stderr,
        )
    return not disabled


def _redaction_strict() -> bool:
    return os.environ.get("GRAPHIFY_REDACT_STRICT", "").strip().lower() in {"1", "true", "yes", "on"}


def redaction_marker(value: str, kind: str = "redacted") -> str:
    """Return the stable, non-reversible stand-in for one redacted value."""
    digest = hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()
    return f"<{kind}:{digest[:_REDACTION_MARKER_CHARS]}>"


# Words that occupy the value slot of a secret-shaped name but are settings, not
# credentials: `id-token: write` in a GitHub workflow, `auth: required` in nginx.
_NON_SECRET_VALUES = frozenset({
    "write", "read", "readonly", "read-only", "none", "null", "nil", "true",
    "false", "yes", "no", "on", "off", "required", "optional", "enabled",
    "disabled", "auto", "default", "always", "never", "inherit",
})

# `default` is the shipped password of ClickHouse and of Grafana. As the value of
# a setting (`auth: default`) it is a mode; as the value of a password it is the
# credential itself, and the whole point of the default password is that nobody
# changed it. The name decides which one it is.
_SETTING_UNLESS_PASSWORD = frozenset({"default"})
_PASSWORD_NAME_RE = re.compile(r"(?i)pass(?:word|wd|phrase)")

# `sk-...`, `ghp_…` — a VENDOR PREFIX followed by an ellipsis is how documentation
# writes "your key goes here". The previous rule excused any value at all under 24
# characters as long as it ended in an ellipsis, which amnestied a real truncated
# secret (`api_key: aB3dEf9...`) on the strength of its punctuation. The prefix now
# has to look like a prefix: a short token ending in `-` or `_`, or nothing.
_PREFIX_ELLIPSIS_RE = re.compile(r"(?i)^(?:[a-z][a-z0-9]{0,7}[-_])?(?:\.\.\.|…)$")

# A bare ALL-CAPS identifier is a reference to a constant or an environment
# variable, not a value: `token_budget = BUDGET`, `api_key = API_KEY`. This is the
# same exemption `$API_TOKEN` already had, minus the dollar sign — measured as the
# single distinct false positive across graphify's own 368-file document corpus,
# where it appeared 29 times. Digits disqualify it (`SECRET123` is a value, not a
# reference), and so does length: a long all-caps run is not an identifier anyone
# types by hand.
_CONSTANT_REFERENCE_RE = re.compile(r"^[A-Z][A-Z_]{0,11}$")

# A value this short carries less entropy than the marker that would replace it,
# so redacting it costs the corpus a fact and buys no privacy. Measured on
# graphify's own tests, where `api_key="k"`, `token = 'x'` and `model="m"` were
# the entire remaining noise: forty substitutions across eleven files, every one
# of them a one-character stub.
_MIN_SECRET_LEN = 4

# Longest digit run still readable as a setting rather than a credential.
_MAX_SETTING_DIGITS = 8


def _is_placeholder(value: str, name: str = "") -> bool:
    stripped = value.strip().strip("\"'`")
    low = stripped.lower()
    if low in _NON_SECRET_VALUES:
        if not (low in _SETTING_UNLESS_PASSWORD and _PASSWORD_NAME_RE.search(name)):
            return True
    # A SHORT number in the value slot is a size, a port, a limit or a budget:
    # `token_budget=2000`, `session_token_port=5432`, `max_tokens=8192`. Measured
    # on an unrelated project's documentation, where those were the whole of the
    # noise the name vocabulary produced.
    #
    # The length bound is load-bearing and was found by the existing suite: with
    # no bound, `api_key: 0011223344556677` — a sixteen-digit key — was excused as
    # a setting. Ports stop at five digits and a byte limit at eight; a number
    # longer than that is not a knob anyone turns.
    #
    # The name that says password is exempt entirely: `password: 1234` is a PIN,
    # a bad one, but a credential.
    if (
        stripped.isdigit()
        and len(stripped) <= _MAX_SETTING_DIGITS
        and not _PASSWORD_NAME_RE.search(name)
    ):
        return True
    if _PREFIX_ELLIPSIS_RE.match(stripped):
        return True
    if _CONSTANT_REFERENCE_RE.match(stripped):
        return True
    return bool(_PLACEHOLDER_VALUE_RE.match(stripped))


# Formats in which a bare token after `=` or `:` is a literal VALUE. Everywhere
# else it is an expression or a type, and reading it as a credential is a category
# error rather than a tuning problem: measured on graphify's own source, the bare
# branch of the assignment rule rewrote `password: str,` (a type annotation),
# `_CHARS_PER_TOKEN = 4`, `token = match.group(0)` — which it also left
# syntactically broken — and `_CREDENTIAL_STORE_DIRS = frozenset({`. 151
# substitutions across 27 files, none of them a secret.
#
# A hardcoded secret in program source is a quoted literal (`API_KEY = "sk-…"`),
# and quoted values are still matched everywhere, so this costs no coverage there.
# Shell, Dockerfiles and .env-shaped config stay on the bare list because
# `export API_KEY=abc123` is exactly how a secret is written in them.
_BARE_VALUE_FORMATS = frozenset({
    "", ".md", ".mdx", ".qmd", ".skill", ".txt", ".rst", ".html", ".htm",
    ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".properties", ".env",
    ".sh", ".bash", ".zsh", ".ksh", ".fish", ".dockerfile", ".tf", ".tfvars",
})


def _bare_values_are_literals(path: "str | Path | None") -> bool:
    """True when a bare token after the separator is a value, not an expression.

    Unknown path means unknown format, and the safe unknown is the wider rule:
    a caller that does not say where the text came from still gets bare values
    inspected, exactly as before this argument existed.
    """
    if path is None:
        return True
    return Path(path).suffix.lower() in _BARE_VALUE_FORMATS


def redact_secrets(text: str, *, path: "str | Path | None" = None) -> tuple[str, int]:
    """Replace credential-shaped substrings with stable markers.

    Returns the redacted text and the number of substitutions made, so the caller
    can tell the user that something was withheld rather than redacting silently.
    Honors ``GRAPHIFY_NO_REDACT`` (off) and ``GRAPHIFY_REDACT_STRICT`` (also redact
    high-entropy blobs).

    *path* is the file the text came from. It selects nothing but one thing: in
    program source, only a QUOTED value can be a credential.
    """
    if not text or not redaction_enabled():
        return text, 0
    bare_ok = _bare_values_are_literals(path)

    hits = 0

    def _replace(match: re.Match, kind: str = "redacted") -> str:
        nonlocal hits
        hits += 1
        return redaction_marker(match.group(0), kind)

    # `pem` rather than `private-key`: with the corrected lookbehind the name
    # vocabulary now matches inside the marker itself, and the rule began
    # redacting its own output on a second pass.
    text = _PEM_PRIVATE_KEY_RE.sub(lambda m: _replace(m, "redacted-pem"), text)
    text = _PEM_UNCLOSED_RE.sub(lambda m: _replace(m, "redacted-pem"), text)

    def _url_credentials(match: re.Match) -> str:
        nonlocal hits
        # `postgresql://user:pass@host/db` in a README is a usage example; the
        # word "pass" is the placeholder, not a password.
        if _is_placeholder(match.group(3)):
            return match.group(0)
        hits += 1
        return f"{match.group(1)}{match.group(2)}:{redaction_marker(match.group(3))}@"

    text = _URL_CREDENTIALS_RE.sub(_url_credentials, text)
    text = _KNOWN_TOKEN_RE.sub(_replace, text)

    def _block(match: re.Match) -> str:
        nonlocal hits
        hits += 1
        return f"{match.group(1)}{match.group(2)}  {redaction_marker(match.group(3))}\n"

    text = _SECRET_BLOCK_RE.sub(_block, text)

    def _assignment(match: re.Match) -> str:
        nonlocal hits
        name, separator, value = match.group(1), match.group(2), match.group(3)
        # Never re-redact an existing marker: idempotence has to hold whatever
        # the name vocabulary happens to match inside it.
        if value.startswith("<redacted"):
            return match.group(0)
        quoted = value[:1] in {'"', "'"} and value[-1:] == value[:1] and len(value) > 1
        if not bare_ok and not quoted:
            # Program source: an unquoted token here is an expression, a type or
            # a constant, never a credential.
            return match.group(0)
        if not quoted and "(" in value:
            # The value capture stops before `)`, so a `(` inside it is by
            # construction an unclosed call — documentation carrying a code
            # sample, not a credential. Found as `password: z.string().min(8)`
            # in a skill document, which the rule rewrote into broken syntax.
            # An unquoted password containing a parenthesis loses out; a quoted
            # one does not, and quoting is how such a value is written anyway.
            return match.group(0)
        if _is_placeholder(value, name):
            return match.group(0)
        quote = value[0] if quoted else ""
        inner = value[1:-1] if quote else value
        if len(inner) < _MIN_SECRET_LEN:
            return match.group(0)
        hits += 1
        return f"{name}{separator}{quote}{redaction_marker(inner)}{quote}"

    text = _SECRET_ASSIGNMENT_RE.sub(_assignment, text)
    text = _MAC_ADDRESS_RE.sub(lambda m: _replace(m, "device"), text)
    if _redaction_strict():
        text = _HIGH_ENTROPY_RE.sub(_replace, text)
    return text, hits
