"""Tests for outbound secret redaction - graphify/security.py redact_secrets().

The semantic pass ships document text to a third-party backend. These tests pin
both halves of the contract: a credential must not survive into the dispatched
text, and ordinary documentation content must survive unchanged.
"""
from __future__ import annotations

import re

import pytest

from graphify.security import (
    redact_secrets,
    redaction_enabled,
    redaction_marker,
    _is_placeholder,
)

MARKER_RE = re.compile(r"<(?:redacted|redacted-private-key|device):[0-9a-f]{8}>")


# ---------------------------------------------------------------------------
# Private keys
# ---------------------------------------------------------------------------

PEM = """\
-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIBw7lQ0mQfV3zLpVv1kQhK6vB8sTqYFq4kZ0m1cJHTzRoAoGCCqGSM49
AwEHoUQDQgAEVwpsVvOBrOpsLP0tEu4Qgdqqre5bNxtplIsAbzKdlMBvN45mp+ki
-----END EC PRIVATE KEY-----"""


def test_redacts_pem_private_key_block():
    out, hits = redact_secrets(f"Deploy key:\n{PEM}\nEnd of file.")
    assert hits == 1
    assert "MHcCAQEEIBw7" not in out
    assert "BEGIN EC PRIVATE KEY" not in out
    assert "<redacted-pem:" in out
    # Surrounding prose is untouched.
    assert "Deploy key:" in out and "End of file." in out


def test_redacts_pkcs8_private_key_block():
    pkcs8 = PEM.replace("EC PRIVATE KEY", "PRIVATE KEY")
    out, hits = redact_secrets(pkcs8)
    assert hits == 1
    assert "MHcCAQEEIBw7" not in out


def test_public_key_block_is_not_redacted():
    public = PEM.replace("PRIVATE KEY", "PUBLIC KEY")
    out, hits = redact_secrets(public)
    assert hits == 0
    assert out == public


# ---------------------------------------------------------------------------
# Credentials embedded in URLs
# ---------------------------------------------------------------------------

def test_redacts_password_in_connection_string_but_keeps_host():
    out, hits = redact_secrets("DATABASE_URL is postgres://arxwerk:hunter2@db.internal:5432/app")
    assert hits >= 1
    assert "hunter2" not in out
    # The host is a real edge in the graph and must survive.
    assert "db.internal:5432/app" in out
    assert "postgres://arxwerk:" in out


def test_plain_url_without_credentials_is_untouched():
    text = "See https://github.com/Graphify-Labs/graphify and http://localhost:8000/graph"
    out, hits = redact_secrets(text)
    assert hits == 0
    assert out == text


# ---------------------------------------------------------------------------
# Vendor token shapes
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "token",
    [
        "AKIAIOSFODNN7EXAMPLE",
        "ASIAY34FZKBOKMUTVV7A",
        "ghp_" + "a" * 36,
        "gho_" + "b" * 40,
        "github_pat_" + "c" * 40,
        "glpat-" + "d" * 20,
        "xoxb-123456789012-abcdefghijkl",
        "AIza" + "e" * 35,
        "sk-ant-api03-" + "f" * 40,
        "sk-proj-" + "g" * 40,
        "sk_live_" + "h" * 24,
        "rk_test_" + "i" * 24,
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
    ],
)
def test_redacts_known_vendor_tokens(token):
    out, hits = redact_secrets(f"Use {token} for the call.")
    assert hits == 1, f"{token} was not matched"
    assert token not in out
    assert MARKER_RE.search(out)


def test_identifier_shaped_like_a_token_prefix_is_not_redacted():
    # `sk-` needs 20+ trailing chars; short prose must not trip it.
    text = "The sk-1 flag and the AKIA prefix are documented above."
    out, hits = redact_secrets(text)
    assert hits == 0
    assert out == text


# ---------------------------------------------------------------------------
# name = value assignments
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "line,secret",
    [
        ("api_key: 7f3d9a2b4c6e8f10", "7f3d9a2b4c6e8f10"),
        ("API_KEY=7f3d9a2b4c6e8f10", "7f3d9a2b4c6e8f10"),
        ('password: "hunter2"', "hunter2"),
        ("client_secret = 'abc123def456'", "abc123def456"),
        ("admin-token: 9c8b7a6d5e4f", "9c8b7a6d5e4f"),
        ("Authorization: Bearerxyz123456", "Bearerxyz123456"),
        ("passphrase: correct-horse-battery", "correct-horse-battery"),
        ("refresh_token: rt-00998877", "rt-00998877"),
    ],
)
def test_redacts_secret_assignments(line, secret):
    out, hits = redact_secrets(line)
    assert hits == 1, f"{line!r} was not matched"
    assert secret not in out
    assert MARKER_RE.search(out)


def test_assignment_keeps_key_separator_and_quoting():
    out, _ = redact_secrets('  api_key: "s3cr3t-value"\n  region: eu-central-1\n')
    # YAML structure survives: the model still learns the key exists.
    assert re.search(r'^\s+api_key: "<redacted:[0-9a-f]{8}>"$', out, re.MULTILINE)
    assert "region: eu-central-1" in out


def test_assignment_redaction_stops_at_the_value():
    out, _ = redact_secrets("token=abc123def456ghi, retries=3")
    assert "abc123def456ghi" not in out
    assert "retries=3" in out


# ---------------------------------------------------------------------------
# Placeholders - documentation must stay readable
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "line",
    [
        "password: <your-password-here>",
        "api_key: ${OPENAI_API_KEY}",
        "API_KEY=$OPENAI_API_KEY",
        "token: %GITHUB_TOKEN%",
        "api_key: {{ api_key }}",
        "secret: changeme",
        "access_token: your-token",
        "password: TODO",
        'api_key: os.environ["OPENAI_API_KEY"]',
        "token: none",
    ],
)
def test_placeholders_are_left_intact(line):
    out, hits = redact_secrets(line)
    assert hits == 0, f"{line!r} should not have been redacted"
    assert out == line


def test_is_placeholder_recognises_quoted_placeholder():
    assert _is_placeholder('"${API_TOKEN}"')
    assert not _is_placeholder('"7f3d9a2b4c6e8f10"')


# ---------------------------------------------------------------------------
# Ordinary documentation content survives
# ---------------------------------------------------------------------------

def test_paths_commit_shas_and_prose_survive():
    text = (
        "Run scripts/deploy.sh from /opt/graphify on the host.\n"
        "Fixed in commit 4fca6210b3d9e8a7c6f5d4e3b2a1908172635445 (see CHANGELOG).\n"
        "The C:\\Users\\dev\\graphify checkout mirrors it on Windows.\n"
        "sha256 of the wheel: "
        + "a" * 64
        + "\n"
    )
    out, hits = redact_secrets(text)
    assert hits == 0
    assert out == text


def test_word_key_in_prose_is_not_an_assignment():
    text = "The primary key: id, and the foreign key: user_id."
    out, hits = redact_secrets(text)
    # `key:` alone is not in the secret-name vocabulary - only api_key, secret_key, etc.
    assert hits == 0
    assert out == text


# ---------------------------------------------------------------------------
# Marker properties
# ---------------------------------------------------------------------------

def test_same_secret_yields_the_same_marker_across_documents():
    first, _ = redact_secrets("api_key: 7f3d9a2b4c6e8f10")
    second, _ = redact_secrets("The deploy job reads api_key: 7f3d9a2b4c6e8f10 as well")
    marker = MARKER_RE.search(first).group(0)
    assert marker in second


def test_different_secrets_yield_different_markers():
    first, _ = redact_secrets("api_key: 7f3d9a2b4c6e8f10")
    second, _ = redact_secrets("api_key: 0011223344556677")
    assert MARKER_RE.search(first).group(0) != MARKER_RE.search(second).group(0)


def test_marker_is_not_reversible_and_is_bounded():
    marker = redaction_marker("hunter2")
    assert "hunter2" not in marker
    assert re.fullmatch(r"<redacted:[0-9a-f]{8}>", marker)


def test_redaction_is_idempotent():
    once, first_hits = redact_secrets("api_key: 7f3d9a2b4c6e8f10")
    twice, second_hits = redact_secrets(once)
    assert twice == once
    assert first_hits == 1 and second_hits == 0


# ---------------------------------------------------------------------------
# MAC addresses
# ---------------------------------------------------------------------------

def test_redacts_mac_address():
    out, hits = redact_secrets("Paired with 3c:5a:b4:0d:1e:2f over BLE")
    assert hits == 1
    assert "3c:5a:b4:0d:1e:2f" not in out
    assert "<device:" in out
    assert "over BLE" in out


def test_timestamp_is_not_a_mac_address():
    text = "Started at 12:30:45 and finished at 12:31:02"
    out, hits = redact_secrets(text)
    assert hits == 0
    assert out == text


# ---------------------------------------------------------------------------
# Environment switches
# ---------------------------------------------------------------------------

def test_high_entropy_blob_needs_strict_mode(monkeypatch):
    blob = "A1b2C3d4E5f6G7h8I9j0KlMnOpQrStUvWxYz012345678901"
    monkeypatch.delenv("GRAPHIFY_REDACT_STRICT", raising=False)
    out, hits = redact_secrets(f"opaque: {blob}")
    assert hits == 0 and blob in out

    monkeypatch.setenv("GRAPHIFY_REDACT_STRICT", "1")
    out, hits = redact_secrets(f"opaque: {blob}")
    assert hits == 1 and blob not in out


def test_strict_mode_also_catches_checksums_which_is_why_it_is_opt_in(monkeypatch):
    monkeypatch.setenv("GRAPHIFY_REDACT_STRICT", "1")
    out, hits = redact_secrets("sha256: " + "a" * 64)
    assert hits == 1


def test_opt_out_disables_redaction(monkeypatch):
    monkeypatch.setenv("GRAPHIFY_NO_REDACT", "1")
    assert redaction_enabled() is False
    text = f"api_key: 7f3d9a2b4c6e8f10\n{PEM}"
    out, hits = redact_secrets(text)
    assert hits == 0
    assert out == text


def test_redaction_is_on_by_default(monkeypatch):
    monkeypatch.delenv("GRAPHIFY_NO_REDACT", raising=False)
    assert redaction_enabled() is True


def test_empty_input_is_safe():
    assert redact_secrets("") == ("", 0)


# ---------------------------------------------------------------------------
# Dispatch boundary - the redaction must be in the path every backend uses
# ---------------------------------------------------------------------------

def test_read_files_redacts_before_wrapping(tmp_path, capsys):
    from graphify import llm

    doc = tmp_path / "deploy.md"
    doc.write_text(
        "# Deployment\n\n"
        "Copy the entitlement key to the host:\n\n"
        "```yaml\n"
        "admin_token: 4f9c2a7e1b8d3056\n"
        "database: postgres://svc:hunter2@db.internal/app\n"
        "```\n",
        encoding="utf-8",
    )

    prompt = llm._read_files([doc], tmp_path)

    assert "4f9c2a7e1b8d3056" not in prompt
    assert "hunter2" not in prompt
    assert MARKER_RE.search(prompt)
    # Structure the graph needs is still there.
    assert "deploy.md" in prompt
    assert "db.internal/app" in prompt
    assert "<untrusted_source" in prompt
    # The user is told that something was withheld.
    assert "redacted" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# Regressions from the adversarial review of the first implementation.
# Every case below leaked, corrupted a document or reported a false success
# before the fix; each one is pinned so it cannot come back silently.
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "line,secret",
    [
        # The lookbehind used to exclude `_` and `-`, which blocked every
        # prefixed name there is. Eight of nine secrets in a realistic
        # deploy.md reached the prompt while the counter reported success.
        ("DB_PASSWORD=hunter2prod", "hunter2prod"),
        ("AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG", "wJalrXUtnFEMI"),
        ("X-API-KEY: 7f3d9a2b4c6e8f10", "7f3d9a2b4c6e8f10"),
        ("db-password: Tr0ub4dor3", "Tr0ub4dor3"),
        ("PGPASSWORD=s3cr3t-value-x9", "s3cr3t-value-x9"),
        # Name with a suffix past the vocabulary word.
        ("SECRET_KEY_BASE=abcdef0123456789", "abcdef0123456789"),
        # JSON: the closing quote sat between the name and the separator.
        ('{"password": "hunter2"}', "hunter2"),
        # The auth scheme used to be redacted INSTEAD of the token.
        ("Authorization: Bearer 4f2a9c81d0b7e6531a2b3c4d", "4f2a9c81d0b7e6531a2b3c4d"),
        ("Authorization: Basic ZGVwbG95OmgxbnRlcjItcHJvZA==", "ZGVwbG95OmgxbnRlcjItcHJvZA"),
        # Placeholder guard used to excuse any value starting with a listed word.
        ("password=my-Str0ngP4ssw0rd", "Str0ngP4ssw0rd"),
        ("api_key=test_9f8e7d6c5b4a39281706", "9f8e7d6c5b4a39281706"),
        ("secret: none.of.your.business.42", "business.42"),
        # A lowercase name after `$` is a value, not a shell variable.
        ("password=$uperSecret2024", "uperSecret2024"),
    ],
)
def test_previously_leaking_forms_are_redacted(line, secret):
    out, hits = redact_secrets(line)
    assert hits >= 1, f"{line!r} produced no redaction at all"
    assert secret not in out, f"{secret!r} survived in {out!r}"


def test_redis_style_url_without_username():
    out, hits = redact_secrets("redis://:s3cr3tpw@cache:6379/0")
    assert hits == 1
    assert "s3cr3tpw" not in out
    assert "cache:6379/0" in out


def test_yaml_block_scalar_secret_is_redacted_not_just_its_indicator():
    # Redacting the `|` alone both broke the YAML and left the secret below it.
    out, hits = redact_secrets("password: |\n  Tr0ub4dor-and-3\n  second-line\n")
    assert hits == 1
    assert "Tr0ub4dor" not in out
    assert "second-line" not in out


def test_prose_mentioning_pem_markers_is_not_swallowed():
    # DOTALL with a free body deleted everything between two prose mentions.
    doc = (
        "The key starts with -----BEGIN PRIVATE KEY----- and ends with\n"
        "-----END PRIVATE KEY-----.\n"
        "Run openssl genpkey -algorithm RSA -out key.pem\n"
        "Never commit key.pem.\n"
    )
    out, hits = redact_secrets(doc)
    assert hits == 0
    assert out == doc


def test_unterminated_private_key_is_still_redacted():
    # Truncation by _FILE_CHAR_CAP or a slice boundary leaves the header and the
    # body; for a SEC1 EC key the first base64 line is the private scalar itself.
    truncated = "-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEIBw7lQ0mQfV3zLpVv1kQhK6vB8sTqYFq4kZ0m1cJHTzR\n"
    out, hits = redact_secrets(truncated)
    assert hits == 1
    assert "MHcCAQEEIBw7" not in out


def test_pgp_private_key_block_is_redacted():
    block = (
        "-----BEGIN PGP PRIVATE KEY BLOCK-----\n"
        "lQOYBGH1AAABCADXk2pQ8mM4pQ0aVv2\n"
        "-----END PGP PRIVATE KEY BLOCK-----"
    )
    out, hits = redact_secrets(block)
    assert hits == 1
    assert "lQOYBGH1" not in out


@pytest.mark.parametrize(
    "line",
    [
        # Configuration values that occupy a secret-shaped slot.
        "      id-token: write",
        "auth: required",
        "token_refresh: true",
        # Documentation examples.
        "ANTHROPIC_API_KEY=sk-... graphify extract .",
        'graphify extract --postgres "postgresql://user:pass@host/db"',
        "GRAPHIFY_MAX_OUTPUT_TOKENS=16384 graphify extract .",
        "**Pass 1 - Code structure (free, no API calls)**",
        "`extract_js` now runs the same post-pass: `// NOTE:`-style comments",
    ],
)
def test_ordinary_documentation_is_left_alone(line):
    out, hits = redact_secrets(line)
    assert hits == 0, f"{line!r} was redacted to {out!r}"
    assert out == line


def test_marker_is_never_redacted_again():
    once, _ = redact_secrets("private_key=abcdef0123456789")
    twice, hits = redact_secrets(once)
    assert twice == once
    assert hits == 0
