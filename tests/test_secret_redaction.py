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


# ---------------------------------------------------------------------------
# Shapes that reached the prompt intact, measured on a corpus of 27 credentials
# and 17 non-credentials before this section existed.
# ---------------------------------------------------------------------------

# The last base64 line of a PEM key is whatever the key size leaves over. A body
# that demanded 16+ characters on every line let a real key through: 8 survived,
# 4 survived, only 16 was redacted.
@pytest.mark.parametrize("tail", ["AgMBAAE=", "AE=", "kL2mN5pQ8rS1tUvW"])
def test_private_key_with_a_short_final_line_is_redacted(tail):
    key = (
        "-----BEGIN PRIVATE KEY-----\n"
        "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj\n"
        f"{tail}\n"
        "-----END PRIVATE KEY-----"
    )
    out, hits = redact_secrets(key)
    assert hits == 1
    assert "MIIEvQIBADAN" not in out
    assert tail not in out


# An encrypted key carries RFC 1421 headers and then a BLANK line. A body that
# admitted no empty lines stopped at the gap and matched nothing at all.
def test_encrypted_private_key_with_headers_and_blank_line_is_redacted():
    key = (
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "Proc-Type: 4,ENCRYPTED\n"
        "DEK-Info: AES-128-CBC,7B2E4F1A9C3D5E8F\n"
        "\n"
        "MIIEowIBAAKCAQEAvZ8k2aQwK9mF3nR7tL0pX4yH6cD1eS5gB8jN2vU7wQ3rT6xY\n"
        "-----END RSA PRIVATE KEY-----"
    )
    out, hits = redact_secrets(key)
    assert hits == 1
    assert "MIIEowIBAAKCAQEA" not in out


# `default` is the shipped password of ClickHouse and of Grafana; the whole point
# of a default password is that nobody changed it. As the value of a setting it
# is a mode, and the name is what tells them apart.
def test_default_is_a_password_when_the_name_says_password():
    out, hits = redact_secrets("clickhouse_password: default")
    assert hits == 1
    assert "default" not in out


def test_default_is_still_a_setting_when_the_name_is_not_a_password():
    for line in ("auth: default", "id-token: default"):
        out, hits = redact_secrets(line)
        assert hits == 0, f"{line!r} became {out!r}"


# A vendor prefix plus an ellipsis is documentation. An arbitrary value plus an
# ellipsis is a truncated secret, and length alone could not tell them apart.
def test_vendor_prefix_ellipsis_is_documentation():
    for line in ("api_key: sk-...", "token: ghp_…", "api_key: ..."):
        out, hits = redact_secrets(line)
        assert hits == 0, f"{line!r} became {out!r}"


def test_arbitrary_value_with_an_ellipsis_is_still_a_secret():
    out, hits = redact_secrets("api_key: aB3dEf9...")
    assert hits == 1
    assert "aB3dEf9" not in out


# A bare ALL-CAPS identifier is a reference to a constant, the same exemption
# `$API_TOKEN` already had minus the dollar sign. It was the single distinct
# false positive across graphify's own 368-file document corpus, where the one
# line `token_budget = BUDGET` appeared 29 times.
def test_constant_reference_is_not_a_value():
    for line in ("token_budget = BUDGET", "api_key = API_KEY", "password: DEFAULT_PW"):
        out, hits = redact_secrets(line)
        assert hits == 0, f"{line!r} became {out!r}"


def test_uppercase_run_with_digits_is_still_a_secret():
    out, hits = redact_secrets("api_key = SECRET123VALUE")
    assert hits == 1


# ---------------------------------------------------------------------------
# The file a line came from decides whether a BARE token can be a credential.
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "line",
    [
        "    password: str,",              # type annotation
        "_CHARS_PER_TOKEN = 4",            # constant
        "token = match.group(0)",          # expression — was left syntactically broken
        "_CREDENTIAL_STORE_DIRS = frozenset({",
    ],
)
def test_bare_value_in_program_source_is_an_expression_not_a_credential(line):
    out, hits = redact_secrets(line, path="graphify/detect.py")
    assert hits == 0, f"{line!r} became {out!r}"
    assert out == line


def test_quoted_value_in_program_source_is_still_a_credential():
    line = 'API_KEY = "9f8e7d6c5b4a3928170655443322"'
    out, hits = redact_secrets(line, path="app.py")
    assert hits == 1
    assert "9f8e7d6c5b4a3928170655443322" not in out


@pytest.mark.parametrize("path", ["deploy.sh", "Dockerfile", "config.yaml", "notes.md"])
def test_bare_value_stays_a_credential_where_bare_values_are_literals(path):
    line = "DB_PASSWORD=Str0ng-Prod-Pw-2026"
    out, hits = redact_secrets(line, path=path)
    assert hits == 1, f"{path}: {line!r} survived"
    assert "Str0ng-Prod-Pw-2026" not in out


def test_unknown_path_keeps_the_wider_rule():
    # No path means unknown format, and the safe unknown is the wider rule.
    out, hits = redact_secrets("DB_PASSWORD=Str0ng-Prod-Pw-2026")
    assert hits == 1


# A value shorter than the marker that would replace it carries no secret and
# costs the corpus a fact.
@pytest.mark.parametrize("line", ['api_key="k"', "token = 'x'", 'model="m"'])
def test_one_character_stub_is_not_a_credential(line):
    out, hits = redact_secrets(line, path="tests/test_llm.py")
    assert hits == 0, f"{line!r} became {out!r}"


def test_format_placeholder_is_not_a_credential():
    out, hits = redact_secrets('nonce="{nonce}"', path="auth.py")
    assert hits == 0, f"became {out!r}"


# ---------------------------------------------------------------------------
# Vendor-issued credentials written out in PROSE, with no `name =` beside them.
# Only the shape rule can see these, and eleven of fourteen families were not
# in it. Values below are synthetic, built to the published prefix form.
#
# Each one is assembled from pieces rather than written as a single literal, so
# no string in this file has the shape of a live credential. That is not
# cosmetic: GitHub's push protection scans the diff and refuses the push when it
# finds one, which it did for the Shopify and Square entries. Please keep them
# split if you extend this list.
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "secret",
    [
        "npm_" + "a1B2c3D4e5" * 3 + "f6g7h8",                          # npm
        "pypi-" + "AgEIcHlwaS5vcmcCJDcxYjkxNzQy" + "LTQwMzMtNGEwZQ",   # PyPI
        "SG." + "aB3dEf9GhJkLmNpQrStUvW" + "." + "xYz0123456789" * 2,  # SendGrid
        "123456789:" + "AA" + "HdqTcvCH1vGWJxfSeofSAs0K5PALDsaw",      # Telegram
        "key-" + "3a5c9f2e" * 4,                                       # Mailgun
        "dop_v1_" + "a1b2c3d4" * 8,                                    # DigitalOcean
        "hvs." + "CAESIJ3fK9mF3nR7tL0pX4yH6cD1eS5gB8jN2vU7wQ3rT6xY",   # Vault
        "shpat_" + "a1b2c3d4e5f67890" * 2,                             # Shopify
        "AC" + "1a2b3c4d" * 4,                                         # Twilio
        "sq0" + "atp-aB3dEf9GhJkLmNpQrStUvW",                          # Square
    ],
)
def test_vendor_credential_in_prose_is_redacted(secret):
    line = f"Paste the value {secret} into the dashboard and save."
    out, hits = redact_secrets(line, path="setup.md")
    assert hits == 1, f"{secret[:16]}… survived"
    assert secret not in out


def test_azure_account_key_is_reachable_by_name():
    # No vendor prefix of its own, so the name vocabulary has to carry it.
    line = "AccountName=st;AccountKey=aB3dEf9GhJkLmNpQrStUvWxYz01234567890abcd==;"
    out, hits = redact_secrets(line, path="setup.md")
    assert hits == 1
    assert "aB3dEf9GhJkLmNpQrStUvWxYz01234567890abcd" not in out


# ---------------------------------------------------------------------------
# False positives found on documentation from unrelated projects: 830 documents
# in one, 6 in another, 124 in the third. These four lines were the residue.
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "line",
    [
        "token_budget=2000",                    # a budget
        "session_token_port=5432",              # a port
        "max_tokens=8192",                      # a limit
        "arxwerk ALL=(root) NOPASSWD: /usr/bin/systemctl restart svc",   # sudoers
        "password: z.string().min(8)",          # a schema in a doc code block
    ],
)
def test_settings_and_code_samples_are_not_credentials(line):
    out, hits = redact_secrets(line, path="notes.md")
    assert hits == 0, f"{line!r} became {out!r}"
    assert out == line


@pytest.mark.parametrize(
    "line,secret",
    [
        ("password: 1234", "1234"),                                  # a PIN is a credential
        ("api_key: 0011223344556677", "0011223344556677"),           # too long to be a knob
        ("PGPASSWORD=another-Real-Password-99", "another-Real-Password-99"),
    ],
)
def test_the_narrowing_did_not_cost_these(line, secret):
    out, hits = redact_secrets(line, path="notes.md")
    assert hits == 1, f"{line!r} survived"
    assert secret not in out


# ---------------------------------------------------------------------------
# The opt-out and the second outbound path.
# ---------------------------------------------------------------------------

def test_opt_out_announces_itself(monkeypatch, capsys):
    import graphify.security as security

    monkeypatch.setenv("GRAPHIFY_NO_REDACT", "1")
    monkeypatch.setattr(security, "_optout_announced", False)
    out, hits = redact_secrets("api_key: 7f3d9a2b4c6e8f10")
    assert hits == 0 and out == "api_key: 7f3d9a2b4c6e8f10"
    assert "GRAPHIFY_NO_REDACT" in capsys.readouterr().err


def test_the_other_outbound_path_redacts_before_it_dispatches(monkeypatch):
    """`_read_files` is not the only funnel.

    The dedup tiebreaker and community labelling send node LABELS through
    `_call_llm`, and for markdown those labels are built by a deterministic
    extractor straight from the raw file — nothing in `_read_files` ever touched
    them. This pins the ordering rather than the wording: the prompt must reach
    the redactor before it can reach a backend, so the spy below stops the call
    exactly where the network would otherwise begin.
    """
    from graphify import llm

    seen: dict[str, str] = {}

    class _StopBeforeNetwork(Exception):
        pass

    def _spy(text, **_kwargs):
        seen["text"] = text
        raise _StopBeforeNetwork

    monkeypatch.setattr(llm, "redact_secrets", _spy)
    monkeypatch.setattr(llm, "_get_backend_api_key", lambda _b: "fake-key")

    prompt = 'Are these the same? 1. "api_key=9f8e7d6c5b4a3928170655443322" vs "other"'
    with pytest.raises(_StopBeforeNetwork):
        llm._call_llm(prompt, backend="claude", max_tokens=8)

    assert seen["text"] == prompt, "the prompt did not reach the redactor"


# ---------------------------------------------------------------------------
# Image metadata. Text redaction cannot reach pixels, but what leaves with a
# photograph and is invisible in it is not pixels — it is a structured metadata
# block: GPS coordinates, camera serial, author name, tool comments.
#
# The images below are built by hand rather than with an imaging library, so
# these tests add no dependency the project does not already have.
# ---------------------------------------------------------------------------

import struct  # noqa: E402
import zlib  # noqa: E402

from graphify.security import (  # noqa: E402
    image_metadata_supported,
    images_enabled,
    strip_image_metadata,
)


def _png_chunk(ctype: bytes, data: bytes) -> bytes:
    return (
        len(data).to_bytes(4, "big")
        + ctype
        + data
        + zlib.crc32(ctype + data).to_bytes(4, "big")
    )


def _make_png() -> bytes:
    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 0, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"tEXt", b"Comment\x00build host 10.0.0.7")
        + _png_chunk(b"IDAT", zlib.compress(b"\x00\x00"))
        + _png_chunk(b"IEND", b"")
    )


def _jpeg_segment(marker: int, payload: bytes) -> bytes:
    return bytes((0xFF, marker)) + (len(payload) + 2).to_bytes(2, "big") + payload


def _make_jpeg() -> bytes:
    return (
        b"\xff\xd8"
        + _jpeg_segment(0xE0, b"JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00")
        + _jpeg_segment(0xE1, b"Exif\x00\x00II*\x00\x08\x00\x00\x00GPS-55.75-37.61")
        + _jpeg_segment(0xFE, b"exported by internal tool")
        + _jpeg_segment(0xDA, b"\x01\x01\x00")
        + b"\x12\x34\x56"
        + b"\xff\xd9"
    )


def _riff_chunk(fourcc: bytes, data: bytes) -> bytes:
    return fourcc + len(data).to_bytes(4, "little") + data + (b"\x00" if len(data) % 2 else b"")


def _make_webp() -> bytes:
    body = (
        _riff_chunk(b"VP8X", bytes([0b00001100]) + b"\x00" * 9)
        + _riff_chunk(b"VP8 ", b"\x00" * 10)
        + _riff_chunk(b"EXIF", b"II*\x00gps-55.75-37.61")
    )
    return b"RIFF" + (len(body) + 4).to_bytes(4, "little") + b"WEBP" + body


def test_png_text_chunks_are_removed_and_the_rest_survives():
    raw = _make_png()
    out, removed = strip_image_metadata(raw, "image/png")
    assert removed == ["tEXt"]
    assert b"build host 10.0.0.7" not in out
    assert out.startswith(b"\x89PNG\r\n\x1a\n")
    for keep in (b"IHDR", b"IDAT", b"IEND"):
        assert keep in out


def test_jpeg_exif_and_comment_are_removed_and_pixels_are_untouched():
    raw = _make_jpeg()
    out, removed = strip_image_metadata(raw, "image/jpeg")
    assert removed == ["APP1/Exif", "COM"]
    assert b"GPS-55.75-37.61" not in out
    assert b"exported by internal tool" not in out
    assert b"JFIF" in out                       # the render header stays
    assert out.endswith(b"\x12\x34\x56\xff\xd9")  # entropy data byte-identical


def test_webp_exif_is_removed_and_the_container_stays_consistent():
    raw = _make_webp()
    out, removed = strip_image_metadata(raw, "image/webp")
    assert removed == ["EXIF"]
    assert b"gps-55.75-37.61" not in out
    assert out[:4] == b"RIFF" and out[8:12] == b"WEBP"
    assert int.from_bytes(out[4:8], "little") == len(out) - 8
    # Advertising Exif/XMP that is no longer there makes strict decoders refuse.
    assert out[20] & 0b00001100 == 0


def test_gif_is_left_alone_and_says_so():
    gif = b"GIF89a" + b"\x01\x00\x01\x00\x00\x00\x00" + b"\x21\xfe\x08tool v1\x00" + b"\x3b"
    out, removed = strip_image_metadata(gif, "image/gif")
    assert out == gif and removed == []
    assert image_metadata_supported("image/gif") is False
    assert image_metadata_supported("image/jpeg") is True


@pytest.mark.parametrize(
    "raw,media",
    [
        (b"\xff\xd8\xff\xe1\x00", "image/jpeg"),        # truncated segment length
        (b"\x89PNG\r\n\x1a\n" + b"\xff\xff\xff\xff" + b"tEXt", "image/png"),  # absurd length
        (b"RIFF\x04\x00\x00\x00WEBP", "image/webp"),    # no chunks at all
        (b"not an image at all", "image/png"),
    ],
)
def test_malformed_input_is_returned_untouched(raw, media):
    # A corrupted image would be a worse outcome than a retained metadata block.
    out, removed = strip_image_metadata(raw, media)
    assert out == raw and removed == []


def test_images_are_on_by_default_and_can_be_kept_local(monkeypatch):
    monkeypatch.delenv("GRAPHIFY_NO_IMAGES", raising=False)
    assert images_enabled() is True
    monkeypatch.setenv("GRAPHIFY_NO_IMAGES", "1")
    assert images_enabled() is False


def test_dispatched_image_is_stripped_and_the_dispatch_is_announced(tmp_path, capsys):
    from graphify import llm

    img = tmp_path / "screenshot.png"
    img.write_bytes(_make_png())
    refs = llm._build_image_refs([img], tmp_path, read_bytes=True)

    assert len(refs) == 1
    assert refs[0].raw is not None
    assert b"build host 10.0.0.7" not in refs[0].raw, "metadata reached the request body"
    err = capsys.readouterr().err
    assert "dispatched as pixels" in err and "metadata removed" in err
