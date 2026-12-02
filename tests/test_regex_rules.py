"""Tests for the regex rule library and engine.

Author/Owner: Khayyam Sharbatli (Entropy & Quality Engineer)
"""

from __future__ import annotations

import random
import string

import pytest

from leaklens import fakes
from leaklens.detectors.pipeline import DetectionPipeline
from leaklens.detectors.regex import RuleEngine, load_rules

ENGINE = RuleEngine()


def _ids(text: str) -> list[str]:
    return [m.rule.id for m in ENGINE.scan_line(text, 1)]


def test_rules_load_and_validate() -> None:
    rules = load_rules()
    ids = {r.id for r in rules}
    assert len(rules) >= 25
    for required in (
        "aws-access-key-id", "aws-secret-access-key", "github-pat", "gitlab-pat",
        "slack-token", "slack-webhook", "stripe-live-secret-key", "google-api-key",
        "azure-storage-connection-string", "twilio-api-key", "sendgrid-api-key",
        "openai-api-key", "anthropic-api-key", "jwt", "private-key", "generic-password",
        "database-uri", "generic-high-entropy",
    ):
        assert required in ids


@pytest.mark.parametrize("rule_id", sorted(fakes.FACTORIES))
def test_each_fake_secret_detected_by_its_rule(rule_id: str) -> None:
    secret = fakes.make(rule_id)
    rule = ENGINE.rule(rule_id)
    context = " " + rule.context[0] if rule and rule.context else ""
    line = f'value = "{secret}"{context}'
    matches = ENGINE.scan_line(line, 3)
    hit = [m for m in matches if m.rule.id == rule_id]
    assert hit, f"rule {rule_id} did not fire"
    contained = hit[0].secret in secret
    assert contained  # extracted value is (part of) the planted secret
    assert hit[0].line_no == 3


def test_aws_secret_requires_context() -> None:
    secret = fakes.aws_secret_access_key(random.Random(1))
    assert "aws-secret-access-key" in _ids(f"AWS_SECRET_ACCESS_KEY={secret}")
    assert "aws-secret-access-key" in _ids(f'aws_secret_access_key = "{secret}"')
    assert "aws-secret-access-key" not in _ids(f"checksum = {secret}")


def test_generic_password_variants() -> None:
    pw = fakes.password(random.Random(2))
    assert "generic-password" in _ids(f'DB_PASSWORD="{pw}"')
    assert "generic-password" in _ids(f"password: {pw}")
    assert "generic-password" in _ids(f'{{"api_key": "{pw}"}}')
    assert "generic-password" not in _ids("password = x")  # too short


def test_generic_password_ignores_shell_variable_references() -> None:
    # "$PWD:/target" is the shell's working directory, not a password assignment.
    assert "generic-password" not in _ids('docker run -v "$PWD:/target:ro" leaklens scan /target')
    assert "generic-password" not in _ids("cp $DB_PASSWORD:/etc/app/conf /tmp")
    pw = fakes.password(random.Random(3))
    assert "generic-password" in _ids(f"export DB_PASSWORD={pw}")


def test_overlap_prefers_specific_rule() -> None:
    token = fakes.github_pat(random.Random(3))
    ids = _ids(f'GITHUB_TOKEN = "{token}"')
    assert ids == ["github-pat"]
    uri = fakes.database_uri(random.Random(4))
    assert _ids(f"DATABASE_URL={uri}") == ["database-uri"]


def test_node_conditional_mongodb_uri_requires_credentials() -> None:
    rng = random.Random(44)
    alphabet = string.ascii_lowercase + string.digits
    username = "benchuser_" + "".join(rng.choices(alphabet, k=10))
    password = fakes.password(random.Random(45))
    host = "mongo-" + "".join(rng.choices(alphabet, k=10)) + ".local"
    port = str(rng.randint(20000, 60000))
    line = (
        f'db = cond ? "mongodb://localhost:27017/app" : '
        f'"mongodb://{username}:{password}@{host}:{port}/app"'
    )
    pipeline = DetectionPipeline()
    lines = [(1, line)]
    raw_rule_ids = [match.rule.id for match in pipeline.raw_matches(lines)]
    findings = pipeline.scan("src/config.js", lines)
    finding_rule_ids = [finding.rule.id for finding in findings]
    if "database-uri" not in raw_rule_ids:
        pytest.fail(
            "database-uri regex did not match the credentialed URI "
            "(DetectionPipeline.raw_matches -> RuleEngine.scan_line)"
        )
    if "database-uri" not in finding_rule_ids:
        pytest.fail(
            "database-uri was filtered after regex matching; "
            f"FindingFilter.evaluate rejection reasons: {sorted(pipeline.rejected)}"
        )

    control_pipeline = DetectionPipeline()
    control_findings = control_pipeline.scan(
        "src/config.js",
        [(1, 'db = "mongodb://localhost:27017/app"')],
    )
    assert control_findings == []


def test_keyword_prefilter_skips_irrelevant_lines() -> None:
    assert _ids("print('hello world')") == []


def test_multiline_pem_block() -> None:
    pem = fakes.pem_private_key(random.Random(5))
    lines = [(10 + i, t) for i, t in enumerate(["# deploy key", *pem.splitlines(), "done"])]
    matches = ENGINE.scan_lines(lines)
    assert [m.rule.id for m in matches] == ["private-key"]
    m = matches[0]
    assert m.line_no == 11
    body_len = len(m.secret)
    assert body_len == 64 * 6  # body only, headers stripped
    assert m.groups["kind"] == "RSA PRIVATE KEY"


def test_single_line_escaped_pem() -> None:
    pem = fakes.pem_private_key(random.Random(6), kind="EC").replace("\n", "\\n")
    matches = ENGINE.scan_lines([(1, f'{{"key": "{pem}"}}')])
    assert [m.rule.id for m in matches] == ["private-key"]


def test_pem_placeholder_without_body_ignored() -> None:
    lines = [
        (1, "-----BEGIN RSA PRIVATE KEY-----"),
        (2, "..."),
        (3, "-----END RSA PRIVATE KEY-----"),
    ]
    assert ENGINE.scan_lines(lines) == []


def test_disabled_rules() -> None:
    eng = RuleEngine(disabled=["jwt"])
    assert eng.rule("jwt") is None


def test_provider_rules_and_context() -> None:
    # Square and Shopify prefixes
    for rid in ("square-access-token", "square-oauth-secret", "shopify-token"):
        assert rid in _ids(f'token: "{fakes.make(rid)}"')
    # sk- + 48 chars is only an OpenAI key when OpenAI/GPT is mentioned on the line
    key = fakes.openai_context_key(random.Random(4))
    assert "openai-api-key-context" in _ids(f'OPENAI_API_KEY="{key}"')
    assert "openai-api-key-context" not in _ids(f'value = "{key}"')
    # compound key names are recognised by the generic password rule
    pw = fakes.password(random.Random(5))
    assert "generic-password" in _ids(f'APP_KEY="{pw}"')
    assert "generic-password" in _ids(f'access_key: "{pw}"')


def test_vault_token_variants() -> None:
    token = fakes.make("vault-token")
    prefix = "hv" + "s."
    assert "vault-token" in _ids(f'VAULT_TOKEN="{token}"')
    assert "vault-token" not in _ids(f"VAULT_TOKEN={prefix}xxxxx")
    assert "vault-token" not in _ids(f"VAULT_TOKEN={prefix}short")


def test_doppler_token_variants() -> None:
    token = fakes.make("doppler-token")
    rng = random.Random(7)
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    suffix = "".join(rng.choice(alphabet) for _ in range(24))
    positive_pt = ".".join(("dp", "pt", "prd", suffix))
    positive_sa = ".".join(("dp", "sa", "team", "prd", suffix))
    short_pt = ".".join(("dp", "pt", "prd", "short"))
    short_sa = ".".join(("dp", "sa", "team", "short"))
    assert "doppler-token" in _ids(f'DOPPLER_TOKEN="{token}"')
    assert "doppler-token" in _ids(f"DOPPLER_TOKEN={positive_pt}")
    assert "doppler-token" in _ids(f"DOPPLER_TOKEN={positive_sa}")
    assert "doppler-token" not in _ids(f"DOPPLER_TOKEN={short_pt}")
    assert "doppler-token" not in _ids(f"DOPPLER_TOKEN={short_sa}")


def test_digitalocean_token_variants() -> None:
    token = fakes.make("digitalocean-token")
    prefix = "dop_" + "v1_"
    assert "digitalocean-token" in _ids(f'DIGITALOCEAN_ACCESS_TOKEN="{token}"')
    assert "digitalocean-token" not in _ids(f"DIGITALOCEAN_ACCESS_TOKEN={prefix}xxxxx")
    assert "digitalocean-token" not in _ids(f'DIGITALOCEAN_ACCESS_TOKEN={prefix}' + "0" * 63)


def test_huggingface_token_variants() -> None:
    token = fakes.make("huggingface-token")
    prefix = "hf" + "_"
    assert "huggingface-token" in _ids(f'HUGGINGFACE_TOKEN="{token}"')
    assert "huggingface-token" not in _ids(f"HUGGINGFACE_TOKEN={prefix}normal_word")
    assert "huggingface-token" not in _ids(f"HUGGINGFACE_TOKEN={prefix}xxxx")


def test_mailgun_api_key_variants() -> None:
    token = fakes.make("mailgun-api-key")
    prefix = "key" + "-"
    assert "mailgun-api-key" in _ids(f'MAILGUN_API_KEY="{token}"')
    assert "mailgun-api-key" not in _ids(f"MAILGUN_API_KEY={prefix}xxxxx")
    assert "mailgun-api-key" not in _ids(f"MAILGUN_API_KEY={prefix}" + "0" * 31)


def test_heroku_token_variants() -> None:
    token = fakes.make("heroku-token")
    prefix = "HR" + "KU-"
    assert "heroku-token" in _ids(f'HEROKU_API_KEY="{token}"')
    assert "heroku-token" not in _ids(f"HEROKU_API_KEY={prefix}" + "A" * 39)
    assert "heroku-token" not in _ids(f"HEROKU_API_KEY={prefix}" + "A" * 81)


def test_sentry_org_auth_token_variants() -> None:
    token = fakes.make("sentry-org-auth-token")
    sentry_prefix = "snt" + "rys_"
    assert "sentry-org-auth-token" in _ids(f'SENTRY_AUTH_TOKEN="{token}"')
    assert "sentry-org-auth-token" not in _ids(
        f"SENTRY_AUTH_TOKEN={sentry_prefix}payload_short"
    )
    assert "sentry-org-auth-token" not in _ids(
        f"SENTRY_AUTH_TOKEN={sentry_prefix}" + "A" * 221 + "_" + "B" * 43
    )


def test_cloudflare_api_token_variants() -> None:
    token = fakes.make("cloudflare-api-token")
    cloudflare_prefix = "cf" + "ut_"
    assert "cloudflare-api-token" in _ids(f'CLOUDFLARE_API_TOKEN="{token}"')
    assert "cloudflare-api-token" not in _ids(
        f"CLOUDFLARE_API_TOKEN={cloudflare_prefix}" + "A" * 39
    )
    assert "cloudflare-api-token" not in _ids(
        f"CLOUDFLARE_API_TOKEN={cloudflare_prefix}" + "A" * 81
    )


def test_atlassian_api_token_variants() -> None:
    token = fakes.make("atlassian-api-token")
    assert "atlassian-api-token" in _ids(f'ATLASSIAN_API_TOKEN="{token}"')
    atlassian_prefix = "ATAT" + "T3"
    assert "atlassian-api-token" not in _ids(
        f"ATLASSIAN_API_TOKEN={atlassian_prefix}" + "A" * 39
    )
    assert "atlassian-api-token" not in _ids(
        f"ATLASSIAN_API_TOKEN={atlassian_prefix}" + "A" * 251
    )


def test_datadog_api_key_variants() -> None:
    token = fakes.make("datadog-api-key")
    md5_like = "".join(random.choice("0123456789abcdef") for _ in range(32))
    assert "datadog-api-key" in _ids(f'DD_API_KEY="{token}"')
    assert "datadog-api-key" in _ids(f'DATADOG_API_KEY="{token}"')
    assert "datadog-api-key" not in _ids(f'checksum="{md5_like}"')
    assert "datadog-api-key" not in _ids("DD_API_KEY=\"" + "0" * 31 + "\"")
    assert "datadog-api-key" not in _ids("DD_API_KEY=\"" + "0" * 33 + "\"")
