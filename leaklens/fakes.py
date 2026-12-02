"""Deterministic FAKE secret generators for tests and the demo repository.

Author/Owner: Khayyam Sharbatli (Entropy & Quality Engineer)

Every value is assembled at runtime from split prefixes and a seeded RNG, so
this source file never contains a literal secret. That keeps GitHub push
protection and LeakLens's own CI self-scan quiet. None of these values are
valid credentials for any real service.
"""

from __future__ import annotations

import random
import string
from collections.abc import Callable

from leaklens.detectors.checksums import github_crc32_base62

ALNUM = string.ascii_letters + string.digits
B64 = ALNUM + "+/"
URLSAFE = ALNUM + "-_"
HEX = "0123456789abcdef"
UPPER_B32 = string.ascii_uppercase + "234567"


def _rand(rng: random.Random, alphabet: str, n: int) -> str:
    return "".join(rng.choice(alphabet) for _ in range(n))


def _mixed(rng: random.Random, alphabet: str, n: int) -> str:
    """Random string guaranteed to contain upper, lower and digit characters."""
    while True:
        s = _rand(rng, alphabet, n)
        if any(c.isupper() for c in s) and any(c.islower() for c in s) and any(
            c.isdigit() for c in s
        ):
            return s


def aws_access_key_id(rng: random.Random) -> str:
    """Fake AWS access key id."""
    return "AK" + "IA" + _rand(rng, UPPER_B32, 16)


def aws_secret_access_key(rng: random.Random) -> str:
    """Fake 40-char AWS secret access key."""
    return _mixed(rng, B64, 40)


def github_pat(rng: random.Random) -> str:
    """Fake classic GitHub personal access token with a valid checksum."""
    entropy = _mixed(rng, ALNUM, 30)
    return "gh" + "p_" + entropy + github_crc32_base62(entropy)


def github_pat_invalid_checksum(rng: random.Random) -> str:
    """Fake classic GitHub PAT with one changed final checksum character."""
    entropy = _mixed(rng, ALNUM, 30)
    checksum = github_crc32_base62(entropy)
    replacement = "0" if checksum[-1] != "0" else "1"
    return "gh" + "p_" + entropy + checksum[:-1] + replacement


def github_fine_grained(rng: random.Random) -> str:
    """Fake fine-grained GitHub PAT."""
    return "github" + "_pat_" + _mixed(rng, ALNUM, 22) + "_" + _mixed(rng, ALNUM, 59)


def gitlab_pat(rng: random.Random) -> str:
    """Fake GitLab PAT."""
    return "gl" + "pat-" + _mixed(rng, ALNUM, 20)


def slack_bot_token(rng: random.Random) -> str:
    """Fake Slack bot token."""
    return "xo" + "xb-" + _rand(rng, string.digits, 12) + "-" + _rand(rng, string.digits, 13) + \
        "-" + _mixed(rng, ALNUM, 24)


def slack_webhook(rng: random.Random) -> str:
    """Fake Slack incoming webhook URL."""
    up = string.ascii_uppercase + string.digits
    return "https://hooks" + ".slack.com/services/T" + _rand(rng, up, 8) + "/B" + \
        _rand(rng, up, 10) + "/" + _mixed(rng, ALNUM, 24)


def stripe_live(rng: random.Random) -> str:
    """Fake Stripe live secret key."""
    return "sk" + "_live_" + _mixed(rng, ALNUM, 32)


def stripe_test(rng: random.Random) -> str:
    """Fake Stripe test secret key."""
    return "sk" + "_test_" + _mixed(rng, ALNUM, 32)


def google_api_key(rng: random.Random) -> str:
    """Fake Google API key."""
    return "AI" + "za" + _mixed(rng, URLSAFE, 35)


def azure_storage_conn(rng: random.Random) -> str:
    """Fake Azure storage connection string."""
    key = _mixed(rng, B64, 86) + "=="
    return "DefaultEndpointsProtocol=https;AccountName=leaklensdemo;Account" + "Key=" + key + \
        ";EndpointSuffix=core.windows.net"


def twilio_api_key(rng: random.Random) -> str:
    """Fake Twilio API key SID."""
    return "S" + "K" + _rand(rng, HEX, 32)


def sendgrid_key(rng: random.Random) -> str:
    """Fake SendGrid API key."""
    return "S" + "G." + _mixed(rng, URLSAFE, 22) + "." + _mixed(rng, URLSAFE, 43)


def openai_key(rng: random.Random) -> str:
    """Fake OpenAI project key."""
    return "sk" + "-proj-" + _mixed(rng, URLSAFE, 64)


def anthropic_key(rng: random.Random) -> str:
    """Fake Anthropic API key."""
    return "sk" + "-ant-" + "api03-" + _mixed(rng, URLSAFE, 93) + "AA"


def npm_token(rng: random.Random) -> str:
    """Fake npm access token with a valid checksum."""
    entropy = _mixed(rng, ALNUM, 30)
    return "np" + "m_" + entropy + github_crc32_base62(entropy)


def jwt(rng: random.Random) -> str:
    """Fake (unsigned-looking) JWT."""
    return "ey" + "J" + _mixed(rng, URLSAFE, 30) + ".ey" + "J" + _mixed(rng, URLSAFE, 60) + \
        "." + _mixed(rng, URLSAFE, 43)


def password(rng: random.Random) -> str:
    """Fake human-style password."""
    return "Wint3r" + _rand(rng, string.digits, 4) + "!" + _rand(rng, string.ascii_letters, 4)


def high_entropy(rng: random.Random) -> str:
    """Fake 40-char random signing secret with no provider prefix."""
    return _mixed(rng, ALNUM, 40)


def pem_private_key(rng: random.Random, kind: str = "RSA") -> str:
    """Fake PEM private key block (random base64 body, not a real key)."""
    body = _mixed(rng, B64, 64 * 6)
    lines = [body[i : i + 64] for i in range(0, len(body), 64)]
    label = f"{kind} PRIVATE KEY" if kind else "PRIVATE KEY"
    return "\n".join(["-----BEGIN " + label + "-----", *lines, "-----END " + label + "-----"])


def database_uri(rng: random.Random) -> str:
    """Fake Postgres URI with an embedded password."""
    return "postgres" + "ql://app_user:" + _mixed(rng, ALNUM, 18) + "@db.internal:5432/app"


def square_access_token(rng: random.Random) -> str:
    """Fake Square access token."""
    return "sq0" + "atp-" + _mixed(rng, URLSAFE, 22)


def square_oauth_secret(rng: random.Random) -> str:
    """Fake Square OAuth application secret."""
    return "sq0" + "csp-" + _mixed(rng, URLSAFE, 43)


def shopify_token(rng: random.Random) -> str:
    """Fake Shopify Admin API access token."""
    return "shp" + "at_" + _rand(rng, HEX, 32)


def telegram_bot_token(rng: random.Random) -> str:
    """Fake Telegram bot token (bot id, colon, 35-char secret starting with AA)."""
    return str(rng.randint(10**8, 10**10 - 1)) + ":" + "A" + "A" + _mixed(rng, URLSAFE, 33)


def openai_context_key(rng: random.Random) -> str:
    """Fake sk- key of 48 alphanumerics (only reported next to an OpenAI mention)."""
    return "s" + "k-" + _mixed(rng, ALNUM, 48)


def vault_token(rng: random.Random) -> str:
    """Fake HashiCorp Vault service token."""
    return "hv" + "s." + _mixed(rng, URLSAFE, 24)


def doppler_token(rng: random.Random) -> str:
    """Fake Doppler token with a config-name and token segment."""
    return "dp" + ".st" + ".prd" + "." + _mixed(rng, URLSAFE, 32)


def digitalocean_token(rng: random.Random) -> str:
    """Fake DigitalOcean prefixed API token."""
    return "dop" + "_v1_" + _rand(rng, HEX, 64)


def huggingface_token(rng: random.Random) -> str:
    """Fake Hugging Face user token with a runtime-generated suffix."""
    return "hf" + "_" + _rand(rng, string.ascii_letters, 34)


def mailgun_api_key(rng: random.Random) -> str:
    """Fake legacy Mailgun private API key."""
    return "key" + "-" + _rand(rng, HEX, 32)


def datadog_api_key(rng: random.Random) -> str:
    """Fake Datadog API key with a runtime-generated 32-hex suffix."""
    return _rand(rng, HEX, 32)


def heroku_token(rng: random.Random) -> str:
    """Fake Heroku Platform API token."""
    return "H" + "RKU-" + _mixed(rng, URLSAFE, 64)


def sentry_org_auth_token(rng: random.Random) -> str:
    """Fake Sentry organization auth token."""
    payload = _rand(rng, B64, 120)
    secret = _rand(rng, B64, 43)
    return "sntr" + "ys_" + payload + "_" + secret


def cloudflare_api_token(rng: random.Random) -> str:
    """Fake Cloudflare scannable API credential."""
    return "cf" + "ut_" + _rand(rng, ALNUM, 48)


def atlassian_api_token(rng: random.Random) -> str:
    """Fake Atlassian API token with a split prefix."""
    suffix = _mixed(rng, ALNUM, 64) + "="
    return "ATAT" + "T3" + suffix


FACTORIES: dict[str, Callable[[random.Random], str]] = {
    "aws-access-key-id": aws_access_key_id,
    "github-pat": github_pat,
    "github-fine-grained-pat": github_fine_grained,
    "gitlab-pat": gitlab_pat,
    "slack-token": slack_bot_token,
    "slack-webhook": slack_webhook,
    "square-access-token": square_access_token,
    "square-oauth-secret": square_oauth_secret,
    "shopify-token": shopify_token,
    "telegram-bot-token": telegram_bot_token,
    "stripe-live-secret-key": stripe_live,
    "stripe-test-secret-key": stripe_test,
    "google-api-key": google_api_key,
    "azure-storage-connection-string": azure_storage_conn,
    "twilio-api-key": twilio_api_key,
    "sendgrid-api-key": sendgrid_key,
    "openai-api-key": openai_key,
    "anthropic-api-key": anthropic_key,
    "npm-token": npm_token,
    "jwt": jwt,
    "database-uri": database_uri,
    "vault-token": vault_token,
    "doppler-token": doppler_token,
    "digitalocean-token": digitalocean_token,
    "huggingface-token": huggingface_token,
    "mailgun-api-key": mailgun_api_key,
    "datadog-api-key": datadog_api_key,
    "heroku-token": heroku_token,
    "sentry-org-auth-token": sentry_org_auth_token,
    "cloudflare-api-token": cloudflare_api_token,
    "atlassian-api-token": atlassian_api_token,
}


def make(kind: str, seed: int = 1337) -> str:
    """Generate the fake secret for rule ``kind`` with a deterministic seed."""
    return FACTORIES[kind](random.Random(f"{kind}:{seed}"))
