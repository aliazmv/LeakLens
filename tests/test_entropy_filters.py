"""Tests for entropy analysis, false-positive filters and the detection pipeline.

Author/Owner: Khayyam Sharbatli (Entropy & Quality Engineer)
"""

from __future__ import annotations

import base64
import random
import textwrap

import pytest

from leaklens import fakes
from leaklens.config import AllowlistSettings, EntropySettings, LeakLensConfig
from leaklens.detectors.entropy import charset_of, is_high_entropy, shannon_entropy
from leaklens.detectors.filters import (
    glob_match,
    has_inline_ignore,
    is_placeholder,
    looks_like_code_reference,
)
from leaklens.detectors.pipeline import DetectionPipeline
from leaklens.masking import fingerprint, mask_secret, redact_line
from tests.conftest import assert_no_leak


def test_shannon_entropy_basics() -> None:
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaa") == 0.0
    assert shannon_entropy("ab") == pytest.approx(1.0)
    assert shannon_entropy("0123456789abcdef") == pytest.approx(4.0)


def test_charset_classification() -> None:
    assert charset_of("deadbeef0123") == "hex"
    assert charset_of("Zm9vYmFy+/==") == "base64"
    assert charset_of("hello world") is None


def test_high_entropy_detection() -> None:
    s = EntropySettings()
    assert is_high_entropy(fakes.high_entropy(random.Random(1)), s)[0]
    assert not is_high_entropy("ThisIsJustACamelCaseIdentifier", s)[0]
    assert not is_high_entropy("SECRET_KEY_SETTING_NAME_FOR_PROD", s)[0]
    assert not is_high_entropy("/usr/local/share/applications/x", s)[0]
    assert not is_high_entropy("short1A", s)[0]


@pytest.mark.parametrize(
    "value",
    ["changeme", "AKIAIOSFODNN7EXAMPLE", "your-api-key-here", "xxxxxxxxxxxxxxxx", "<TOKEN>",
     "${DB_PASSWORD}", "{{ secret }}", "password", "sk_live_" + "0" * 24, "********",
     "{secret}", "{config.api_key}", "$DB_PASS", "%API_TOKEN%"],
)
def test_placeholders(value: str) -> None:
    assert is_placeholder(value)


def test_real_looking_values_are_not_placeholders() -> None:
    assert not is_placeholder(fakes.make("github-pat"))
    assert not is_placeholder(fakes.password(random.Random(9)))


def test_short_placeholder_markers_match_whole_tokens() -> None:
    for placeholder in (
        "acar",
        "sizin-key-burada",
        "senin-token",
        "numune",
        "ornek",
    ):
        assert is_placeholder(placeholder)

    token = fakes.make("gitlab-pat", seed=2026)
    token = token[:10] + "acar" + token[14:]
    assert "acar" in token.lower()
    findings = _scan([f'GITLAB_TOKEN="{token}"'])
    assert [finding.rule.id for finding in findings] == ["gitlab-pat"]


def test_code_reference_and_helpers() -> None:
    assert looks_like_code_reference("os.environ['X']")
    assert looks_like_code_reference("self.password")
    assert looks_like_code_reference("getpass()")
    assert not looks_like_code_reference("Wint3r2024")
    assert has_inline_ignore('token = "abc"  # leaklens:ignore')
    assert glob_match("tests/unit/test_a.py", ["**/tests/**"])
    assert glob_match("src/app.min.js", ["**/*.min.js"])
    assert glob_match("docs/a.md", ["docs/**"])
    assert not glob_match("src/app.py", ["**/tests/**"])


def test_masking_never_reveals_full_secret() -> None:
    secret = fakes.make("github-pat")
    masked = mask_secret(secret)
    assert masked.startswith(secret[:4]) and masked.endswith(secret[-2:]) and "****" in masked
    assert_no_leak(masked, secret)
    assert mask_secret("abc") == "****"
    assert len(fingerprint(secret)) == 64
    line = f'TOKEN = "{secret}"'
    start = line.index(secret)
    assert_no_leak(redact_line(line, [(start, start + len(secret))]), secret)


def _scan(lines: list[str], path: str = "app/settings.py", cfg: LeakLensConfig | None = None):
    return DetectionPipeline(cfg).scan(path, list(enumerate(lines, start=1)))


def _generated_putty_key() -> tuple[list[str], range, int]:
    rng = random.Random(20261202)

    def fake_b64(size: int) -> str:
        return base64.b64encode(
            bytes(rng.getrandbits(8) for _ in range(size))
        ).decode("ascii")

    public = fake_b64(32)
    private = textwrap.wrap(fake_b64(96), width=64)
    mac = bytes(rng.getrandbits(8) for _ in range(32)).hex()
    lines = [
        "PuTTY-User-Key-File-2: ssh-rsa",
        "Encryption: none",
        "Comment: runtime-generated fixture",
        "Public-Lines: 1",
        public,
        f"Private-Lines: {len(private)}",
        *private,
        f"Private-MAC: {mac}",
    ]
    private_start = 6
    mac_line = len(lines)
    return lines, range(private_start, mac_line), mac_line


def test_putty_private_lines_detected_without_private_mac_entropy() -> None:
    lines, private_block, mac_line = _generated_putty_key()
    pipeline = DetectionPipeline()
    numbered_lines = list(enumerate(lines, start=1))
    raw_matches = pipeline.raw_matches(numbered_lines)
    findings = pipeline.scan("keys/generated.ppk", numbered_lines)
    private_key_found = any(
        finding.rule.id == "private-key" and finding.line_no in private_block
        for finding in findings
    )
    private_mac_entropy_found = any(
        finding.rule.id == "generic-high-entropy" and finding.line_no == mac_line
        for finding in findings
    )
    failures = []
    if not private_key_found:
        failures.append("Private-Lines block was not reported as private-key")
    if private_mac_entropy_found:
        failures.append("Private-MAC was reported as generic-high-entropy")
    if failures:
        raw_rules = [
            (match.rule.id, match.line_no)
            for match in raw_matches
            if match.line_no in private_block or match.line_no == mac_line
        ]
        pytest.fail(
            f"{'; '.join(failures)}; raw rule/line pairs={raw_rules}; "
            f"filter rejection reasons={sorted(pipeline.rejected)}"
        )


def test_private_mac_alone_is_not_generic_high_entropy() -> None:
    rng = random.Random(20261203)
    mac = bytes(rng.getrandbits(8) for _ in range(32)).hex()
    pipeline = DetectionPipeline()
    findings = pipeline.scan("keys/generated.ppk", [(1, f"Private-MAC: {mac}")])
    rule_ids = [finding.rule.id for finding in findings]
    assert "generic-high-entropy" not in rule_ids, (
        "Private-MAC-only line was reported as generic-high-entropy; "
        f"observed rules={rule_ids}, rejection reasons={sorted(pipeline.rejected)}"
    )


def test_pipeline_finds_and_filters() -> None:
    gh = fakes.make("github-pat")
    pw = fakes.password(random.Random(3))
    ent = fakes.high_entropy(random.Random(4))
    lines = [
        f'GITHUB_TOKEN = "{gh}"',
        'API_KEY = "your-api-key-here"',
        'aws_key = "AKIAIOSFODNN7EXAMPLE"',
        f'DB_PASSWORD = "{pw}"',
        "password = get_password()",
        "password = self.settings.password",
        f'signing_key = "{ent}"',
        f'ignored = "{fakes.make("stripe-live-secret-key")}"  # leaklens:ignore',
    ]
    found = _scan(lines)
    rule_ids = [c.rule.id for c in found]
    assert rule_ids == ["github-pat", "generic-password", "generic-high-entropy"]
    for c in found:
        assert_no_leak(c.snippet, c.secret)
        assert "****" in c.snippet


def test_unquoted_identifier_only_kept_in_config_files() -> None:
    assert _scan(["password = hunter2abc"], path="app.py") == []
    assert [c.rule.id for c in _scan(["password = hunter2abc"], path=".env")] == [
        "generic-password"
    ]


def test_self_scan_regressions() -> None:
    # prose in Markdown tables is not a config assignment
    prose = "| Base | e.g. AWS secret = critical, Google key = medium |"
    assert _scan([prose], path="README.md") == []
    # code inside a Python string literal with a trailing \n escape
    assert _scan([r'    "api_secret = settings.API_SECRET\n"'], path="leaklens/demo.py") == []
    assert _scan([r'    "password = new_password\n"'], path="gen.py") == []
    # a real literal password in a config file is still reported
    assert [c.rule.id for c in _scan(["password: Wint3r2024xyz"], path="db.yml")] == [
        "generic-password"
    ]


def test_test_paths_lower_confidence() -> None:
    gh = fakes.make("github-pat")
    normal = _scan([f'T = "{gh}"'], path="src/a.py")[0]
    test = _scan([f'T = "{gh}"'], path="tests/fixtures/a.py")[0]
    assert test.confidence < normal.confidence
    assert "test-path" in test.tags


def test_allowlist_and_excludes() -> None:
    gh = fakes.make("github-pat")
    cfg = LeakLensConfig(allowlist=AllowlistSettings(fingerprints=[fingerprint(gh)]))
    assert _scan([f'T = "{gh}"'], cfg=cfg) == []
    cfg2 = LeakLensConfig(allowlist=AllowlistSettings(rules=["github-pat"]))
    assert _scan([f'T = "{gh}"'], cfg=cfg2) == []
    assert _scan([f'T = "{gh}"'], path="node_modules/x/index.js") == []
    cfg3 = LeakLensConfig(min_confidence=1.0)  # above the 0.99 cap
    assert _scan([f'T = "{gh}"'], cfg=cfg3) == []


def test_stylesheet_false_positive_filters() -> None:
    # 1. Stylesheets should never match generic password
    assert _scan([".passwordInput:focus-within { outline: none; }"], path="style.css") == []
    # 2. Sudoers NOPASSWD and Unix paths should be filtered
    assert _scan(["usruser ALL=(ALL) NOPASSWD: /sbin/reboot"], path="sudoers.sh") == []
    assert _scan(["app ALL=(ALL) NOPASSWD: /usr/bin/systemctl restart nginx"], path="sudoers") == []
    # 3. Kubernetes / object identifiers
    assert _scan(["secretName: 'web-tls-cert'"], path="k8s/ingress.yaml") == []
    assert _scan(["secretRef: my-secret-name"], path="k8s/deployment.yaml") == []
    # 4. Comment prose
    assert _scan(["# Secret: OpenSSL (Generic) Yaratmaq"], path="test.sh") == []
    # 5. Azerbaijani / Turkish sample placeholders
    assert _scan(['SENDGRID_API_KEY = "sizin_sendgrid_acar"'], path="README.md") == []
    # But real passwords in python / config are still captured
    real_pw = "Real" + "SecretP@ssw0rd123"  # built at runtime: no literal secret in source
    real_line = f"ssh.connect('10.0.0.1', password='{real_pw}')"
    assert len(_scan([real_line], path="app.py")) == 1


# --- precise key names, context and file types -----------------------------------------


def _ids(lines: list[str], path: str = "app/settings.py") -> list[str]:
    return [c.rule.id for c in _scan(lines, path=path)]


def test_keyword_inside_random_token_is_not_context() -> None:
    from leaklens.detectors.entropy import has_secret_keyword

    # A certificate / base64 body line that merely contains "kEy" or "Api" by chance
    body = "kEyrkgPH7UIBzg/YsfqikuFgba56awmqxinuaElnMIAkejEWOVt+8Rwu3WwJrfIxwYJOubv5vr8q"
    assert not has_secret_keyword(body, [(0, len(body))])
    assert _ids([body], path="certs/bundle.txt") == []
    # Real key names are still recognised, including camelCase and compounds
    assert has_secret_keyword("clientSecret = x")
    assert has_secret_keyword("APP_KEY=x") and has_secret_keyword("authsecret: x")


def test_identifier_constants_and_key_value_tokens_skipped() -> None:
    assert _ids(["raise HTTPException(status_code=HTTP_401_UNAUTHORIZED)  # auth"]) == []
    ent = fakes.high_entropy(random.Random(11))
    assert _ids([f'auth_secret = "{ent}"']) != []  # real random value still found


def test_certificate_bodies_and_lock_files_skipped() -> None:
    rng = random.Random(5)
    body = "".join(rng.choice(fakes.B64) for _ in range(64))
    assert _ids([f"api_key_hint {body}"], path="requests/cacert.pem") == []
    assert _scan([f'token = "{fakes.make("github-pat")}"'], path="uv.lock") == []
    assert _scan([f'token = "{fakes.make("github-pat")}"'], path="design/logo.ai") == []


def test_password_hashes_are_not_credentials() -> None:
    rng = random.Random(6)
    salt_hash = "".join(rng.choice(fakes.ALNUM + "./") for _ in range(53))
    bcrypt = "$" + "2b$12$" + salt_hash
    assert _ids([f'"hashed_password": "{bcrypt}",']) == []
    assert _ids([f'stored = "{bcrypt}"  # password hash']) == []


def test_dummy_passwords_dropped_in_code_downranked_in_config() -> None:
    from leaklens.detectors.filters import is_dummy_password

    for dummy in ("test-password", "supersecret", "secret2", "incorrect", "development-key"):
        assert is_dummy_password(dummy), dummy
    for real in ("Real" + "SecretP@ssw0rd123", fakes.password(random.Random(8))):
        assert not is_dummy_password(real)
    assert _ids(['login(user="bob", password="supersecret")'], path="app/views.py") == []
    kept = _scan(['DB_PASSWORD="supersecret"'], path=".env")
    assert kept and "dummy-value" in kept[0].tags  # may be a real weak password: keep it


def test_documented_samples_and_constant_placeholders() -> None:
    import base64
    import json

    def b64(obj: dict) -> str:
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")

    rng = random.Random(9)
    sig = "".join(rng.choice(fakes.URLSAFE) for _ in range(43))
    head = b64({"alg": "HS256", "typ": "JWT"})
    sample = f"{head}.{b64({'sub': '1234567890', 'name': 'John Doe'})}.{sig}"
    real = f"{head}.{b64({'sub': 'u-81723', 'role': 'admin'})}.{sig}"
    assert _ids([f'jwt = "{sample}"']) == []
    assert "jwt" in _ids([f'jwt = "{real}"'])
    rfc = "2Yotn" + "FZFEjr1zCsicMWpAA"
    assert _ids([f"Location: http://example.com/cb#access_token={rfc}"]) == []
    assert _ids(["oauth_token_secret = 'USER_OAUTH_TOKEN_SECRET'"]) == []


def test_high_risk_file_types_raise_confidence() -> None:
    pw = fakes.password(random.Random(10))
    base = _scan([f'DB_PASSWORD="{pw}"'], path="app/settings.py")[0].confidence
    risky = _scan([f'DB_PASSWORD="{pw}"'], path="backup/settings.bak")[0]
    assert "high-risk-file" in risky.tags and risky.confidence > base


# --- leaky-repo gaps: URL credentials, credential dotfiles, .npmrc, XML, PEM in code ----


def test_url_credentials_real_vs_documentation() -> None:
    pw = fakes.password(random.Random(21))
    assert "url-credentials" in _ids([f"https://deploy:{pw}@git.internal.io/app.git"])
    # documentation / test URLs: example hosts and dummy passwords
    assert _ids(["proxies = {'http': 'http://user:pass@10.10.1.10:3128/'}"]) == []
    assert _ids([f"see http://tobi:{pw}@example.com"]) == []
    # in a credential store a weak value may be real: kept, but down-ranked
    kept = _scan(["https://bob:" + "password!#@498@github.com"], path=".git-credentials")
    assert kept and "dummy-value" in kept[0].tags


def test_extensionless_credential_files_are_config() -> None:
    from leaklens.detectors.filters import is_config_path

    for name in ("cloud/.credentials", "cloud/.s3cfg", ".netrc", "home/.aws/credentials"):
        assert is_config_path(name), name
    rng = random.Random(22)
    bare = "".join(rng.choice(fakes.ALNUM) for _ in range(40))
    assert _ids([f"aws_secret_access_key = {bare}"], path="cloud/.credentials") != []


def test_npmrc_registry_lines_and_xml_passwords() -> None:
    rng = random.Random(23)
    tok = "".join(rng.choice(fakes.HEX) for _ in range(36))
    assert "npmrc-auth" in _ids([f"//registry.npmjs.org/:_authToken={tok}"], path=".npmrc")
    pw = fakes.password(random.Random(24))
    assert "xml-password" in _ids([f"<Pass>{pw}</Pass>"], path="filezilla/sitemanager.xml")


def test_pem_header_inside_scanner_config_is_not_a_key() -> None:
    lines = [
        "regex = '''-----BEGIN EC PRIVATE KEY-----'''",
        'tags = ["key", "EC"]',
        "",
    ]
    assert [c for c in _scan(lines, path="gitleaks.toml") if c.rule.id == "private-key"] == []


def test_registry_paths_and_guids_are_not_secrets() -> None:
    # Sysmon / Wazuh rules: public Outlook MAPI profile key and an AppX class id.
    # Ids are assembled from short pieces so this test file itself stays scan-clean.
    mapi = "".join(("9375CFF04131", "11d3B88A0010", "4B2A6676"))
    appx = "".join(("AppX82a6gwre", "4fdg3bt635tn", "5ctqjf8msdd2"))
    guid = "-".join(("AB8902B4", "09CA", "4bb6", "B78D", "A8F59079A8D5"))
    lines = [
        r"<TargetObject>SOFTWARE\Microsoft\Office\;\Outlook\Profiles\;"
        + "\\" + mapi + r"\;\HTTP Password</TargetObject>",
        r'<TargetObject name="Bypass User Access Control">\Software\Classes'
        + "\\" + appx + r"\Shell\open\command</TargetObject>",
        "<TargetObject>access key {" + guid + "}</TargetObject>",
    ]
    assert _ids(lines, path="sysmon-configuration/sysmonconfig.xml") == []
    ent = fakes.high_entropy(random.Random(31))
    assert _ids([f'api_secret = "{ent}"'], path="sysmonconfig.xml") != []


# --- names, paths, templates and code (gitleaks generic false-positive corpus) ----------


def test_names_paths_templates_and_code_are_not_secrets() -> None:
    import base64

    encoded = base64.b64encode(b"EXAMPLEiiuWREHFcrHI3zK0Ldeno/sKf9oZz8amv2cok6PckQ=\n").decode()
    negatives = [
        "secret: foo-credentials",                          # Kubernetes object name
        "secret: ClientSecretReference",                    # CamelCase type / object name
        "password: reposure-registry-secrets",              # names a credential object
        "secret: /secrets/some/service-account.json",       # file path
        "secret: material/form-textbox-password.svg",       # file name
        "secret: '$(params.SOME_PASSWORD)'",                 # Tekton parameter
        "secret: '[[.Some.Build.Secret]]'",                 # Go template
        "secret: '@@FILE:/some/file/path@@'",               # Maven / Ansible marker
        "secret: '$SOME_ENV_VARIABLE-optional-text'",       # environment reference
        "secret: '[SOME_RANDOM_SECRET]'",                   # bracketed name
        "secret: ALL_UPPER_LETTERS_OR_UNDERSCORES",         # constant name
        "secret: '#!/usr/bin/python3'",                     # shebang
        "secret: 'true|false'",                             # enum values
        "secret: abcdef0123456789",                         # sequential placeholder
        f"aws_secret: {encoded}",                           # base64 of EXAMPLE...
        "secret=insert user Secret",                        # prose
        "secret: \").append(toIndentedString(password)).append(\"",  # generated code
    ]
    for line in negatives:
        assert _ids([line], path="deploy/values.yaml") == [], line


def test_value_repeating_a_word_of_its_key_is_a_label() -> None:
    # test fixtures: the value names the field it fills
    assert _ids(['    secret_masked="masked",'], path="tests/test_risk.py") == []
    assert _ids(["api_key_status: status"], path="deploy/values.yaml") == []
    # a random value under the same key is still a secret
    ent = fakes.high_entropy(random.Random(53))
    assert "generic-password" in _ids([f'secret_masked = "{ent}"'])
    # under a password key the echoed word can be a real weak password
    # (built at runtime so LeakLens' own self-scan does not report this fixture)
    word = "back" + "up"
    weak = f"db_password_{word} = {chr(34)}{word}{chr(34)}"
    assert "generic-password" in _ids([weak], path="config/db.ini")


def test_pass_as_a_whole_key_segment_is_a_password_key() -> None:
    # sample_secrets' postgres_model.js, leaky-repo's .ftpconfig / .bash_profile
    ent = fakes.high_entropy(random.Random(61))
    for key in ('var pg_pass=', "DB_PASS=", "smtp.pass: ", 'const dbPass = ', '"pass": ',
                "export MLAB_PASS=", "mail_pass_prod = "):
        assert "generic-password" in _ids([f'{key}"{ent}"'], path="app/config.js"), key
    # "pass" inside a longer word is not a password key
    for key in ("bypass = ", "compass_heading = ", "passthrough = ", "surpass: ",
                "passenger = ", "classpass = ", "bypassCache = "):
        assert _ids([f'{key}"{ent}"'], path="app/config.js") == [], key


def test_php_scope_operator_and_ternary_are_not_assignments() -> None:
    ent = fakes.high_entropy(random.Random(62))
    # symfony-console: AddEventAliasesPass::class, $ok ? 'pass' : 'cancel'
    assert _ids(["$c->addCompilerPass(AddEventAliasesPass::class, [1]);"]) == []
    assert _ids(["$this->assertSame($ok ? 'pass' : 'cancelled', $out);"]) == []
    assert _ids([f"$x = $ok ? 'password' : '{ent}';"]) == []
    # a plain PHP array entry is still an assignment
    assert "generic-password" in _ids([f"'pass' => '{ent}',"], path="app/config.php")


def test_other_tools_not_a_secret_comments_only_silence_generic_rules() -> None:
    ent = fakes.high_entropy(random.Random(41))
    for marker in ("# nosec", "//nolint:gosec", "# notsecret", "# not a secret"):
        assert _ids([f'api_secret = "{ent}"  {marker}']) == [], marker
    assert _ids([f'api_secret = "{ent}"  # noqa']) != []        # flake8 marker: not ours
    gh = fakes.make("github-pat", seed=41)
    assert "github-pat" in _ids([f'TOKEN = "{gh}"  # nosec'])   # provider formats stay


def test_random_keys_uuids_and_passphrases_are_still_found() -> None:
    import uuid

    rng = random.Random(77)
    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*-_=+"
    raw = "".join(rng.choice(alphabet) for _ in range(46))
    django_key = raw[:15] + "((" + raw[15:30] + ")" + raw[30:]  # unbalanced, like real keys
    assert "generic-password" in _ids([f"SECRET_KEY = '{django_key}'"])

    secret_id = str(uuid.UUID(int=rng.getrandbits(128)))
    lookup = ("msg: \"{{ lookup('vault_read', 'auth/approle/role-id', secret_id='"
              + secret_id + "') }}\"")
    assert "generic-password" in _ids([lookup], path="playbook.yml")

    passphrase = "-".join(["correct", "horse", "battery", "staple"])
    assert "generic-password" in _ids([f"password: {passphrase}"], path="deploy/values.yaml")
    chunk = "".join(rng.choice("0123456789abcdef") for _ in range(32))
    assert "generic-password" in _ids([f"secret: quickstart-{chunk}"], path="deploy/values.yaml")


def test_benchmark_false_positive_patterns_are_not_secrets() -> None:
    """Shapes found by the 2026-12-08 public-benchmark triage (docs/EVALUATION.md)."""
    rng = random.Random(1208)
    hexval = "".join(rng.choice("0123456789abcdef") for _ in range(32))
    basic = base64.b64encode(b"admin:password").decode()
    cases = [
        # generated parser code and a Java class name: identifiers, not tokens
        ("private final int jjMoveStringLiteralDfa0_3(long active0)  // token", "src/P.java"),
        ('"name":"com.example.Java17RecordReflectionTest$PrivateRecord", "key": 1', "r.json"),
        # the value of a hash field in a minified library
        ('loader({"api_key":"x","JSHash":"' + hexval + '"})', "assets/jsapi.js"),
        # HTTP Basic header of dummy credentials in a test
        ('assert.Equal(t, authorizationHeader(user, pass), "Basic ' + basic + '")',
         "pkg/auth_test.go"),
        # Rails routes, references and scaffolds
        # (built at runtime so LeakLens' own self-scan does not report these fixtures)
        ('  match "forgot_' + 'password" => "password_resets#forgot_' + 'password"',
         "config/routes.rb"),
        ("  :password => @normal_user.clear_password,", "spec/features/a_spec.rb"),
        ("  self.password_salt = BCrypt::Engine.generate_salt", "app/models/user.rb"),
        ("  password: MyString", "test/fixtures/users.yml"),
        ("google.loader.ApiKey = 'notsupplied';", "assets/jsapi.js"),
        # Firefox logins.json: a timestamp under a password-named key
        ('      "timePasswordChanged": 1515902314887,', "profile/logins.json"),
        # documentation example in a README
        ("//    <pass" + "word>" + "123" + "</pass" + "word>", "README.md"),
    ]
    for line, path in cases:
        assert _ids([line], path=path) == [], line


def test_benchmark_filters_keep_real_secrets() -> None:
    rng = random.Random(1209)
    token = fakes.high_entropy(rng)
    # a random token is still found (not mistaken for a word identifier)
    assert "generic-password" in _ids([f'api_key = "{token}"'])
    # a random hex value under a non-hash key is still a secret
    hexval = "".join(rng.choice("0123456789abcdef") for _ in range(40))
    assert _ids([f'"api_secret": "{hexval}"'], path="settings.json") != []
    # HTTP Basic header with a real-looking password is still reported
    pw = "".join(rng.choice("abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789")
                 for _ in range(18))
    basic = base64.b64encode(f"deploy:{pw}".encode()).decode()
    assert _ids([f'auth_header = "Basic {basic}"']) != []
    # a numeric password (not a timestamp key) is still reported in config
    pin = "".join(rng.choice("0123456789") for _ in range(8))
    assert "generic-password" in _ids([f"db_password={pin}"], path="config/.env")
    # a route-like string with upper case / symbols is not a route
    assert "generic-password" in _ids([f'password = "Pa#{token[:12]}"'])


def test_benchmark_filters_stay_narrow() -> None:
    """Real secrets that resemble the filtered shapes (code review of PR #21)."""
    rng = random.Random(1210)
    token = fakes.high_entropy(rng)
    q = chr(34)
    # a hash word next to a credential word: an HMAC / webhook signing secret
    assert _ids([f"HMAC_SHA256_SECRET = {q}{token}{q}"]) != []
    assert _ids([f"WEBHOOK_SHA256_KEY = {q}{token}{q}"]) != []
    # a PIN under a key that merely contains "count" / "date" (account, candidate)
    pin = "".join(rng.choice("0123456789") for _ in range(8))
    assert "generic-password" in _ids([f"ACCOUNT_PASSWORD={pin}"], path="config/.env")
    # "#" in a password outside a Rails routes file
    assert "generic-password" in _ids([f"DB_PASSWORD={q}admin#prod{q}"], path="config/.env")
    # leetspeak password starting with "@" (no member access, so not a Ruby reference)
    assert "generic-password" in _ids(["DB_PASSWORD=@dmin" + "2024"], path="config/.env")
    # 123456 in a connection URL in code is a real credential
    url = "mysql://root:" + "123456" + "@10.0.0.5/prod"
    assert "database-uri" in _ids([f"engine = create_engine('{url}')"], path="app.py")
    # a quoted word passphrase under a secret key is still checked by the entropy rule
    phrase = "Purple" + "Monkey" + "Dishwasher" + "42"
    assert _ids([f"SECRET_KEY = {q}{phrase}{q}"]) != []
    # Basic credentials of dummy words are only dropped in tests
    basic = base64.b64encode(b"admin:password").decode()
    line = 'assert.Equal(t, authorizationHeader(user, pass), "Basic ' + basic + '")'
    assert _ids([line], path="pkg/auth_test.go") == []
    assert _ids([line], path="pkg/auth.go") != []


def test_hash_field_check_is_fast_on_long_lines() -> None:
    import time

    token = fakes.high_entropy(random.Random(1211))
    line = "token " + "a" * 100_000 + f' x = "{token}"'
    started = time.perf_counter()
    _ids([line], path="build/out.json")
    assert time.perf_counter() - started < 2.0


def _rule_ids(path: str, line: str) -> list[str]:
    return [c.rule.id for c in DetectionPipeline().scan(path, [(1, line)])]


def test_asset_file_names_are_not_mailgun_keys() -> None:
    # Rails asset manifests name files key-<md5>.png; same shape as a legacy Mailgun key
    digest = "d3" + "9f0c1a7b2e4d6f8a0c1b3d5e7f9a2c"
    assert _rule_ids("public/assets/manifest.yml", f"key.png: key-{digest}.png") == []
    assert _rule_ids("public/assets/manifest.yml", f"app.css: key-{digest}.css") == []
    # a real key keeps being reported, also at the end of a sentence or before .json
    assert _rule_ids("config/mail.rb", f"api_key = 'key-{digest}'") == ["mailgun-api-key"]
    assert _rule_ids("README.md", f"The key is key-{digest}. Rotate it.") == ["mailgun-api-key"]
    assert _rule_ids("a.js", f"k='key-{digest}'.json") == ["mailgun-api-key"]


def test_rfc6455_sample_websocket_key_is_a_documented_sample() -> None:
    sample = "dGhlIHNhbXBsZSBub25j" + "ZQ=="  # base64("the sample nonce"), RFC 6455 section 1.3
    line = f'req.Header.Set("Sec-WebSocket-Key", "{sample}")'
    assert _rule_ids("ws_test.go", line) == []
