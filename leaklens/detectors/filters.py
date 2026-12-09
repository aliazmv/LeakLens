"""False-positive reduction: placeholders, code references, test paths, allowlists.

Author/Owner: Khayyam Sharbatli (Entropy & Quality Engineer)
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from itertools import pairwise
from pathlib import PurePosixPath

from leaklens.config import LeakLensConfig
from leaklens.detectors.regex import RawMatch

INLINE_IGNORE_MARKERS: tuple[str, ...] = (
    "leaklens:ignore",
    "leaklens: ignore",
    "pragma: allowlist secret",  # detect-secrets compatibility
    "gitleaks:allow",  # gitleaks compatibility
)

PLACEHOLDER_SUBSTRINGS: tuple[str, ...] = (
    "xxxx", "example", "changeme", "change_me", "change-me", "dummy", "placeholder",
    "your_", "your-", "yourkey", "yourtoken", "yourpassword", "<", ">", "${", "{{", "%(",
    "redacted", "sample", "insert_", "insert-", "replace_me", "replaceme", "replace-me",
    "todo", "fixme", "****", "...", "foobar", "lorem", "notreal", "not_real", "not-a-real",
    "fake", "mock", "secret_here", "key_here", "token_here", "password_here",
    "not-real", "notactually", "not-actually", "not_actually", "to_replace", "to-replace",
    "toreplace", "notsupplied", "not_supplied", "not-supplied",
    "sizin", "senin", "acar", "numune", "ornek",
)
_SHORT_PLACEHOLDER_WORDS = frozenset(
    marker
    for marker in PLACEHOLDER_SUBSTRINGS
    if marker.isalnum() and len(marker) <= 5
) | {"numune"}
_LONG_OR_SYMBOL_PLACEHOLDERS = tuple(
    marker
    for marker in PLACEHOLDER_SUBSTRINGS
    if marker not in _SHORT_PLACEHOLDER_WORDS and marker not in {"<", ">"}
)
_ANGLE_PLACEHOLDER = re.compile(r"<[^<>]+>")
PLACEHOLDER_EXACT: frozenset[str] = frozenset(
    {
        "password", "passwd", "secret", "changeme", "none", "null", "nil", "true", "false",
        "undefined", "empty", "string", "value", "required", "optional", "default", "env",
        "test", "testing", "demo", "username", "user", "admin", "token", "apikey", "api_key",
        "focus", "hover", "active", "visited", "button", "input", "base64string",
        "mystring", "mytext",  # Rails scaffold / fixture defaults
    }
)
STYLE_SUFFIXES: frozenset[str] = frozenset(
    {".css", ".scss", ".sass", ".less", ".styl", ".svg", ".map"}
)
PATH_PREFIXES: tuple[str, ...] = (
    "/usr/", "/bin/", "/sbin/", "/etc/", "/opt/", "/var/", "/dev/", "/tmp/",
    "./", "../", "c:\\", "c:/", "d:\\", "d:/",
)
OBJECT_KEY_NAMES: frozenset[str] = frozenset(
    {
        "secretname", "secret_name", "secret-name", "secretkeyref",
        "secretref", "keyname", "keyref", "configmapkeyref", "nopasswd",
    }
)
CSS_KEYWORDS: frozenset[str] = frozenset(
    {
        "focus", "focus-within", "focus-visible", "hover", "active", "visited",
        "target", "checked", "disabled", "empty", "first-child", "last-child",
        "none", "inherit", "initial", "unset", "solid", "transparent", "auto",
        "block", "inline", "inline-block", "flex", "grid", "hidden", "visible",
        "border-box", "content-box", "pointer", "cursor", "relative", "absolute",
        "fixed", "sticky",
    }
)
CONFIG_SUFFIXES: frozenset[str] = frozenset(
    {
        ".env", ".ini", ".cfg", ".conf", ".config", ".properties", ".yml", ".yaml", ".toml",
        ".json", ".xml", ".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd", ".tf", ".tfvars",
        ".txt", ".sql", ".npmrc", ".pypirc", ".netrc", ".dockerfile",
        ".envrc", ".prod", ".secret", ".private", ".bak", ".backup",
    }
)
#: high-risk file types: secrets found here are rarely examples
HIGH_RISK_SUFFIXES: frozenset[str] = frozenset(
    {".env", ".envrc", ".secret", ".private", ".key", ".bak", ".backup", ".prod", ".enc"}
)
#: public certificate material: base64 bodies are high-entropy but not secret
#: (private keys in these files are still caught by the PEM rule)
CERTIFICATE_SUFFIXES: frozenset[str] = frozenset(
    {".pem", ".crt", ".cer", ".der", ".p7b", ".p7c", ".ca-bundle"}
)
#: example credentials published in RFCs and vendor docs (public, never valid)
KNOWN_SAMPLE_VALUES: tuple[str, ...] = (
    "2YotnFZFEjr1zCsicMWpAA",  # RFC 6749 example access_token
    "tGzv3JOkF0XG5Qx2TlKWIA",  # RFC 6749 example refresh_token
    "SplxlOBeZQQYbYS6WxSbIA",  # RFC 6749 example authorization code
    "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",  # jwt.io sample signature
    "dGhlIHNhbXBsZSBub25jZQ==",  # RFC 6455 sample Sec-WebSocket-Key ("the sample nonce")
)
#: the value is the stem of a static asset's file name (key-<digest>.png in a Rails manifest)
_ASSET_FILE_SUFFIX = re.compile(
    r"\.(?:png|jpe?g|gif|svg|ico|webp|bmp|css|js|map|woff2?|ttf|eot)\b", re.IGNORECASE
)
#: claim values used by tutorial JWTs (jwt.io default, FastAPI docs, ...)
SAMPLE_JWT_MARKERS: tuple[str, ...] = (
    "john doe", "johndoe", "jane doe", "janedoe", "1234567890", "example", "test", "alice",
    "\"foo\"", "\"bar\"",
)
#: words that dummy passwords are built from ("test-password", "supersecret", "secret2")
DUMMY_PASSWORD_WORDS: frozenset[str] = frozenset(
    {
        "test", "tests", "testing", "secret", "secrets", "super", "my", "your", "the",
        "password", "passwd", "pass", "pwd", "pw", "incorrect", "wrong", "invalid", "bad",
        "good", "foo", "bar", "baz", "qux", "hello", "world", "qwerty", "letmein", "welcome",
        "admin", "root", "user", "some", "hash", "hashed", "abc", "xyz", "sample", "demo",
        "dev", "local", "default", "new", "old", "key", "token", "api", "top", "very",
        "strong", "weak", "temp", "tmp", "guest", "me", "one", "two", "pass1", "word",
        "development", "alice", "bob", "config", "hidden", "something", "data", "sub",
    }
)
_PASSWORD_HASH = re.compile(
    r"\$(?:2[abxy]\$\d{2}\$[./A-Za-z0-9]{53}|argon2(?:id|i|d)\$[^\s\"'`]+"
    r"|pbkdf2[\w-]*\$[^\s\"'`]+|scrypt\$[^\s\"'`]+|[156]\$[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{20,})"
)
_HASH_KEY_WORDS: tuple[str, ...] = ("hash", "digest", "checksum", "fingerprint", "salted")
#: whole key segments naming a hash / checksum field (``JSHash``, ``sha256``, ``etag``)
_HASH_SEGMENTS: frozenset[str] = frozenset(
    {"hash", "digest", "checksum", "fingerprint", "sha1", "sha256", "sha512", "md5", "etag"}
)
#: segments that make a key a credential even next to a hash word (``HMAC_SHA256_SECRET``)
_CREDENTIAL_SEGMENTS: frozenset[str] = frozenset(
    {"secret", "key", "token", "password", "passwd", "pass", "pwd", "salt", "auth", "api",
     "hmac", "private", "credential", "credentials", "signing", "webhook", "vault"}
)
_KEY_SEGMENT = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")
_ALPHA_RUN = re.compile(r"[a-z]+")
#: the key a value is assigned to: ``"JSHash":"``, ``sha256 = '``, ``checksum: ``
_KEY_BEFORE = re.compile(r"([A-Za-z_][\w.\-]{0,63})[\"']?\s*(?::|=|=>)\s*[\"']?$")
#: extensionless credential / config files (``~/.aws/credentials``, ``.s3cfg``, ``.netrc``)
CREDENTIAL_FILENAMES: frozenset[str] = frozenset(
    {
        "credentials", "config", ".credentials", ".s3cfg", ".netrc", ".pgpass", ".boto",
        ".git-credentials", ".esmtprc", ".ftpconfig", ".my.cnf", ".dockercfg", "htpasswd",
    }
)
#: RFC 2606 / documentation hosts used in URL examples
EXAMPLE_HOSTS: tuple[str, ...] = (
    "example.com", "example.org", "example.net", ".example", ".test", ".invalid",
)
#: characters that never occur in a PEM base64 body (a header inside code / config)
_NOT_PEM_BODY = re.compile(r"[\[\]\"'$(){}|\\<>;,]")
#: USER_OAUTH_TOKEN, YOUR_API_SECRET: an upper-case name used as a value placeholder
_CONSTANT_PLACEHOLDER = re.compile(r"^[A-Z][A-Z0-9_]*(?:TOKEN|SECRET|KEY|PASSWORD|PASS)[A-Z0-9_]*$")
_CODE_REF_CHARS = set("()[]{}$%")
_DOTTED_IDENT = re.compile(r"^[A-Za-z_][\w]*(?:\.[A-Za-z_][\w]*)+$")
#: member access on a Ruby instance variable or a namespaced class: @user.password,
#: BCrypt::Engine.generate_salt (``@dmin2024`` alone is a password, not a reference)
_RUBY_OR_NAMESPACE_REF = re.compile(
    r"^@{1,2}[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+$|^[A-Za-z_]\w*(?:::[A-Za-z_]\w*)+(?:\.[A-Za-z_]\w*)+$"
)
#: Rails route target "controller#action" ("password_resets#forgot_password")
_ROUTE_TARGET = re.compile(r"^[a-z_][a-z0-9_/]*#[a-z_][a-z0-9_]*[!?]?$")
#: key words that make a password-named field a time stamp (timePasswordChanged)
_TIME_KEY_WORDS: tuple[str, ...] = ("time", "changed", "created", "updated", "modified", "expir")
#: Unix time in seconds or milliseconds, 2001-2033
DOC_SUFFIXES: frozenset[str] = frozenset({".md", ".rst", ".adoc", ".asciidoc"})
_ASCENDING_DIGITS = re.compile(r"^(?:123|1234|12345|123456|1234567|12345678|123456789)$")
_EPOCH = re.compile(r"^1\d{9}(?:\d{3})?$")
_BARE_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
#: f-string / format / shell / batch interpolation: {name}, {0}, $VAR, %VAR%
_INTERPOLATION = re.compile(r"\{[A-Za-z_0-9][\w.\[\]'\"]*\}|^\$[A-Za-z_]\w*$|^%[A-Za-z_]\w*%$")
_GENERIC_RULES = frozenset({"generic-password", "generic-high-entropy"})

# ---- values that name, locate or template a secret instead of being one (generic rules)
#: another tool's explicit "not a secret" annotation inside a comment (bandit, gosec, ...)
_FOREIGN_IGNORE = re.compile(
    r"(?:#|//|/\*|--|;)\s*(?:nosec\b|nolint:\s*gosec|not[\s_-]?a?[\s_-]?secret\b)", re.I
)
#: template / expression syntax: Jinja, Helm, Go, Ruby, JSONPath. Only brace and bracket
#: markers: random keys (Django, base64) never contain these, but often contain "$(" or "@@"
_TEMPLATE_MARKERS: tuple[str, ...] = ("{{", "}}", "[[", "]]", "#{", "%{", "{.", "[*]")
#: shell / Tekton $(params.X) and Maven/Ansible @@VAR@@: only as a complete, closed pair
_PAIRED_TEMPLATE = re.compile(r"\$\([\w.\s]+\)|@@[\w:/.\-]+@@")
_ENV_REFERENCE = re.compile(r"^\$[A-Z_][A-Z0-9_]*(?![a-z])")  # $SOME_ENV_VAR-suffix
_BRACKET_NAME = re.compile(r"^\[[A-Z0-9_%\-\s]+\]$")  # [SOME_RANDOM_SECRET]
_METHOD_CALL = re.compile(r"\.[A-Za-z_]\w*\(")  # ").append(x)"
_ALTERNATION = re.compile(r"^\w+(?:\|\w+)+$")  # true|false
_CSS_SELECTOR = re.compile(r"^[.#][a-z][a-z0-9_]*(?:-[a-z0-9_]+)+$")  # .odc-key-selector
_FILE_NAME = re.compile(
    r"^[\w.~/\-]+\.(?:json|ya?ml|tmpl|tpl|j2|conf|cfg|ini|toml|txt|svg|png|jpe?g|gif|ico|xml"
    r"|pem|crt|cer|key|p12|pfx|jks|keystore|sh|py|js|ts|rb|go|java|properties|env|log|md|html?"
    r"|css|csv|db|sqlite)$",
    re.I,
)
_PATH_VALUE = re.compile(r"^(?:~|\.{1,2})?/?[a-z0-9_.\-]+(?:/[a-z0-9_.\-]+)+/?$")  # lower-case
_UPPER_CONSTANT = re.compile(r"^_*[A-Z]+(?:[_\-][A-Z]+)*_*$")  # APPLICATION_RESOURCES
_WORD_SEQUENCE = re.compile(r"^[a-z][a-z0-9]*(?:[_\-][a-z0-9]+)+$")  # foo-credentials
_CAMEL_WORDS = re.compile(r"^(?:[A-Z][a-z]+){3,}(?:_?[vV]\d+)?$")  # SomeClientSecretYo
_PASSWORD_KEY = re.compile(r"pass|pwd")
_BASE64_VALUE = re.compile(r"^[A-Za-z0-9+/]{16,}={0,2}$")
_DECODED_MARKERS: tuple[str, ...] = ("example", "placeholder", "dummy", "changeme", "notreal")
_VOWELS = set("AEIOU")
#: words that make a value the *name* of a credential object, even under a password key
_REFERENCE_NOUNS: frozenset[str] = frozenset(
    {
        "credential", "credentials", "secret", "secrets", "key", "keys", "cert", "certs",
        "certificate", "certification", "auth", "authentication", "configuration",
        "kubeconfig", "registry", "encryption", "uuid", "vault", "keystore", "truststore",
        "password", "passwd", "token", "tokens",
    }
)


@dataclass
class FilterDecision:
    """Outcome of evaluating one candidate."""

    keep: bool
    reason: str = ""
    confidence_delta: float = 0.0
    tags: list[str] = field(default_factory=list)


def is_placeholder(secret: str) -> bool:
    """True for template values such as ``changeme``, ``<your-key>`` or ``xxxxxxxx``."""
    s = secret.strip().strip("\"'`")
    low = s.lower()
    if low in PLACEHOLDER_EXACT:
        return True
    if any(p in low for p in _LONG_OR_SYMBOL_PLACEHOLDERS) or _ANGLE_PLACEHOLDER.search(s):
        return True
    if any(token in _SHORT_PLACEHOLDER_WORDS for token in re.findall(r"[a-z0-9]+", low)):
        return True
    if _INTERPOLATION.search(s):
        return True
    core = re.sub(r"^(?:[a-z]{2,4}[_-])+", "", low)  # strip prefixes like sk_live_ / ghp_
    if len(core) >= 6 and len(set(core)) <= 3:
        return True  # aaaaaa, 000000, abababab
    if len(core) >= 12 and _ascending_runs(core) <= 2:
        return True  # abcdef0123456789, 0123456789abcdef
    return core in ("0123456789", "123456789", "1234567890", "abcdefghijklmnopqrstuvwxyz")


def _ascending_runs(s: str) -> int:
    """Number of runs of consecutive characters (``abcdef0123`` has two)."""
    return 1 + sum(1 for a, b in pairwise(s) if ord(b) != ord(a) + 1)


_TRAILING_ESCAPES = re.compile(r"(?:\\[nrt])+$")


def strip_trailing_escapes(value: str) -> str:
    r"""Drop literal ``\n`` / ``\r`` / ``\t`` escapes left by matching inside a string literal."""
    return _TRAILING_ESCAPES.sub("", value)


def looks_like_code_reference(value: str) -> bool:
    """True if an unquoted value is an expression rather than a literal."""
    value = strip_trailing_escapes(value)
    if any(c in _CODE_REF_CHARS for c in value):
        return True
    return bool(_DOTTED_IDENT.match(value) or _RUBY_OR_NAMESPACE_REF.match(value))


def is_config_path(path: str) -> bool:
    """Files where unquoted ``KEY=value`` assignments are literal values."""
    p = PurePosixPath(path)
    name = p.name.lower()
    if name.startswith(".env") or name in {"dockerfile", "docker-compose.yml", "procfile"}:
        return True
    if name in CREDENTIAL_FILENAMES or (name.startswith(".") and not p.suffix):
        return True  # dotfiles without an extension are configuration (.s3cfg, .netrc)
    return p.suffix.lower() in CONFIG_SUFFIXES


def glob_match(path: str, patterns: list[str]) -> bool:
    """Match a repo-relative POSIX path against ``**``-style glob patterns."""
    p = path.replace("\\", "/")
    if p.startswith("./"):
        p = p[2:]
    return any(fnmatchcase(p, pat) or fnmatchcase("/" + p, pat) for pat in patterns)


def has_inline_ignore(line: str) -> bool:
    """True if the source line carries a ``leaklens:ignore`` style marker."""
    low = line.lower()
    return any(m in low for m in INLINE_IGNORE_MARKERS)


def _segmentable(word: str, vocabulary: frozenset[str]) -> bool:
    """True if ``word`` is a concatenation of vocabulary words (``supersecret``)."""
    ok = [True] + [False] * len(word)
    for i in range(1, len(word) + 1):
        ok[i] = any(ok[j] and word[j:i] in vocabulary for j in range(max(0, i - 12), i - 1))
    return ok[len(word)]


def is_dummy_password(value: str) -> bool:
    """True for values made only of dummy words and digits.

    ``test-password``, ``supersecret``, ``secret2``, ``incorrect``, ``password123`` are
    dummies; ``RealSecretP@ssw0rd123`` or a random string is not.
    """
    spaced = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", value).lower()
    words = _ALPHA_RUN.findall(spaced)
    if not words:
        return False
    return all(_segmentable(w, DUMMY_PASSWORD_WORDS) for w in words)


def is_sample_jwt(token: str) -> bool:
    """True if a JWT's payload carries well-known tutorial claims (``John Doe``)."""
    parts = token.split(".")
    if len(parts) < 2:
        return False
    payload = parts[1] + "=" * (-len(parts[1]) % 4)
    try:
        claims = json.loads(base64.urlsafe_b64decode(payload))
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return False
    text = json.dumps(claims).lower()
    return any(marker in text for marker in SAMPLE_JWT_MARKERS)


def is_encoded_placeholder(value: str) -> bool:
    """True if a base64 value decodes to text containing ``EXAMPLE`` / ``placeholder`` / ...."""
    if not _BASE64_VALUE.match(value) or len(value) % 4:
        return False
    try:
        text = base64.b64decode(value, validate=True).decode("ascii")
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return False
    text = text.strip()
    return text.isprintable() and any(m in text.lower() for m in _DECODED_MARKERS)


def is_encoded_dummy_credential(value: str) -> bool:
    """True if a base64 value is HTTP Basic ``user:password`` made of dummy words only."""
    if not _BASE64_VALUE.match(value) or len(value) % 4:
        return False
    try:
        text = base64.b64decode(value, validate=True).decode("ascii")
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return False
    user, sep, password = text.partition(":")
    return bool(sep and user and password and text.isprintable()
                and is_dummy_password(user) and is_dummy_password(password))


def _key_segments(key: str) -> set[str]:
    """``JSHash`` -> {js, hash}; ``HMAC_SHA256_SECRET`` -> {hmac, sha, 256, secret}."""
    out: set[str] = set()
    for part in re.split(r"[_.\-\s]+", key):
        segs = [x.lower() for x in _KEY_SEGMENT.findall(part)]
        out.update(segs)
        out.update(a + b for a, b in pairwise(segs) if b.isdigit())  # sha + 256 -> sha256
    return out


def non_secret_value(
    value: str, key_name: str, line: str, start: int, end: int, quoted: bool
) -> str | None:
    """Why an assigned value is a name, path, template or code rather than a secret.

    Returns a filter reason, or ``None`` if the value may be a real secret. Machine secrets
    are random; values that *name* a secret (``foo-credentials``, ``SomeClientSecret``) are
    only treated as names under ``secret`` / ``key`` style keys, because a human passphrase
    under a password key can be a few ordinary words. Under a password key a word sequence
    is a name only when it contains a credential noun (``reposure-registry-secrets``).
    """
    v = value
    # secret_masked="masked", token_type="type": the value repeats a word of its own key,
    # so it labels the field instead of filling it. Not under password keys, where
    # root_password="root" is a real (weak) credential.
    if (
        re.fullmatch(r"[a-z]{3,}", v.lower())
        and v.lower() in re.split(r"[_.\-]+", key_name)
        and not _PASSWORD_KEY.search(key_name)
    ):
        return "key-echo-value"
    # $ok ? 'pass' : 'cancel': the "key" is the other branch of a ternary, not a field name
    ternary = r"\?\s*[\"'`]?" + re.escape(key_name) + r"[\"'`]?\s*:\s*[\"'`]?$"
    if re.search(ternary, line[:start], re.IGNORECASE):
        return "ternary-branch"
    if any(m in v for m in _TEMPLATE_MARKERS) or _PAIRED_TEMPLATE.search(v):
        return "template-expression"
    if _ENV_REFERENCE.match(v):
        return "template-expression"
    if _BRACKET_NAME.match(v):
        return "placeholder-name"
    if v.startswith("#!"):
        return "shebang"
    if _EPOCH.match(v) and any(w in key_name for w in _TIME_KEY_WORDS):
        return "timestamp-value"  # "timePasswordChanged": 1515902314887
    if _METHOD_CALL.search(v):
        return "code-fragment"
    if _ALTERNATION.match(v):
        return "enum-values"
    if _CSS_SELECTOR.match(v):
        return "css-selector"
    if _FILE_NAME.match(v) or _PATH_VALUE.match(v):
        return "file-path"
    bare = v.rstrip("=")
    if _DOTTED_IDENT.match(bare) and bare == bare.lower():
        return "property-name"  # "config.db.password": a reference to a setting
    if _UPPER_CONSTANT.match(v) and len(v) >= 6:
        letters = [c for c in v if c.isalpha()]
        if "_" in v or "-" in v or sum(c in _VOWELS for c in letters) >= 0.25 * len(letters):
            return "constant-name"
    prose_next = re.match(r"\s+[A-Za-z][A-Za-z-]*(?:\s|$)", line[end:])
    if not quoted and re.fullmatch(r"[a-z]+", v) and prose_next:
        return "prose"  # "secret=insert user Secret"
    words: list[str] = []
    if _WORD_SEQUENCE.match(v):
        words = re.split(r"[_-]", v)
        if any(len(w) >= 12 and any(c.isdigit() for c in w) for w in words):
            words = []  # a random chunk (quickstart-9b5a699bc0dc...): may be a real token
    elif _CAMEL_WORDS.match(v):
        words = [w.lower() for w in re.findall(r"[A-Z][a-z]+", v)]
    if words and (not _PASSWORD_KEY.search(key_name) or _REFERENCE_NOUNS.intersection(words)):
        return "resource-name"
    return None


def is_password_hash(secret: str, line: str) -> bool:
    """True if ``secret`` is (part of) a bcrypt / argon2 / pbkdf2 / crypt(3) hash on ``line``."""
    return any(secret in m.group(0) for m in _PASSWORD_HASH.finditer(line))


class FindingFilter:
    """Applies configuration-driven and heuristic false-positive filters."""

    def __init__(self, config: LeakLensConfig | None = None) -> None:
        self.config = config or LeakLensConfig()
        al = self.config.allowlist
        self._allow_fp = set(al.fingerprints)
        self._allow_rules = set(al.rules)
        self._allow_commits = tuple(al.commits)
        self._allow_regexes = [re.compile(r) for r in al.regexes]

    def path_excluded(self, path: str) -> bool:
        """True if the file is excluded or allowlisted by path."""
        return glob_match(path, self.config.all_excludes) or glob_match(
            path, self.config.allowlist.paths
        )

    def is_test_path(self, path: str) -> bool:
        """True for test / fixture / mock locations."""
        return glob_match(path, self.config.test_path_patterns)

    def commit_allowed(self, sha: str) -> bool:
        """True if the commit is allowlisted (prefix match)."""
        return any(sha.startswith(c) for c in self._allow_commits if c)

    def evaluate(
        self, match: RawMatch, path: str, entropy: float, fingerprint: str
    ) -> FilterDecision:
        """Decide whether to keep a candidate and how to adjust its confidence."""
        rule = match.rule
        if has_inline_ignore(match.line):
            return FilterDecision(False, "inline-ignore")
        if rule.id in _GENERIC_RULES and _FOREIGN_IGNORE.search(match.line):
            return FilterDecision(False, "inline-ignore-other-tool")
        if rule.id == "generic-high-entropy" and re.match(
            r"\s*Private-MAC\s*:", match.line, re.IGNORECASE
        ):
            return FilterDecision(False, "private-mac-metadata")
        if rule.id in self._allow_rules:
            return FilterDecision(False, "allowlist-rule")
        if fingerprint in self._allow_fp:
            return FilterDecision(False, "allowlist-fingerprint")
        if any(r.search(match.secret) for r in self._allow_regexes):
            return FilterDecision(False, "allowlist-regex")
        if rule.id != "private-key" and is_placeholder(match.secret):
            return FilterDecision(False, "placeholder")
        if rule.id == "private-key" and _NOT_PEM_BODY.search(match.secret):
            return FilterDecision(False, "pem-header-in-code")  # e.g. a scanner rule string
        if any(v in match.secret for v in KNOWN_SAMPLE_VALUES):
            return FilterDecision(False, "documented-sample")
        if rule.id != "private-key" and _ASSET_FILE_SUFFIX.match(match.line, match.end):
            return FilterDecision(False, "asset-file-name")
        if rule.id == "jwt" and is_sample_jwt(match.secret):
            return FilterDecision(False, "sample-jwt")
        if rule.entropy_min is not None and entropy < rule.entropy_min:
            return FilterDecision(False, "below-rule-entropy")

        delta = 0.0
        tags: list[str] = []

        path_posix = path.replace("\\", "/").lower()
        path_ext = PurePosixPath(path_posix).suffix

        # Ignore styling / assets for generic credential and entropy rules
        if rule.id in _GENERIC_RULES and path_ext in STYLE_SUFFIXES:
            return FilterDecision(False, "stylesheet-asset")

        # Public certificate bodies (CA bundles): high entropy, not secret
        if rule.id == "generic-high-entropy" and path_ext in CERTIFICATE_SUFFIXES:
            return FilterDecision(False, "certificate-body")

        # {"JSHash": "ee93f9aa..."}, sha256 = "...": the value of a hash / checksum field
        if rule.id == "generic-high-entropy":
            key = _KEY_BEFORE.search(match.line[max(0, match.start - 96) : match.start])
            segs = _key_segments(key.group(1)) if key else set()
            if segs & _HASH_SEGMENTS and not segs & _CREDENTIAL_SEGMENTS:
                return FilterDecision(False, "hash-value")

        # Password hashes ($2b$..., $argon2id$...) are not usable credentials
        if rule.id in _GENERIC_RULES and is_password_hash(match.secret, match.line):
            return FilterDecision(False, "password-hash")

        # base64 of "EXAMPLE..." / "placeholder": an encoded dummy
        if rule.id in _GENERIC_RULES and is_encoded_placeholder(match.secret.strip("\"'`")):
            return FilterDecision(False, "encoded-placeholder")

        # base64("admin:password") in a test: an HTTP Basic test vector
        if (
            rule.id == "generic-high-entropy"
            and self.is_test_path(path)
            and is_encoded_dummy_credential(match.secret.strip("\"'`"))
        ):
            return FilterDecision(False, "encoded-dummy-credential")

        # Ignore mock REST Client API fixtures (.rest / .http)
        if rule.id in _GENERIC_RULES and path_ext in {".rest", ".http"}:
            return FilterDecision(False, "rest-client-fixture")

        # an ascending-digit password (123, 123456) in a Markdown / reST example
        if (
            rule.id in ("xml-password", "generic-password")
            and path_ext in DOC_SUFFIXES
            and _ASCENDING_DIGITS.match(match.secret.strip("\"'`"))
        ):
            return FilterDecision(False, "documentation-example")

        if rule.id in ("url-credentials", "xml-password"):
            host = str(match.groups.get("host") or "").lower()
            if host.endswith(EXAMPLE_HOSTS) or host in ("host", "hostname", "proxy"):
                return FilterDecision(False, "example-host")
            if is_dummy_password(match.secret):
                if not is_config_path(path):
                    return FilterDecision(False, "dummy-password")
                delta -= 0.3
                tags.append("dummy-value")

        if rule.id == "generic-password":
            key_name = str(match.groups.get("key") or "").lower().strip()
            secret_val = strip_trailing_escapes(match.secret).strip().strip("\"'`")
            secret_low = secret_val.lower()
            stripped_line = match.line.strip()
            line_low = stripped_line.lower()

            # Public keys are explicitly not secrets
            if "public" in key_name:
                return FilterDecision(False, "public-key-name")

            # hashed_password, password_digest, ...: a hash, not the credential
            if any(w in key_name for w in _HASH_KEY_WORDS):
                return FilterDecision(False, "hash-value")

            if _CONSTANT_PLACEHOLDER.match(secret_val):
                return FilterDecision(False, "placeholder-constant")

            # get "x" => "password_resets#confirm_token" in config/routes.rb
            if PurePosixPath(path_posix).name == "routes.rb" and _ROUTE_TARGET.match(secret_val):
                return FilterDecision(False, "route-target")

            # names, paths, templates and code: they point at a secret, they are not one
            reason = non_secret_value(
                secret_val, key_name, match.line, match.start, match.end,
                quoted=bool(match.groups.get("q")),
            )
            if reason:
                return FilterDecision(False, reason)

            # Dummy values ("test-password", "supersecret", "secret2"): dropped in code and
            # docs; in config files they may be a real (weak) password, so only down-ranked.
            if is_dummy_password(secret_val):
                if not is_config_path(path):
                    return FilterDecision(False, "dummy-password")
                delta -= 0.3
                tags.append("dummy-value")

            # Object identifiers (Kubernetes secretName, K8s secretKeyRef, sudoers NOPASSWD)
            if key_name in OBJECT_KEY_NAMES:
                return FilterDecision(False, "object-name-or-sudoers")

            # Filesystem path values (/usr/bin/..., /sbin/..., etc.) or URLs
            url_prefixes = ("http://", "https://", "www.")
            if secret_low.startswith(PATH_PREFIXES) or secret_low.startswith(url_prefixes):
                return FilterDecision(False, "filesystem-path-or-url")

            # CSS pseudo-classes or styling keywords
            if secret_low in CSS_KEYWORDS:
                return FilterDecision(False, "css-keyword")

            # Regex/wildcard patterns (e.g. .*something, ^pattern, etc.)
            if secret_val.startswith(("^", ".*", "\\")) or secret_val.endswith(("$", ".*")):
                return FilterDecision(False, "regex-pattern")

            # Kubernetes CLI commands in scripts/questions
            if "kubectl " in line_low:
                return FilterDecision(False, "kubectl-command")

            # Exam practice / tutorial scripts generating dummy text in /tmp or /opt
            if stripped_line.startswith("echo ") and any(
                dest in line_low for dest in ("> /tmp", "> /opt", "> /var", "> /etc")
            ):
                return FilterDecision(False, "exam-echo-setup")

            # Cisco lab network simulation
            if "enablesecret" in line_low or "enable secret" in line_low:
                return FilterDecision(False, "cisco-lab-syntax")

            # Search engine / site verification tokens
            verif_markers = ("indexnow", "sitemap", "robots.txt", "google-site-verification")
            if any(v in line_low for v in verif_markers):
                return FilterDecision(False, "site-verification")

            # Plain comment prose lines in non-config code. In .npmrc "//registry/:" is
            # a scoped setting, not a comment.
            npmrc = PurePosixPath(path_posix).name == ".npmrc"
            comment_prefixes = ("#", ";") if npmrc else ("#", "//", "/*", "*")
            assign_seps = ('="', "='", '": "', "': '", ': "', ": '")
            if stripped_line.startswith(comment_prefixes) and not any(
                sep in stripped_line for sep in assign_seps
            ):
                return FilterDecision(False, "comment-prose")

            quoted = bool(match.groups.get("q"))
            if not quoted and looks_like_code_reference(match.secret):
                return FilterDecision(False, "code-reference")
            bare = _BARE_IDENT.match(strip_trailing_escapes(match.secret))
            if not quoted and bare and not is_config_path(path):
                return FilterDecision(False, "identifier")
            if entropy < 2.5:
                delta -= 0.2
                tags.append("low-entropy")
        if self.is_test_path(path):
            delta -= 0.3
            tags.append("test-path")
        name = PurePosixPath(path_posix).name
        if path_ext in HIGH_RISK_SUFFIXES or name.startswith(".env"):
            delta += 0.1
            tags.append("high-risk-file")
        if rule.id in _GENERIC_RULES:
            tags.append("generic")
        return FilterDecision(True, "", delta, tags)
