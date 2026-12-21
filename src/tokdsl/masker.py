"""Smart .env masker, ANSI stripper, credential scanner, and outbound leak scrubber."""

from __future__ import annotations

import base64
import math
import re
import urllib.parse
from collections import Counter
from pathlib import Path

from tokdsl.config import Config
from tokdsl.vault import Vault

_ANSI_RE = re.compile(
    r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"
    r"|(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]"
    r"|\x1b[@-Z\\-_]"
)
_ENV_TEMPLATE_SUFFIXES: tuple[str, ...] = (".example", ".template", ".sample")
_ENV_LINE_RE = re.compile(r"[^\r\n]*(?:\r\n|\n|\r)|[^\r\n]+")
_ENV_ASSIGN_RE = re.compile(
    r"^([ \t]*(?:export[ \t]+)?)([A-Za-z_][A-Za-z0-9_.-]*)([ \t]*=[ \t]*)(.*)$"
)
_INLINE_COMMENT_RE = re.compile(r"[ \t]+#")
_SENSITIVE_KEY_RE = re.compile(
    r"(?:KEY|SECRET|TOKEN|PASS|PWD|CRED|AUTH|DSN|PRIVATE|CONN)",
    re.IGNORECASE,
)

_PEM_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*?PRIVATE KEY(?: BLOCK)?-----"
    r".*?"
    r"-----END [A-Z0-9 ]*?PRIVATE KEY(?: BLOCK)?-----",
    re.DOTALL,
)
_URL_CREDS_RE = re.compile(
    r"(?<![A-Za-z0-9+.-])([A-Za-z][A-Za-z0-9+.-]*://)"
    r"([^\s:/?#\"'<>()\[\]]*:[^\s/?#\"'<>()\[\]]+)@"
)
_BEARER_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])(Bearer[ \t]+)([A-Za-z0-9._~+/=-]{7,}[A-Za-z0-9_~+/=-])"
    r"(?![A-Za-z0-9_~+/=-]|\.+[A-Za-z0-9_~+/=-])"
)
_TOKEN_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?<![A-Za-z0-9_-])sk-[A-Za-z0-9_-]{12,}(?![A-Za-z0-9_-])"),
    re.compile(r"(?<![A-Za-z0-9_])gh[pousr]_[A-Za-z0-9]{10,}(?![A-Za-z0-9_])"),
    re.compile(r"(?<![A-Za-z0-9_])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9_])"),
    re.compile(
        r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{4,}"
        r"(?![A-Za-z0-9_-])"
    ),
)
_ALL_CREDENTIAL_PATTERNS: tuple[re.Pattern[str], ...] = (
    _PEM_RE,
    _URL_CREDS_RE,
    _BEARER_RE,
    *_TOKEN_PATTERNS,
)
_MIN_ENCODED_SCRUB_LEN = 4
_MIN_ENTROPY_LEN = 16
_MIN_ENTROPY_BITS = 3.5


def strip_ansi(text: str) -> str:
    """Remove ANSI escape sequences from text."""
    return _ANSI_RE.sub("", text)


def is_env_template(path: Path) -> bool:
    """Return True for .env template files such as .env.example, .env.template, .env.sample."""
    name = path.name.lower()
    return name.startswith(".env.") and name.endswith(_ENV_TEMPLATE_SUFFIXES)


def is_env_file(path: Path) -> bool:
    """Return True for .env and .env.* files excluding template exemptions."""
    name = path.name.lower()
    return name == ".env" or (name.startswith(".env.") and not is_env_template(path))


def shannon_entropy(s: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not s:
        return 0.0
    counts = Counter(s)
    length = len(s)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _split_eol(line: str) -> tuple[str, str]:
    if line.endswith("\r\n"):
        return line[:-2], "\r\n"
    if line.endswith("\n") or line.endswith("\r"):
        return line[:-1], line[-1]
    return line, ""


def _scan_quoted_env_value(
    lines: list[str],
    start_idx: int,
    first_rhs: str,
    quote: str,
) -> tuple[str, str, str, int] | None:
    """Scan a single- or double-quoted .env value that may span multiple lines."""
    idx = start_idx
    _, first_eol = _split_eol(lines[idx])
    buf = first_rhs[1:] + first_eol
    search_pos = 0
    escaped = False

    while True:
        for pos in range(search_pos, len(buf)):
            ch = buf[pos]
            if quote == '"' and escaped:
                escaped = False
                continue
            if quote == '"' and ch == "\\":
                escaped = True
                continue
            if ch == quote:
                inner = buf[:pos]
                tail, closing_eol = _split_eol(buf[pos + 1 :])
                return inner, tail, closing_eol, idx + 1
        search_pos = len(buf)
        idx += 1
        if idx >= len(lines):
            return None
        buf += lines[idx]


def _is_ascii_word_char(ch: str) -> bool:
    return ch.isascii() and (ch.isalnum() or ch == "_")


def _is_alias_boundary(text: str, start: int, end: int, prefix: str) -> bool:
    if start > 0 and _is_ascii_word_char(text[start - 1]):
        return False
    if start >= len(prefix) and text[start - len(prefix) : start] == prefix:
        return False
    if end < len(text) and _is_ascii_word_char(text[end]):
        return False
    return True


def _encoded_variants(value: str) -> tuple[str, ...]:
    if len(value) < _MIN_ENCODED_SCRUB_LEN:
        return (value,)
    raw = value.encode("utf-8")
    b64_std = base64.b64encode(raw).decode("ascii")
    b64_url = base64.urlsafe_b64encode(raw).decode("ascii")
    return (
        value,
        urllib.parse.quote(value, safe=""),
        b64_std,
        b64_std.rstrip("="),
        b64_url,
        b64_url.rstrip("="),
    )


class Masker:
    """Mask secrets in inbound text and scrub vault/credential leaks from outbound output."""

    def __init__(self, vault: Vault, config: Config) -> None:
        self._vault = vault
        self._config = config
        self._always_mask_keys = frozenset(config.always_mask_keys)
        self._never_mask_keys = frozenset(config.never_mask_keys)

        idents = sorted(
            {ident for ident in config.internal_identifiers if ident and not ident.isspace()},
            key=len,
            reverse=True,
        )
        if idents:
            escaped_prefix = re.escape(vault.alias_prefix)
            joined = "|".join(re.escape(ident) for ident in idents)
            self._ident_re: re.Pattern[str] | None = re.compile(
                rf"(?<![A-Za-z0-9_])(?<!{escaped_prefix})(?:{joined})(?![A-Za-z0-9_])"
            )
        else:
            self._ident_re = None

    def _is_known_alias(
        self,
        token: str,
        known_aliases: frozenset[str] | set[str] | None,
    ) -> bool:
        if known_aliases is not None:
            return token in known_aliases
        return self._vault.has_alias(token)

    def _is_masked_url_creds(
        self,
        user_pwd: str,
        known_aliases: frozenset[str] | set[str] | None = None,
    ) -> bool:
        if ":" not in user_pwd:
            return False
        _, pwd = user_pwd.split(":", 1)
        return self._is_known_alias(pwd, known_aliases)

    def _matches_known_credential(self, value: str) -> bool:
        for pattern in _ALL_CREDENTIAL_PATTERNS:
            if pattern is _PEM_RE and "-----END " not in value:
                continue
            if pattern is _URL_CREDS_RE:
                if any(
                    not self._is_masked_url_creds(match.group(2))
                    for match in _URL_CREDS_RE.finditer(value)
                ):
                    return True
                continue
            if pattern.search(value):
                return True
        return False

    def _should_mask_env_value(self, key: str, value: str) -> bool:
        if not value or self._vault.has_alias(value):
            return False
        if key in self._never_mask_keys:
            return False
        if self._config.strict_all_env_values:
            return True
        if key in self._always_mask_keys:
            return True
        if _SENSITIVE_KEY_RE.search(key):
            return True
        if self._matches_known_credential(value):
            return True
        return len(value) >= _MIN_ENTROPY_LEN and shannon_entropy(value) >= _MIN_ENTROPY_BITS

    def _mask_env_text(self, text: str, *, origin_path: str) -> str:
        lines = _ENV_LINE_RE.findall(text)
        out: list[str] = []
        i = 0

        while i < len(lines):
            body, eol = _split_eol(lines[i])
            match = _ENV_ASSIGN_RE.match(body)
            if match is None:
                out.append(lines[i])
                i += 1
                continue

            prefix, key, eq, rhs = match.groups()
            if not rhs or rhs.startswith("#"):
                out.append(lines[i])
                i += 1
                continue

            if rhs[0] in ('"', "'"):
                quote = rhs[0]
                scanned = _scan_quoted_env_value(lines, i, rhs, quote)
                if scanned is not None:
                    inner, suffix, closing_eol, next_idx = scanned
                    if self._should_mask_env_value(key, inner):
                        alias = self._vault.mask_value(
                            inner,
                            "secret",
                            origin_path=origin_path,
                            origin_key=key,
                        )
                        out.append(f"{prefix}{key}{eq}{quote}{alias}{quote}{suffix}{closing_eol}")
                    else:
                        out.extend(lines[i:next_idx])
                    i = next_idx
                    continue

            comment_match = _INLINE_COMMENT_RE.search(rhs)
            if comment_match is not None:
                value_part = rhs[: comment_match.start()]
                suffix = rhs[comment_match.start() :]
            else:
                value_part = rhs.rstrip(" \t")
                suffix = rhs[len(value_part) :]

            if self._should_mask_env_value(key, value_part):
                alias = self._vault.mask_value(
                    value_part,
                    "secret",
                    origin_path=origin_path,
                    origin_key=key,
                )
                out.append(f"{prefix}{key}{eq}{alias}{suffix}{eol}")
            else:
                out.append(lines[i])
            i += 1

        return "".join(out)

    def _mask_secret_token(
        self,
        token: str,
        *,
        origin_path: str | None,
        known_aliases: frozenset[str] | set[str] | None = None,
    ) -> str:
        if self._is_known_alias(token, known_aliases):
            return token
        return self._vault.mask_value(token, "secret", origin_path=origin_path)

    def _mask_url_creds(
        self,
        match: re.Match[str],
        *,
        origin_path: str | None,
        known_aliases: frozenset[str] | set[str] | None = None,
    ) -> str:
        scheme, user_pwd = match.group(1), match.group(2)
        if self._is_masked_url_creds(user_pwd, known_aliases):
            return match.group(0)
        masked = self._mask_secret_token(
            user_pwd,
            origin_path=origin_path,
            known_aliases=known_aliases,
        )
        return f"{scheme}{masked}@"

    def _mask_known_credentials(
        self,
        text: str,
        *,
        origin_path: str | None,
        known_aliases: frozenset[str] | set[str] | None = None,
    ) -> str:
        result = text
        if "-----END " in result:
            result = _PEM_RE.sub(
                lambda m: self._mask_secret_token(
                    m.group(0),
                    origin_path=origin_path,
                    known_aliases=known_aliases,
                ),
                result,
            )
        result = _URL_CREDS_RE.sub(
            lambda m: self._mask_url_creds(
                m,
                origin_path=origin_path,
                known_aliases=known_aliases,
            ),
            result,
        )
        result = _BEARER_RE.sub(
            lambda m: (
                f"{m.group(1)}"
                f"{self._mask_secret_token(m.group(2), origin_path=origin_path, known_aliases=known_aliases)}"
            ),
            result,
        )
        for pattern in _TOKEN_PATTERNS:
            result = pattern.sub(
                lambda m: self._mask_secret_token(
                    m.group(0),
                    origin_path=origin_path,
                    known_aliases=known_aliases,
                ),
                result,
            )
        return result

    def _mask_internal_identifiers(self, text: str, *, origin_path: str | None) -> str:
        if self._ident_re is None:
            return text
        return self._ident_re.sub(
            lambda m: self._vault.mask_value(
                m.group(0),
                "identifier",
                origin_path=origin_path,
            ),
            text,
        )

    def mask_text(self, text: str, *, source_path: Path | None = None) -> str:
        """Strip ANSI and mask .env values, known credentials, and configured identifiers."""
        result = strip_ansi(text)
        resolved_path = source_path.resolve() if source_path is not None else None
        origin_path = str(resolved_path) if resolved_path is not None else None
        if (
            source_path is not None
            and resolved_path is not None
            and (is_env_file(source_path) or is_env_file(resolved_path))
        ):
            result = self._mask_env_text(result, origin_path=origin_path)
        result = self._mask_known_credentials(result, origin_path=origin_path)
        result = self._mask_internal_identifiers(result, origin_path=origin_path)
        return result

    def scrub_output(self, text: str) -> str:
        """Strip ANSI and scrub exact/encoded vault secrets and known credentials."""
        result = strip_ansi(text)
        secrets = sorted(self._vault.all_secrets(), key=lambda pair: len(pair[1]), reverse=True)
        variant_to_alias: dict[str, str] = {}
        for alias, value in secrets:
            if not value:
                continue
            for variant in _encoded_variants(value):
                variant_to_alias.setdefault(variant, alias)

        known_aliases = {alias for alias, _ in secrets}
        preserve_aliases = sorted(
            {tok for tok in self._vault.find_aliases_in_text(result) if tok in known_aliases},
            key=len,
            reverse=True,
        )
        preserve_set = frozenset(preserve_aliases)
        prefix = self._vault.alias_prefix
        escaped_prefix = re.escape(prefix)

        branches: list[tuple[int, int, str]] = [
            (
                len(alias),
                0,
                rf"(?<![A-Za-z0-9_])(?<!{escaped_prefix}){re.escape(alias)}(?![A-Za-z0-9_])",
            )
            for alias in preserve_aliases
        ]
        branches.extend((len(variant), 1, re.escape(variant)) for variant in variant_to_alias)

        if branches:
            branches.sort(key=lambda item: (-item[0], item[1]))
            pattern = re.compile("|".join(expr for _, _, expr in branches))

            def _replace(match: re.Match[str]) -> str:
                token = match.group(0)
                if token in preserve_set and _is_alias_boundary(
                    result, match.start(), match.end(), prefix
                ):
                    return token
                return variant_to_alias[token]

            result = pattern.sub(_replace, result)

        return self._mask_known_credentials(
            result,
            origin_path=None,
            known_aliases=known_aliases,
        )
