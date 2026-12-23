"""Smart .env masker, ANSI stripper, credential scanner, and outbound leak scrubber."""

from __future__ import annotations

import base64
import gzip
import io
import ipaddress
import math
import re
import string
import urllib.parse
from collections import Counter
from collections.abc import Iterator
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

_PEM_BEGIN = "-----BEGIN "
_PEM_END = "-----END "
_PEM_DASH = "-----"
_PEM_LABEL_CHARS = frozenset(string.ascii_uppercase + string.digits + " ")
_SCHEME_START_CHARS = frozenset(string.ascii_letters)
_SCHEME_CHARS = frozenset(string.ascii_letters + string.digits + "+.-")
_URL_STOP_RE = re.compile(r"[\s/?#\"'<>()\[\]]")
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


def _is_pem_private_key_label(label: str) -> bool:
    if label.endswith("PRIVATE KEY"):
        prefix = label[: -len("PRIVATE KEY")]
    elif label.endswith("PRIVATE KEY BLOCK"):
        prefix = label[: -len("PRIVATE KEY BLOCK")]
    else:
        return False
    return all(ch in _PEM_LABEL_CHARS for ch in prefix)


def _iter_pem_blocks(text: str) -> Iterator[tuple[int, int]]:
    """Yield (start, end) spans for matching PEM PRIVATE KEY blocks in linear time."""
    if _PEM_BEGIN not in text or _PEM_END not in text:
        return

    end_by_label: dict[str, list[int]] = {}
    pos = 0
    while True:
        end_idx = text.find(_PEM_END, pos)
        if end_idx == -1:
            break
        label_start = end_idx + len(_PEM_END)
        header_end = text.find(_PEM_DASH, label_start)
        if header_end == -1:
            break
        label = text[label_start:header_end]
        if _is_pem_private_key_label(label):
            end_by_label.setdefault(label, []).append(end_idx)
        pos = header_end

    if not end_by_label:
        return

    end_cursors: dict[str, int] = {}
    pos = 0
    while True:
        begin_idx = text.find(_PEM_BEGIN, pos)
        if begin_idx == -1:
            break
        label_start = begin_idx + len(_PEM_BEGIN)
        header_end = text.find(_PEM_DASH, label_start)
        if header_end == -1:
            break
        label = text[label_start:header_end]
        end_positions = end_by_label.get(label)
        if end_positions is not None:
            body_start = header_end + len(_PEM_DASH)
            cursor = end_cursors.get(label, 0)
            while cursor < len(end_positions) and end_positions[cursor] < body_start:
                cursor += 1
            end_cursors[label] = cursor
            if cursor < len(end_positions):
                end_idx = end_positions[cursor]
                match_end = end_idx + len(_PEM_END) + len(label) + len(_PEM_DASH)
                yield begin_idx, match_end
                pos = match_end
                continue
        pos = header_end


def _iter_url_creds(text: str) -> Iterator[tuple[int, int, str, str]]:
    """Yield (start, end, scheme_sep, user_pwd) for URLs with user:pass@ credentials."""
    n = len(text)
    pos = 0
    while pos < n:
        sep_idx = text.find("://", pos)
        if sep_idx == -1:
            break
        after_sep = sep_idx + 3
        stop_match = _URL_STOP_RE.search(text, after_sep)
        end_idx = stop_match.start() if stop_match is not None else n

        # Scan backward over scheme characters, then start at the first ASCII letter.
        # Non-scheme characters (including '/', '@', ':') stop the scan, so scans are disjoint.
        scan = sep_idx
        while scan > 0 and text[scan - 1] in _SCHEME_CHARS:
            scan -= 1
        scheme_start = scan
        while scheme_start < sep_idx and text[scheme_start] not in _SCHEME_START_CHARS:
            scheme_start += 1

        if scheme_start < sep_idx:
            first_colon = text.find(":", after_sep, end_idx)
            if first_colon != -1:
                last_at = text.rfind("@", first_colon + 2, end_idx)
                if last_at != -1:
                    yield (
                        scheme_start,
                        last_at + 1,
                        text[scheme_start:after_sep],
                        text[after_sep:last_at],
                    )
                    pos = last_at + 1
                    continue

        if end_idx > after_sep and text[end_idx - 1] == ":":
            pos = end_idx - 1
        else:
            pos = max(end_idx, after_sep)


def _encoded_variants(value: str) -> tuple[str, ...]:
    if len(value) < _MIN_ENCODED_SCRUB_LEN:
        return (value,)
    raw = value.encode("utf-8")
    b64_std = base64.b64encode(raw).decode("ascii")
    b64_url = base64.urlsafe_b64encode(raw).decode("ascii")
    variants = [
        value,
        urllib.parse.quote(value, safe=""),
        b64_std,
        b64_std.rstrip("="),
        b64_url,
        b64_url.rstrip("="),
    ]
    if len(raw) >= 6:
        hex_low = raw.hex()
        variants.append(hex_low)
        if hex_low != hex_low.upper():
            variants.append(hex_low.upper())
    return tuple(variants)


_MAX_GZIP_DECOMPRESS_BYTES = 65536
_B64_GZIP_RE = re.compile(r"(?<![A-Za-z0-9+/])H4sI[A-Za-z0-9+/=_-]{16,}")
_HOME_DIR_RE = re.compile(
    r"(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|[A-Za-z]:[\\/]Users[\\/][A-Za-z0-9._-]+([\\/]))",
    re.IGNORECASE,
)
_EMAIL_RE = re.compile(r"(?<![A-Za-z0-9._%+$:-])[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b(?!:)")
_IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_SAFE_EMAIL_DOMAINS = frozenset({"example.com", "example.org", "example.net", "test.local", "localhost"})


def _scrub_b64_gzip_blobs(text: str, secrets: list[tuple[str, str]]) -> str:
    """Safely inspect H4sI... Base64-gzip blobs (bounded decompression) for vaulted secrets."""
    if not secrets or "H4sI" not in text:
        return text

    def _check_blob(match: re.Match[str]) -> str:
        blob = match.group(0)
        padded = blob + ("=" * ((4 - len(blob) % 4) % 4))
        oversized = False
        try:
            compressed = base64.b64decode(padded.replace("-", "+").replace("_", "/"), validate=False)
            with gzip.GzipFile(fileobj=io.BytesIO(compressed)) as gz:
                data = gz.read(_MAX_GZIP_DECOMPRESS_BYTES + 1)
            if len(data) > _MAX_GZIP_DECOMPRESS_BYTES:
                oversized = True
                data = data[:_MAX_GZIP_DECOMPRESS_BYTES]
            decoded = data.decode("utf-8", errors="ignore")
        except Exception:
            return blob
        for alias, value in secrets:
            if len(value) < _MIN_ENCODED_SCRUB_LEN:
                continue
            for variant in _encoded_variants(value):
                if variant in decoded:
                    return f"[REDACTED:{alias}]"
        if oversized:
            return "[REDACTED:oversized_gzip]"
        return blob

    return _B64_GZIP_RE.sub(_check_blob, text)


def _is_public_ipv4(raw_ip: str) -> bool:
    try:
        ip = ipaddress.IPv4Address(raw_ip)
    except ValueError:
        return False
    if not ip.is_global:
        return False
    # Exempt RFC 5737 TEST-NET documentation ranges.
    if any(
        ip in ipaddress.IPv4Network(net)
        for net in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
    ):
        return False
    return True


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
        if next(_iter_pem_blocks(value), None) is not None:
            return True
        if any(
            not self._is_masked_url_creds(user_pwd)
            for _, _, _, user_pwd in _iter_url_creds(value)
        ):
            return True
        return any(pattern.search(value) for pattern in _ALL_CREDENTIAL_PATTERNS)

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

    def _mask_pem_blocks(
        self,
        text: str,
        *,
        origin_path: str | None,
        known_aliases: frozenset[str] | set[str] | None = None,
    ) -> str:
        parts: list[str] = []
        cursor = 0
        for start, end in _iter_pem_blocks(text):
            masked = self._mask_secret_token(
                text[start:end],
                origin_path=origin_path,
                known_aliases=known_aliases,
            )
            parts.append(text[cursor:start])
            parts.append(masked)
            cursor = end
        if not parts:
            return text
        parts.append(text[cursor:])
        return "".join(parts)

    def _mask_url_creds(
        self,
        text: str,
        *,
        origin_path: str | None,
        known_aliases: frozenset[str] | set[str] | None = None,
    ) -> str:
        parts: list[str] = []
        cursor = 0
        for start, end, scheme_sep, user_pwd in _iter_url_creds(text):
            if self._is_masked_url_creds(user_pwd, known_aliases):
                continue
            masked = self._mask_secret_token(
                user_pwd,
                origin_path=origin_path,
                known_aliases=known_aliases,
            )
            parts.append(text[cursor:start])
            parts.append(f"{scheme_sep}{masked}@")
            cursor = end
        if not parts:
            return text
        parts.append(text[cursor:])
        return "".join(parts)

    def _mask_known_credentials(
        self,
        text: str,
        *,
        origin_path: str | None,
        known_aliases: frozenset[str] | set[str] | None = None,
    ) -> str:
        result = self._mask_pem_blocks(
            text,
            origin_path=origin_path,
            known_aliases=known_aliases,
        )
        result = self._mask_url_creds(
            result,
            origin_path=origin_path,
            known_aliases=known_aliases,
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
        if getattr(self._config, "mask_pii", False):
            result = self._mask_pii(result, origin_path=origin_path)
        return result

    def _mask_pii(self, text: str, *, origin_path: str | None) -> str:
        out = _HOME_DIR_RE.sub(lambda m: "~" + (m.group(1) or "/"), text)
        prefix = self._vault.alias_prefix

        def _mask_email(match: re.Match[str]) -> str:
            start = match.start()
            if start > 0 and out[start - 1] == prefix:
                return match.group(0)
            domain = match.group(1).lower()
            if domain in _SAFE_EMAIL_DOMAINS:
                return match.group(0)
            return self._vault.mask_value(match.group(0), "email", origin_path=origin_path)

        def _mask_ip(match: re.Match[str]) -> str:
            raw_ip = match.group(0)
            if not _is_public_ipv4(raw_ip):
                return raw_ip
            ctx_left = out[max(0, match.start() - 12) : match.start()].lower()
            if any(tok in ctx_left for tok in ("version=", "version:", "ver=", "==")):
                return raw_ip
            return self._vault.mask_value(raw_ip, "ip", origin_path=origin_path)

        out = _EMAIL_RE.sub(_mask_email, out)
        out = _IPV4_RE.sub(_mask_ip, out)
        return out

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

        result = self._mask_known_credentials(
            result,
            origin_path=None,
            known_aliases=known_aliases,
        )
        result = _scrub_b64_gzip_blobs(result, secrets)
        if getattr(self._config, "mask_pii", False):
            result = self._mask_pii(result, origin_path=None)
        return result
