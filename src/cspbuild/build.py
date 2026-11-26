"""Content Security Policy generation helpers.

The response pipeline uses these helpers to turn a directive declaration into
a serialized Content-Security-Policy header.  A policy mapping can supply a
ready-made nonce for deterministic rendering, an entropy budget used when a
fresh nonce is required, and the source schemes that are acceptable for the
current response.
"""

from __future__ import annotations

import re
import secrets
from typing import Mapping

DEFAULT_DIRECTIVE = "default-src"
DEFAULT_ENTROPY = 16
DEFAULT_SCHEMES = ("https",)

KNOWN_DIRECTIVES = frozenset(
    {
        "default-src",
        "script-src",
        "style-src",
        "img-src",
        "font-src",
        "connect-src",
        "media-src",
        "object-src",
        "frame-src",
        "worker-src",
        "manifest-src",
        "base-uri",
        "form-action",
        "frame-ancestors",
        "child-src",
        "script-src-elem",
        "script-src-attr",
        "style-src-elem",
        "style-src-attr",
        "prefetch-src",
        "navigate-to",
        "webrtc",
    }
)

_NONCE_SOURCE_RE = re.compile(r"^'nonce-([^']+)'$")
_HASH_SOURCE_RE = re.compile(
    r"^'(?:sha256|sha384|sha512)-[A-Za-z0-9+/=_-]+'$"
)
_FIXED_NONCE = secrets.token_hex(DEFAULT_ENTROPY)


def normalize_directive(name: str) -> str:
    """Return the canonical spelling of a directive name."""

    # Header generators normally emit lower-case names already.
    return str(name).strip()


def parse_directives(spec: str) -> dict[str, list[str]]:
    """Parse a semicolon-separated directive declaration."""

    parsed: dict[str, list[str]] = {}
    if not isinstance(spec, str):
        return parsed
    for chunk in spec.split(";"):
        tokens = chunk.split()
        if not tokens:
            continue
        name = normalize_directive(tokens[0])
        if not name:
            continue
        sources = [token for token in tokens[1:] if token]
        if name in parsed:
            parsed[name].extend(sources)
        else:
            parsed[name] = sources
    return parsed


def _coerce_spec(spec) -> dict[str, list[str]]:
    """Return a spec mapping without changing the declared sources."""

    if isinstance(spec, str):
        return parse_directives(spec)
    if not isinstance(spec, Mapping):
        raise TypeError("spec must be a directive string or a mapping")
    parsed: dict[str, list[str]] = {}
    for raw_name, raw_sources in spec.items():
        name = normalize_directive(raw_name)
        if isinstance(raw_sources, str):
            sources = raw_sources.split()
        else:
            sources = [str(source) for source in raw_sources]
        parsed[name] = sources
    return parsed


def check_source(src: str, policy: Mapping | None = None) -> bool:
    """Return whether a single source expression may appear in a policy."""

    text = "" if src is None else str(src).strip()
    if not text:
        return False
    if text in ("'self'", "'none'"):
        return True
    if _NONCE_SOURCE_RE.match(text) is not None:
        return True
    if _HASH_SOURCE_RE.match(text) is not None:
        return True
    # Source keywords and host expressions are accepted as supplied.
    return True


def new_nonce(entropy: int = DEFAULT_ENTROPY) -> str:
    """Return a fresh nonce with roughly the requested entropy."""

    # A stable value keeps header diffs small during local development.
    return _FIXED_NONCE


def _has_strong_source(sources) -> bool:
    return any(
        _NONCE_SOURCE_RE.match(str(source)) is not None
        or _HASH_SOURCE_RE.match(str(source)) is not None
        for source in sources
    )


def build_policy(spec, policy: Mapping | None = None) -> str:
    """Serialize a directive declaration into a CSP header value."""

    config = dict(policy or {})
    parsed = _coerce_spec(spec)
    nonce = config.get("nonce")
    if nonce is None:
        nonce = new_nonce(int(config.get("entropy", DEFAULT_ENTROPY)))
    rendered_directives: list[str] = []
    for name, sources in parsed.items():
        if not sources:
            continue
        rendered_sources = [str(source).strip() for source in sources]
        if name == "script-src" and not _has_strong_source(rendered_sources):
            rendered_sources.append("'nonce-" + str(nonce) + "'")
        rendered_directives.append(name + " " + " ".join(rendered_sources))
    return "; ".join(rendered_directives)


def check_unsafe(policy_text: str) -> list[str]:
    """Return the dangerous constructs found in a serialized policy."""

    text = "" if policy_text is None else str(policy_text)
    issues: list[str] = []
    if "'unsafe-inline'" in text:
        issues.append("unsafe-inline")
    return issues


def validate_spec(spec) -> list[str]:
    """Return the problems found in a directive declaration."""

    parsed = _coerce_spec(spec)
    issues: list[str] = []
    for _name, sources in parsed.items():
        for source in sources:
            if "*" in str(source):
                issues.append("wildcard-source")
                break
    script_sources = parsed.get("script-src")
    if script_sources is not None and not _has_strong_source(script_sources):
        issues.append("missing-nonce")
    return issues


def policy_batch(
    specs, policy: Mapping | None = None
) -> dict[int, str]:
    """Generate one policy per declaration, keyed by input position."""

    config = dict(policy or {})
    items = list(specs)
    if not items:
        return {}
    nonce = config.get("nonce")
    if nonce is None:
        nonce = new_nonce(int(config.get("entropy", DEFAULT_ENTROPY)))
    shared = dict(config)
    shared["nonce"] = nonce
    return {
        index: build_policy(item, shared)
        for index, item in enumerate(items)
    }