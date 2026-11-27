"""Content Security Policy generation helpers.

The response pipeline uses these helpers to turn a directive declaration into
a serialized Content-Security-Policy header.  A policy mapping can supply a
ready-made nonce for deterministic rendering, an entropy budget used when a
fresh nonce is required, and the source schemes that are acceptable for the
current response.

Source expressions are emitted only when they are narrow enough to be
meaningful: wildcards and script pseudo-schemes are rejected, and every source
must use one of the configured schemes.  Inline scripts are allowed through a
per-response nonce or an explicit hash.  Directives that are not recognised
are dropped rather than echoed back into the header.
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
        "report-uri",
        "report-to",
        "upgrade-insecure-requests",
        "block-all-mixed-content",
        "require-trusted-types-for",
        "trusted-types",
    }
)

# Directives that take no source list and are rendered on their own.
VALUELESS_DIRECTIVES = frozenset(
    {"upgrade-insecure-requests", "block-all-mixed-content"}
)

# Directives through which an inline script can be introduced.  These are the
# only directives that receive an automatic per-response nonce.
SCRIPT_DIRECTIVES = frozenset({"script-src", "script-src-elem"})

# Schemes that can execute script or smuggle markup, so they never qualify as
# a source regardless of how the response is configured.
FORBIDDEN_SCHEMES = frozenset({"javascript", "vbscript", "data"})

_NONCE_SOURCE_RE = re.compile(r"^'nonce-([A-Za-z0-9+/=_-]+)'$")
_HASH_SOURCE_RE = re.compile(r"^'(?:sha256|sha384|sha512)-[A-Za-z0-9+/=_-]+'$")
_NONCE_VALUE_RE = re.compile(r"^[A-Za-z0-9+/=_-]+$")

# Characters permitted in a host/path source expression.  Anything else
# (quotes, semicolons, whitespace, commas, wildcards ...) could break out of
# the directive or widen it, so such a source is rejected.
_SOURCE_CHARS_RE = re.compile(r"^[A-Za-z0-9._~:/?#\[\]@!$&()+,=%-]+$")


def normalize_directive(name: str) -> str:
    """Return the canonical spelling of a directive name."""

    return str(name).strip().lower()


def _is_known(name: str) -> bool:
    return name in KNOWN_DIRECTIVES


def parse_directives(spec: str) -> dict[str, list[str]]:
    """Parse a semicolon-separated directive declaration.

    Directive names are canonicalised and follow first-appearance order.
    Names that are not recognised are ignored instead of being passed through.
    """

    parsed: dict[str, list[str]] = {}
    if not isinstance(spec, str):
        return parsed
    for chunk in spec.split(";"):
        tokens = chunk.split()
        if not tokens:
            continue
        name = normalize_directive(tokens[0])
        if not name or not _is_known(name):
            continue
        sources = [token for token in tokens[1:] if token]
        if name in parsed:
            parsed[name].extend(sources)
        else:
            parsed[name] = sources
    return parsed


def _coerce_spec(spec) -> dict[str, list[str]]:
    """Return a spec mapping containing only recognised directives."""

    if isinstance(spec, str):
        return parse_directives(spec)
    if not isinstance(spec, Mapping):
        raise TypeError("spec must be a directive string or a mapping")
    parsed: dict[str, list[str]] = {}
    for raw_name, raw_sources in spec.items():
        name = normalize_directive(raw_name)
        if not name or not _is_known(name):
            continue
        if isinstance(raw_sources, str):
            sources = raw_sources.split()
        else:
            sources = [str(source) for source in raw_sources]
        if name in parsed:
            parsed[name].extend(sources)
        else:
            parsed[name] = sources
    return parsed


def _allowed_schemes(policy: Mapping | None) -> frozenset[str]:
    """Return the schemes that sources may use for this response."""

    config = dict(policy or {})
    raw = config.get("schemes", DEFAULT_SCHEMES)
    if isinstance(raw, str):
        raw = raw.split()
    try:
        items = list(raw)
    except TypeError:
        items = list(DEFAULT_SCHEMES)
    schemes: set[str] = set()
    for item in items:
        scheme = str(item).strip().lower().rstrip(":")
        # A configured wildcard scheme would allow everything.
        if not scheme or "*" in scheme:
            continue
        schemes.add(scheme)
    if not schemes:
        schemes = set(DEFAULT_SCHEMES)
    return frozenset(schemes)


def _valid_host(authority: str) -> bool:
    """Return whether ``authority`` names a concrete host."""

    authority = authority.split("/", 1)[0]
    authority = authority.split("?", 1)[0].split("#", 1)[0]
    if "@" in authority:
        authority = authority.rsplit("@", 1)[1]
    authority = authority.lower()
    if not authority or "*" in authority:
        return False
    if authority.startswith("["):
        end = authority.find("]")
        if end == -1:
            return False
        port = authority[end + 1 :]
        if port and not (port.startswith(":") and port[1:].isdigit()):
            return False
        return True
    if ":" in authority:
        host, port = authority.rsplit(":", 1)
        if not port.isdigit():
            return False
    else:
        host = authority
    if not host or "*" in host:
        return False
    if host.startswith(".") or host.endswith(".") or ".." in host:
        return False
    return True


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
    # Any other keyword ('unsafe-inline', 'strict-dynamic', ...) is not
    # something this builder is willing to emit.
    if text.startswith("'"):
        return False
    if "*" in text:
        return False
    if _SOURCE_CHARS_RE.match(text) is None:
        return False
    if text.startswith("//"):
        return False
    allowed = _allowed_schemes(policy)
    if "://" in text:
        scheme, authority = text.split("://", 1)
        scheme = scheme.lower()
        if scheme in FORBIDDEN_SCHEMES or scheme not in allowed:
            return False
        return _valid_host(authority)
    if ":" in text:
        # Either an explicit scheme (``data:``) or a bare host with a port.
        candidate, remainder = text.split(":", 1)
        if remainder.startswith("//"):
            scheme = candidate.lower()
            if scheme in FORBIDDEN_SCHEMES or scheme not in allowed:
                return False
            return _valid_host(remainder[2:])
        if candidate.lower() in FORBIDDEN_SCHEMES:
            return False
        if remainder.isdigit() and _valid_host(text):
            # Bare ``example.com:443`` style host.
            return True
        scheme = candidate.lower().rstrip("/")
        if scheme in FORBIDDEN_SCHEMES or scheme not in allowed:
            return False
        return _valid_host(remainder)
    # Scheme-less host such as ``cdn.example.com`` or ``cdn.example.com/app.js``
    # inherits the document scheme; require a configured scheme to exist.
    if not allowed:
        return False
    return _valid_host(text)


def new_nonce(entropy: int = DEFAULT_ENTROPY) -> str:
    """Return a fresh nonce with roughly the requested entropy."""

    try:
        size = int(entropy)
    except (TypeError, ValueError):
        size = DEFAULT_ENTROPY
    if size <= 0:
        raise ValueError("entropy must be a positive number of bytes")
    return secrets.token_hex(size)


def _is_strong_source(source: str) -> bool:
    return (
        _NONCE_SOURCE_RE.match(str(source)) is not None
        or _HASH_SOURCE_RE.match(str(source)) is not None
    )


def _has_strong_source(sources) -> bool:
    return any(_is_strong_source(source) for source in sources)


def _response_nonce(config: Mapping) -> tuple[str, bool]:
    """Return the nonce for this response and whether it was generated."""

    supplied = config.get("nonce")
    if supplied is not None:
        value = str(supplied)
        if _NONCE_VALUE_RE.match(value) is None:
            raise ValueError("nonce contains characters that are not allowed")
        return value, False
    entropy = config.get("entropy", DEFAULT_ENTROPY)
    return new_nonce(entropy), True


def build_policy(spec, policy: Mapping | None = None) -> str:
    """Serialize a directive declaration into a CSP header value."""

    config = dict(policy or {})
    parsed = _coerce_spec(spec)
    nonce, _generated = _response_nonce(config)
    rendered_directives: list[str] = []
    for name, sources in parsed.items():
        if name in VALUELESS_DIRECTIVES:
            rendered_directives.append(name)
            continue
        # Drop anything that would widen the directive instead of emitting it.
        declared = [str(source).strip() for source in sources]
        rendered_sources = [
            source for source in declared if check_source(source, config)
        ]
        if name in SCRIPT_DIRECTIVES:
            if not _has_strong_source(rendered_sources):
                rendered_sources.append("'nonce-" + nonce + "'")
        elif not rendered_sources:
            if declared:
                # Everything the caller asked for was rejected; fail closed
                # rather than dropping the directive and leaving the resource
                # type unconstrained.
                rendered_sources = ["'none'"]
            else:
                continue
        rendered_directives.append(name + " " + " ".join(rendered_sources))
    return "; ".join(rendered_directives)


def check_unsafe(policy_text: str) -> list[str]:
    """Return the dangerous constructs found in a serialized policy."""

    text = "" if policy_text is None else str(policy_text)
    lowered = text.lower()
    issues: list[str] = []
    if "'unsafe-inline'" in lowered:
        issues.append("unsafe-inline")
    if "'unsafe-eval'" in lowered:
        issues.append("unsafe-eval")
    for token in text.split():
        source = token.strip(";, ")
        if not source:
            continue
        if "*" in source:
            if "wildcard-source" not in issues:
                issues.append("wildcard-source")
            continue
        scheme = source.split(":", 1)[0].lower() if ":" in source else ""
        if scheme in FORBIDDEN_SCHEMES:
            if "script-scheme" not in issues:
                issues.append("script-scheme")
        elif scheme == "http":
            if "insecure-http" not in issues:
                issues.append("insecure-http")
    return issues


def validate_spec(spec) -> list[str]:
    """Return the problems found in a directive declaration."""

    parsed = _coerce_spec(spec)
    issues: list[str] = []
    for _name, sources in parsed.items():
        for source in sources:
            text = str(source)
            if "*" in text:
                if "wildcard-source" not in issues:
                    issues.append("wildcard-source")
            elif "'unsafe-inline'" in text.lower():
                if "unsafe-inline" not in issues:
                    issues.append("unsafe-inline")
            elif not check_source(source):
                if "invalid-source" not in issues:
                    issues.append("invalid-source")
    for name in SCRIPT_DIRECTIVES:
        script_sources = parsed.get(name)
        if script_sources is not None and not _has_strong_source(script_sources):
            if "missing-nonce" not in issues:
                issues.append("missing-nonce")
    return issues


def policy_batch(specs, policy: Mapping | None = None) -> dict[int, str]:
    """Generate one policy per declaration, keyed by input position."""

    config = dict(policy or {})
    items = list(specs)
    if not items:
        return {}
    supplied = config.get("nonce") is not None
    result: dict[int, str] = {}
    for index, item in enumerate(items):
        if supplied:
            # Deterministic rendering was requested explicitly.
            response_config = config
        else:
            # Every response gets its own fresh nonce.
            response_config = dict(config)
            response_config.pop("nonce", None)
        result[index] = build_policy(item, response_config)
    return result
