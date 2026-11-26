"""Public contract tests for the Content Security Policy builder."""

from cspbuild import (
    build_policy,
    check_source,
    new_nonce,
    parse_directives,
    policy_batch,
)


def test_parse_directives_normalizes_names_and_ignores_unknown():
    parsed = parse_directives(
        "default-src 'self'; Script-Src 'self' https://cdn.example.com; "
        "made-up-src *"
    )
    assert parsed == {
        "default-src": ["'self'"],
        "script-src": ["'self'", "https://cdn.example.com"],
    }


def test_check_source_rejects_wildcard_and_plain_http():
    assert check_source("'self'", {}) is True
    assert check_source("https://cdn.example.com", {}) is True
    assert check_source("*", {}) is False
    assert check_source("http://cdn.example.com", {}) is False


def test_new_nonce_is_fresh_and_has_requested_size():
    first = new_nonce(16)
    second = new_nonce(16)
    assert first != second
    assert len(first) == 32
    assert len(second) == 32


def test_build_policy_renders_canonical_directives():
    text = build_policy(
        "DEFAULT-SRC 'self'; SCRIPT-SRC https://cdn.example.com",
        {"nonce": "deadbeef"},
    )
    assert text == (
        "default-src 'self'; "
        "script-src https://cdn.example.com 'nonce-deadbeef'"
    )


def test_policy_batch_generates_independent_responses():
    specs = [
        {"script-src": ["'self'"]},
        {"script-src": ["'self'"]},
    ]
    result = policy_batch(specs, {})
    assert set(result) == {0, 1}
    assert result[0] != result[1]
    assert "'nonce-" in result[0]
    assert "'nonce-" in result[1]