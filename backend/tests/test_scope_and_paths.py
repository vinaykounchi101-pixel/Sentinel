"""Scope validation, SSRF/metadata/private IP blocking, and path-traversal tests."""

from __future__ import annotations

from pathlib import Path

import pytest

from sentinel.security.paths import UnsafePathError, resolve_within_root, validate_safe_filename
from sentinel.security.scope import ScopeViolationError, validate_target_for_scope


def test_scope_blocks_private_loopback_and_metadata_by_default() -> None:
    for blocked in (
        "http://127.0.0.1:8080/",
        "http://[::1]:8080/",
        "http://[::ffff:127.0.0.1]/",
        "http://10.0.0.5/",
        "http://192.168.1.10/",
        "http://169.254.169.254/latest/meta-data/",
        "http://localhost:3000/",
    ):
        with pytest.raises(ScopeViolationError):
            validate_target_for_scope(
                blocked,
                allowed_targets=[blocked],
                allow_private_local_lab=False,
            )


def test_scope_allows_loopback_only_with_local_lab_opt_in_and_still_blocks_metadata() -> None:
    res = validate_target_for_scope(
        "http://127.0.0.1:18080/",
        allowed_targets=["http://127.0.0.1:18080/"],
        allow_private_local_lab=True,
    )
    assert res.is_private_or_loopback is True

    with pytest.raises(ScopeViolationError):
        validate_target_for_scope(
            "http://169.254.169.254/latest/meta-data/",
            allowed_targets=["http://169.254.169.254/"],
            allow_private_local_lab=True,
        )


def test_scope_blocks_out_of_scope_exclusions_and_shell_metacharacters() -> None:
    with pytest.raises(ScopeViolationError):
        validate_target_for_scope(
            "https://evil.example.com",
            allowed_targets=["https://app.example.com"],
        )

    with pytest.raises(ScopeViolationError):
        validate_target_for_scope(
            "https://admin.app.example.com",
            allowed_targets=["*.example.com"],
            excluded_targets=["admin.app.example.com"],
        )

    for payload in ("https://app.example.com;id", "https://app.example.com|whoami", "https://a.com$(id)"):
        with pytest.raises(ScopeViolationError):
            validate_target_for_scope(payload, allowed_targets=[payload])


def test_path_traversal_and_unsafe_filenames_blocked(tmp_path: Path) -> None:
    for bad in ("../secret.txt", "..\\secret.txt", "a/b.txt", "CON", "NUL.txt", "bad\x00name", "C:evil"):
        with pytest.raises(UnsafePathError):
            validate_safe_filename(bad)

    root = tmp_path / "artifacts"
    root.mkdir()
    safe = resolve_within_root(root, "job-123.redacted.json")
    assert safe.parent == root.resolve()
