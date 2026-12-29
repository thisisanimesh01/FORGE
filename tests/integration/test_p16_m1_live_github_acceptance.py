"""Opt-in genuine read-only GitHub API acceptance test for P16-M1.

Tests strictly read-only GET endpoints against FORGE and established public
Python repositories (psf/requests, pallets/flask). Never creates issues,
comments, forks, or PRs.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from forge.publication.duplicate_detector import (
    DefectQueryContext,
    DuplicateDetector,
    GitHubIssueDiscoveryService,
)
from forge.publication.github_preflight import (
    GitHubAuthInspector,
    GitHubRepoIdentity,
    resolve_github_repository_identity,
)


pytestmark = pytest.mark.skipif(
    not os.environ.get("FORGE_GITHUB_TESTS"),
    reason="Set FORGE_GITHUB_TESTS=1 to run genuine read-only GitHub API acceptance.",
)


def test_p16_m1_live_readonly_github_acceptance() -> None:
    inspector = GitHubAuthInspector()
    auth = inspector.inspect_auth()
    assert auth.authenticated is True, f"GitHub auth failed: {auth.error}"
    assert auth.account_login

    # 1. FORGE repository itself
    forge_root = Path(__file__).resolve().parents[2]
    forge_ident = resolve_github_repository_identity(forge_root)
    forge_remote = inspector.inspect_repository(forge_ident)
    assert forge_remote.accessible is True
    assert forge_remote.default_branch == "main"

    # 2. Two established public Python repositories (read-only metadata + issue search)
    for owner, repo, q_file, q_sym in (
        ("psf", "requests", "sessions.py", "Session"),
        ("pallets", "flask", "app.py", "Flask"),
    ):
        ident = inspector.inspect_repository(
            GitHubRepoIdentity(owner=owner, repo=repo, full_name=f"{owner}/{repo}")
        )
        assert ident.accessible is True, f"{owner}/{repo} failed: {ident.errors}"
        assert ident.visibility == "public"

        ctx = DefectQueryContext(
            title=f"Check {q_sym} handling in {q_file}",
            affected_files=[q_file],
            affected_symbols=[q_sym],
        )
        items, complete, req_used, errs = GitHubIssueDiscoveryService(inspector).discover(owner, repo, ctx)
        assert req_used >= 1
        assert items, f"Expected read-only issue/PR items from {owner}/{repo}"
        report = DuplicateDetector().evaluate(ctx, items, search_complete=complete, requests_used=req_used, errors=errs)
        assert report.items_inspected > 0
