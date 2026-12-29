"""Regression tests for the Phase 14 selection handoff corrections (P15-M1)."""

from pathlib import Path

import pytest

from forge.schemas import FindingConfidence, FindingSeverity
from forge.storage.store import ForgeStore
from forge.workflow.p14_selection import (
    CandidateFinding,
    SelectionHandoffError,
    load_selection_handoff,
    persist_selected_finding,
    verify_selection_handoff,
)


def _make_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "broken.py").write_text("def f(:\n", encoding="utf-8")
    return repo


def _candidate(classification: str = "confirmed") -> CandidateFinding:
    return CandidateFinding(
        finding_id="find_syntax_broken.py:1",
        title="SyntaxError in broken.py",
        description="SyntaxError: invalid syntax (line 1)",
        severity=FindingSeverity.MEDIUM,
        confidence=FindingConfidence.MEDIUM,
        affected_file="broken.py",
        start_line=1,
        end_line=1,
        defect_category="syntax_error",
        classification=classification,
        source="static",
    )


def test_persist_selected_finding_uses_repository_identity(tmp_path):
    repo = _make_repo(tmp_path)
    store = ForgeStore(db_path=tmp_path / "store.db")
    persisted = persist_selected_finding(
        store,
        _candidate(),
        repo_path=str(repo),
        workspace_path=repo,
    )
    assert persisted["run_id"]
    run = store.get_run(persisted["run_id"])
    assert run is not None
    assert run.target == str(repo)
    handoff = load_selection_handoff(store, persisted["run_id"])
    assert handoff.repository_revision is not None
    assert handoff.repository_identity.content_manifest_digest is not None
    assert handoff.finding_classification == "confirmed"
    assert handoff.source_locations[0].file_path == "broken.py"
    assert handoff.evidence_ids == persisted["evidence_ids"]


def test_persisted_source_excerpt_is_verified_content(tmp_path):
    repo = _make_repo(tmp_path)
    store = ForgeStore(db_path=tmp_path / "store.db")
    persisted = persist_selected_finding(
        store,
        _candidate(),
        repo_path=str(repo),
        workspace_path=repo,
    )
    evidence = store.get_evidence(persisted["evidence_ids"][0])
    assert evidence is not None
    assert evidence.evidence_type.value == "source_excerpt"
    lines = (repo / "broken.py").read_text(encoding="utf-8").splitlines()
    assert evidence.content == "\n".join(lines[:1])
    assert evidence.file_path == "broken.py"
    assert evidence.start_line == 1
    assert evidence.end_line == 1


def test_handoff_survives_store_restart(tmp_path):
    repo = _make_repo(tmp_path)
    db_path = tmp_path / "store.db"
    store = ForgeStore(db_path=db_path)
    persisted = persist_selected_finding(
        store,
        _candidate(),
        repo_path=str(repo),
        workspace_path=repo,
    )
    # Simulate a process restart with a brand new store connection.
    store2 = ForgeStore(db_path=db_path)
    handoff = load_selection_handoff(store2, persisted["run_id"])
    assert handoff.finding_id == persisted["finding_id"]
    verify_selection_handoff(store2, handoff, repo_root=repo)


def test_tampered_source_excerpt_is_rejected(tmp_path):
    repo = _make_repo(tmp_path)
    store = ForgeStore(db_path=tmp_path / "store.db")
    persisted = persist_selected_finding(
        store,
        _candidate(),
        repo_path=str(repo),
        workspace_path=repo,
    )
    handoff = load_selection_handoff(store, persisted["run_id"])
    # Alter the source after the handoff was persisted.
    (repo / "broken.py").write_text("x = 1\n", encoding="utf-8")
    with pytest.raises(SelectionHandoffError):
        verify_selection_handoff(store, handoff, repo_root=repo)


def test_missing_source_file_is_rejected(tmp_path):
    repo = _make_repo(tmp_path)
    store = ForgeStore(db_path=tmp_path / "store.db")
    candidate = _candidate()
    candidate = candidate.model_copy(update={"affected_file": "ghost.py", "finding_id": "find_ghost.py:1"})
    with pytest.raises(SelectionHandoffError):
        persist_selected_finding(
            store,
            candidate,
            repo_path=str(repo),
            workspace_path=repo,
        )


def test_rejected_candidate_cannot_be_persisted(tmp_path):
    repo = _make_repo(tmp_path)
    store = ForgeStore(db_path=tmp_path / "store.db")
    with pytest.raises(SelectionHandoffError):
        persist_selected_finding(
            store,
            _candidate(classification="rejected"),
            repo_path=str(repo),
            workspace_path=repo,
        )
