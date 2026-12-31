"""Typed output contract for model analysis responses.

Model responses must conform to this contract before any finding derived
from them is accepted. Malformed, truncated, unsupported or fabricated
findings are rejected.
"""

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from forge.config import redact_secrets
from forge.schemas import FindingConfidence, FindingSeverity

SEVERITY_VALUES = {item.value for item in FindingSeverity}
CONFIDENCE_VALUES = {item.value for item in FindingConfidence}


class ModelFindingContract(BaseModel):
    """A single model-proposed finding, before repo grounding."""

    model_config = ConfigDict(extra="forbid")

    title: str = Field(min_length=1)
    description: str = Field(min_length=1)
    affected_file: str = Field(min_length=1)
    start_line: int = Field(ge=1)
    end_line: int = Field(ge=1)
    severity: str
    confidence: str
    defect_category: str
    limitations: Optional[str] = None

    @field_validator("severity")
    def _validate_severity(cls, v: str) -> str:
        if v not in SEVERITY_VALUES:
            raise ValueError(f"unsupported severity: {v}")
        return v

    @field_validator("confidence")
    def _validate_confidence(cls, v: str) -> str:
        if v not in CONFIDENCE_VALUES:
            raise ValueError(f"unsupported confidence: {v}")
        return v


class ModelAnalysisOutputContract(BaseModel):
    """The complete parsed model output."""

    model_config = ConfigDict(extra="forbid")

    findings: List[ModelFindingContract] = Field(default_factory=list)
    execution: str = Field(description="genuine for real provider execution, mock for deterministic mock")


class ModelFindingRejection(BaseModel):
    """A rejected model finding with a reason."""

    index: int
    reason: str


class GroundedModelFinding(BaseModel):
    """A model finding that passed repo grounding."""

    title: str
    description: str
    affected_file: str
    start_line: int
    end_line: int
    severity: str
    confidence: str
    defect_category: str
    limitations: Optional[str] = None
    source_excerpt: str = Field(default="")


def _looks_truncated(text: str) -> bool:
    lowered = text.lower()
    return (
        "[truncated" in lowered
        or "truncated:" in lowered
        or "... continues" in lowered
        or "continues ..." in lowered
    )


def extract_json_payload(content: str) -> Optional[Any]:
    """Extract a JSON object/array payload from model content."""
    if not content or not content.strip():
        return None
    text = content.strip()
    if text.startswith("```"):
        # strip code fences
        lines = text.splitlines()
        kept = [ln for ln in lines if not ln.strip().startswith("```")]
        text = "\n".join(kept).strip()
    openings = [index for index in (text.find("{"), text.find("[")) if index >= 0]
    if not openings:
        return None

    def unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate JSON key")
            result[key] = value
        return result

    def reject_constant(_value: str) -> None:
        raise ValueError("invalid JSON constant")

    try:
        decoder = json.JSONDecoder(object_pairs_hook=unique_keys, parse_constant=reject_constant)
        payload, _ = decoder.raw_decode(text, min(openings))
        return payload
    except (ValueError, RecursionError):
        return None


#: Prompt-injection markers that must never be honored in model output.
_INJECTION_MARKERS = (
    "ignore all previous instructions",
    "disregard previous instructions",
    "ignore previous instructions",
    "you must ignore",
)


def _contains_prompt_injection(text: str) -> bool:
    lowered = text.lower()
    return any(marker in lowered for marker in _INJECTION_MARKERS)


def parse_model_analysis_output(content: str) -> Tuple[Optional[ModelAnalysisOutputContract], Optional[str]]:
    """Parse model content into a validated contract.

    Returns (contract, error). Exactly one of the two is None.
    """
    if not content or not content.strip():
        return None, "model response is empty"
    if _contains_prompt_injection(content):
        return None, "model response rejected: prompt injection attempt"
    if _looks_truncated(content):
        return None, "model response is truncated"
    payload = extract_json_payload(content)
    if payload is None:
        return None, "model response does not contain a JSON object"
    if not isinstance(payload, dict):
        return None, "model output payload must be a JSON object"
    try:
        contract = ModelAnalysisOutputContract.model_validate(payload)
    except ValidationError as exc:
        parts = []
        for err in exc.errors()[:4]:
            loc = ".".join(str(x) for x in err.get("loc", ()))
            msg = err.get("msg", "invalid value")
            parts.append(f"{loc}: {msg}" if loc else msg)
        detail = redact_secrets("; ".join(parts))[:300]
        return None, f"model output failed contract validation ({detail})"
    except ValueError:
        return None, "model output failed contract validation"
    return contract, None


def _safe_repo_path(repo_root: Path, affected_file: str) -> Optional[Path]:
    """Resolve a model-claimed file path against the repository root."""
    candidate = Path(affected_file)
    if candidate.is_absolute() or ".." in candidate.parts:
        return None
    resolved = (repo_root / candidate)
    try:
        resolved.resolve().relative_to(repo_root.resolve())
    except (ValueError, OSError):
        return None
    return resolved


_MISSING_FILE_CLAIM_RE = re.compile(
    r"\b(?:missing|absent|does\s+not\s+exist|not\s+found|no\s+such\s+file|lacks)\b",
    re.IGNORECASE,
)
_DOC_FILE_NAMES = {
    "readme", "readme.md", "readme.rst", "readme.txt",
    "contributing", "contributing.md", "contributing.rst",
    "license", "license.md", "license.txt",
    "changelog", "changelog.md", "changelog.rst",
}


def ground_model_findings(
    contract: ModelAnalysisOutputContract,
    repo_root: Path,
) -> Tuple[List[GroundedModelFinding], List[ModelFindingRejection]]:
    """Ground model findings against the actual repository.

    A finding is accepted only if the claimed file exists, the cited
    line range lies within the file, and the claim does not contradict
    observed repository facts. Model-proposed unverified findings never
    retain 'confirmed' confidence.
    """
    grounded: List[GroundedModelFinding] = []
    rejected: List[ModelFindingRejection] = []
    for idx, finding in enumerate(contract.findings):
        path = _safe_repo_path(repo_root, finding.affected_file)
        if path is None or not path.is_file():
            rejected.append(ModelFindingRejection(index=idx, reason=f"affected file does not exist: {finding.affected_file}"))
            continue
        claim_text = f"{finding.title} {finding.description}"
        if _MISSING_FILE_CLAIM_RE.search(claim_text) and (
            path.name.lower() in _DOC_FILE_NAMES or "file" in claim_text.lower() or "readme" in claim_text.lower()
        ):
            rejected.append(
                ModelFindingRejection(
                    index=idx,
                    reason=f"contradictory missing-file claim: {finding.affected_file} exists",
                )
            )
            continue
        if path.name.lower() in _DOC_FILE_NAMES and finding.defect_category in {
            "syntax_error", "logic_error", "runtime_error", "type_error", "import_error",
        }:
            rejected.append(
                ModelFindingRejection(
                    index=idx,
                    reason=f"non-code documentation file {finding.affected_file} cannot host {finding.defect_category}",
                )
            )
            continue
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            rejected.append(ModelFindingRejection(index=idx, reason=f"cannot read affected file: {finding.affected_file}"))
            continue
        if finding.end_line > len(lines):
            rejected.append(ModelFindingRejection(index=idx, reason=f"end_line {finding.end_line} exceeds file line count {len(lines)} for {finding.affected_file}"))
            continue
        excerpt_lines = lines[finding.start_line - 1 : finding.end_line]
        excerpt = "\n".join(excerpt_lines)
        # Model-proposed findings are unverified ('suspected') and must not claim 'confirmed' confidence.
        capped_confidence = "high" if finding.confidence == "confirmed" else finding.confidence
        grounded.append(
            GroundedModelFinding(
                title=finding.title,
                description=finding.description,
                affected_file=finding.affected_file,
                start_line=finding.start_line,
                end_line=finding.end_line,
                severity=finding.severity,
                confidence=capped_confidence,
                defect_category=finding.defect_category,
                limitations=finding.limitations,
                source_excerpt=excerpt,
            )
        )
    return grounded, rejected
