"""Phase 14 M3: Defect Discovery Benchmark.

Labelled benchmark set:
- Defective fixture: a repository containing a Python file with a syntax
  error (a genuine, deterministically discoverable defect).
- Clean negative control: a repository containing only valid Python.

The benchmark runs the bounded static defect discovery pipeline (no LLM
provider) on both fixtures and computes detection precision, recall and
false-positive rate, plus analysis latency and peak memory usage.
"""

import json
import tempfile
import time
import tracemalloc
from pathlib import Path
from typing import Any, Dict, List

from forge.cli import _run_unified_cli


def _build_fixture(root: Path, name: str) -> Path:
    repo = root / name
    repo.mkdir(parents=True, exist_ok=True)
    if name == "defective":
        (repo / "broken.py").write_text("def broken(:\n    pass\n", encoding="utf-8")
    (repo / "ok.py").write_text("def f():\n    return 1\n", encoding="utf-8")
    if name == "clean":
        (repo / "readme.md").write_text("# clean\n", encoding="utf-8")
    return repo


def _run_repo(repo: Path) -> Dict[str, Any]:
    result = _run_unified_cli(str(repo), no_llm=True, static_only=True, json_output=True)
    findings = list(getattr(result, "findings", []) or [])
    return {
        "finding_count": len(findings),
        "findings": findings,
    }


def run_phase14_benchmark() -> Dict[str, Any]:
    """Run the labelled defect discovery benchmark."""
    tracemalloc.start()
    t_start = time.perf_counter()
    results: Dict[str, Any] = {"sample_size": 2, "fixtures": {}, "metrics": {}, "limitations": []}

    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        defective = _build_fixture(root, "defective")
        clean = _build_fixture(root, "clean")

        defective_result = _run_repo(defective)
        clean_result = _run_repo(clean)

        results["fixtures"]["defective"] = {
            "expected_findings": 1,
            "detected_findings": defective_result["finding_count"],
            "findings": defective_result["findings"],
        }
        results["fixtures"]["clean"] = {
            "expected_findings": 0,
            "detected_findings": clean_result["finding_count"],
            "findings": clean_result["findings"],
        }

        tp = 1 if defective_result["finding_count"] >= 1 else 0
        fp = clean_result["finding_count"]
        fn = 1 - tp
        precision = tp / (tp + fp) if (tp + fp) > 0 else None
        recall = tp / (tp + fn) if (tp + fn) > 0 else None
        fpr = fp / (fp + fn) if (fp + fn) > 0 else None
        results["metrics"] = {
            "true_positives": tp,
            "false_positives": fp,
            "false_negatives": fn,
            "precision": precision,
            "recall": recall,
            "false_positive_rate": fpr,
        }
        elapsed = (time.perf_counter() - t_start) * 1000
        results["analysis_latency_ms"] = round(elapsed, 1)
        results["peak_memory_mb"] = round(tracemalloc.get_traced_memory()[1] / (1024 * 1024), 1)
        tracemalloc.stop()

    results["limitations"] = [
        "Static-only benchmark: no LLM provider was used, so model-derived findings are not evaluated.",
        "Genuine defective fixture: syntax error (deterministic). Clean control: valid Python only.",
    ]
    return results


def main() -> None:
    print(json.dumps(run_phase14_benchmark(), indent=2))


if __name__ == "__main__":
    main()
