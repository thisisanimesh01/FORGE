"""Phase 12 M5: Test Result Parser.

Parses test execution output from pytest, py_compile, and static tools:
- Extracts passed, failed, errored, skipped, xfailed, and xpassed counts.
- Detects collection errors and abnormal aborts.
- Validates consistency between process exit codes and parsed reports.
- Flags malformed or truncated reports to prevent false-positive verification.
- Calculates cryptographic digests of captured outputs.
"""

import hashlib
import re
from typing import List, Optional, Tuple

from forge.repair_verification.schemas import (
    CheckExecutionResult,
    CheckOutcome,
    SelectedCheck,
    TestExecutionResult,
)
from forge.sandbox.models import SandboxResult


PYTEST_SUMMARY_PATTERN = re.compile(
    r"^\s*(?:=+\s*)?(?P<body>\d+\s+(?:passed|failed|errors?|skipped|xfailed|xpassed)"
    r"(?:\s*,\s*\d+\s+(?:passed|failed|errors?|skipped|xfailed|xpassed|deselected|warnings?))*)"
    r"(?:\s+in\s+\d+(?:\.\d+)?s)?(?:\s*=+)?\s*$",
    re.IGNORECASE | re.MULTILINE,
)

PYTEST_COUNT_TOKEN_PATTERN = re.compile(
    r"(?P<count>\d+)\s+(?P<label>passed|failed|errors?|skipped|xfailed|xpassed)\b",
    re.IGNORECASE,
)

NO_TESTS_RAN_PATTERN = re.compile(
    r"(?:no tests ran|collected 0 items)",
    re.IGNORECASE,
)

PYTEST_TEST_LINE_PATTERN = re.compile(
    r"^([a-zA-Z0-9_\-./]+::[a-zA-Z0-9_\-]+)\s+(PASSED|FAILED|ERROR|SKIPPED|XFAIL|XPASS)",
    re.MULTILINE,
)

COLLECTION_ERROR_PATTERN = re.compile(
    r"(ERROR collecting|ImportError while importing)",
    re.IGNORECASE,
)

COLLECTION_HINT_PATTERN = re.compile(
    r"(ERROR collecting|ImportError while importing|ModuleNotFoundError|SyntaxError)",
    re.IGNORECASE,
)


class PytestResultParser:
    """Parses and audits raw test output from sandbox execution."""

    @staticmethod
    def parse_result(
        check: SelectedCheck,
        sandbox_res: SandboxResult,
    ) -> CheckExecutionResult:
        """Parse SandboxResult into a structured CheckExecutionResult with consistency checks."""
        stdout = sandbox_res.stdout or ""
        stderr = sandbox_res.stderr or ""
        combined = f"{stdout}\n{stderr}"

        stdout_digest = hashlib.sha256(stdout.encode("utf-8")).hexdigest()
        stderr_digest = hashlib.sha256(stderr.encode("utf-8")).hexdigest()

        # Handle timeout
        if sandbox_res.timed_out:
            return CheckExecutionResult(
                check_id=check.check_id,
                category=check.category,
                command=check.command,
                exit_code=sandbox_res.exit_code,
                outcome=CheckOutcome.TIMEOUT,
                duration_ms=sandbox_res.duration_ms,
                timeout=True,
                stdout_digest=stdout_digest,
                stderr_digest=stderr_digest,
                raw_output_snippet=combined[:1000],
            )

        # Handle static checks (py_compile)
        if "py_compile" in " ".join(check.command):
            if sandbox_res.exit_code == 0:
                return CheckExecutionResult(
                    check_id=check.check_id,
                    category=check.category,
                    command=check.command,
                    exit_code=0,
                    outcome=CheckOutcome.PASSED,
                    tests_passed=len(check.target_files) or 1,
                    duration_ms=sandbox_res.duration_ms,
                    stdout_digest=stdout_digest,
                    stderr_digest=stderr_digest,
                )
            else:
                return CheckExecutionResult(
                    check_id=check.check_id,
                    category=check.category,
                    command=check.command,
                    exit_code=sandbox_res.exit_code or 1,
                    outcome=CheckOutcome.FAILED,
                    tests_failed=len(check.target_files) or 1,
                    duration_ms=sandbox_res.duration_ms,
                    stdout_digest=stdout_digest,
                    stderr_digest=stderr_digest,
                    raw_output_snippet=combined[:1000],
                )

        # Handle pytest output
        passed_cnt = 0
        failed_cnt = 0
        errors_cnt = 0
        skipped_cnt = 0
        xfailed_cnt = 0
        xpassed_cnt = 0
        collection_errs = 0
        malformed = False

        # Check for collection errors (strictly distinguish collection failures from test failures)
        has_explicit_collection_error = bool(COLLECTION_ERROR_PATTERN.search(combined))
        has_collection_hint = bool(COLLECTION_HINT_PATTERN.search(combined))

        # Match pytest summary line (supports both standard === ... === and pytest -q)
        summary_matches = list(PYTEST_SUMMARY_PATTERN.finditer(stdout))
        summary_match = summary_matches[-1] if summary_matches else None
        if summary_match:
            body = summary_match.group("body")
            for tok in PYTEST_COUNT_TOKEN_PATTERN.finditer(body):
                cnt = int(tok.group("count"))
                label = tok.group("label").lower()
                if label == "passed":
                    passed_cnt = cnt
                elif label == "failed":
                    failed_cnt = cnt
                elif label in {"error", "errors"}:
                    errors_cnt = cnt
                elif label == "skipped":
                    skipped_cnt = cnt
                elif label == "xfailed":
                    xfailed_cnt = cnt
                elif label == "xpassed":
                    xpassed_cnt = cnt

        if has_explicit_collection_error or (
            has_collection_hint and failed_cnt == 0 and passed_cnt == 0 and xpassed_cnt == 0
        ):
            collection_errs = 1

        no_tests_ran = bool(NO_TESTS_RAN_PATTERN.search(combined)) or sandbox_res.exit_code == 5

        # Parse individual test items
        test_results: List[TestExecutionResult] = []
        for match in PYTEST_TEST_LINE_PATTERN.finditer(stdout):
            tid, status_str = match.groups()
            status_map = {
                "PASSED": CheckOutcome.PASSED,
                "FAILED": CheckOutcome.FAILED,
                "ERROR": CheckOutcome.ERROR,
                "SKIPPED": CheckOutcome.SKIPPED,
                "XFAIL": CheckOutcome.XFAILED,
                "XPASS": CheckOutcome.XPASSED,
            }
            test_results.append(
                TestExecutionResult(
                    test_id=tid,
                    outcome=status_map.get(status_str.upper(), CheckOutcome.ERROR),
                )
            )

        # Consistency checks
        exit_code = sandbox_res.exit_code
        positive_executed = passed_cnt > 0 or xpassed_cnt > 0

        # Inconsistency: exit code 0 but failures or collection errors detected
        if exit_code == 0 and (failed_cnt > 0 or errors_cnt > 0 or collection_errs > 0):
            malformed = True
            outcome = CheckOutcome.ERROR
        # Collection error detected on non-zero exit
        elif collection_errs > 0 and failed_cnt == 0:
            outcome = CheckOutcome.COLLECTION_ERROR
        # Explicit failures reported
        elif failed_cnt > 0 or errors_cnt > 0:
            outcome = CheckOutcome.FAILED
            if exit_code == 0:
                malformed = True
        # No tests executed (zero collected / empty / skipped-only / malformed summary)
        elif no_tests_ran:
            malformed = True
            outcome = CheckOutcome.ERROR
        elif exit_code == 0 and skipped_cnt > 0 and not positive_executed:
            outcome = CheckOutcome.SKIPPED
        elif exit_code == 0 and summary_match is not None and positive_executed:
            outcome = CheckOutcome.PASSED
        elif exit_code == 0:
            # Exit code 0 without parsed positive test execution evidence is malformed
            malformed = True
            outcome = CheckOutcome.ERROR
        else:
            if not summary_match and not test_results:
                malformed = True
            outcome = CheckOutcome.FAILED

        return CheckExecutionResult(
            check_id=check.check_id,
            category=check.category,
            command=check.command,
            exit_code=exit_code,
            outcome=outcome,
            tests_passed=passed_cnt,
            tests_failed=failed_cnt,
            tests_errored=errors_cnt,
            tests_skipped=skipped_cnt,
            tests_xfailed=xfailed_cnt,
            tests_xpassed=xpassed_cnt,
            collection_errors=collection_errs,
            test_results=test_results,
            stdout_digest=stdout_digest,
            stderr_digest=stderr_digest,
            duration_ms=sandbox_res.duration_ms,
            timeout=False,
            malformed_report=malformed,
            raw_output_snippet=combined[:1000],
        )
