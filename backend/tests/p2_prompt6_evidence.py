"""pytest hooks writing one evidence record per executed p2_prompt6 test.

Records go to ``backend/artifacts/p2_prompt6/`` (gitignored) or ``P2_PROMPT6_EVIDENCE_DIR``.
They contain fixed fields only: no assertion messages, no failure text, no raw data. A failure
is reduced to its exception CLASS NAME. A skip whose reason starts with ``BLOCKED:`` is recorded
as BLOCKED; any other skip is NOT_RUN. A test is never recorded as PASS unless it passed.
"""

from __future__ import annotations

import json
import os
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

SCHEMA_RESULTS = ("PASS", "FAIL", "BLOCKED", "NOT_RUN")
_DEFAULT_DIR = Path(__file__).resolve().parents[1] / "artifacts" / "p2_prompt6"
_SAFE = re.compile(r"[^A-Za-z0-9_.\-]+")


def build_evidence_record(
    *,
    test_id: str,
    suite: str,
    case_id: str,
    requirement_id: str,
    fixture_version: str,
    result: str,
    provider_validation: str,
    assertions: list[str] | None = None,
    failure_code: str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    if result not in SCHEMA_RESULTS:
        raise ValueError("invalid result")
    return {
        "test_id": test_id[:300],
        "suite": suite[:100],
        "case_id": case_id[:200],
        "requirement_id": requirement_id[:100],
        "environment": "ci" if os.environ.get("CI") else "local",
        "fixture_version": fixture_version[:32],
        "execution_timestamp": (now or datetime.now(UTC)).isoformat().replace("+00:00", "Z"),
        "result": result,
        "assertions": list(assertions or []),
        "artifact_references": [],
        "redacted_failure_code": failure_code,
        "provider_validation": provider_validation,
        "operator_or_ci_run_reference": (
            os.environ.get("P2_RUN_REFERENCE") or os.environ.get("GITHUB_RUN_ID") or None
        ),
    }


def pytest_configure(config: Any) -> None:
    config.addinivalue_line(
        "markers",
        "p2_case(suite, requirement_id, fixture_version, provider_validation, assertions): "
        "metadata for the Prompt 6 evidence record",
    )


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item: Any, call: Any) -> Any:
    outcome = yield
    report = outcome.get_result()
    if "test_p2_prompt6_" not in str(item.fspath):
        return
    if not (report.when == "call" or (report.when == "setup" and not report.passed)):
        return
    marker = item.get_closest_marker("p2_case")
    meta = dict(marker.kwargs) if marker is not None else {}
    if report.passed:
        result, code = "PASS", None
    elif report.skipped:
        reason = ""
        if isinstance(report.longrepr, tuple) and len(report.longrepr) == 3:
            reason = str(report.longrepr[2])
        result, code = ("BLOCKED" if "BLOCKED:" in reason else "NOT_RUN"), None
    else:
        exc = getattr(getattr(call, "excinfo", None), "typename", None)
        result, code = "FAIL", (str(exc) if exc else "UnknownError")
    callspec = getattr(item, "callspec", None)
    case_id = str(callspec.id) if callspec is not None else item.name
    record = build_evidence_record(
        test_id=item.nodeid,
        suite=str(meta.get("suite", "unknown")),
        case_id=case_id,
        requirement_id=str(meta.get("requirement_id", "unknown")),
        fixture_version=str(meta.get("fixture_version", "unknown")),
        result=result,
        provider_validation=str(meta.get("provider_validation", "SYNTHETIC")),
        assertions=list(meta.get("assertions", [])),
        failure_code=code,
    )
    target = Path(os.environ.get("P2_PROMPT6_EVIDENCE_DIR", str(_DEFAULT_DIR)))
    try:
        target.mkdir(parents=True, exist_ok=True)
        (target / (_SAFE.sub("_", item.nodeid)[:180] + ".json")).write_text(
            json.dumps(record, indent=2) + "\n", encoding="utf-8"
        )
    except OSError:
        pass  # evidence is best effort and must never fail a test run
