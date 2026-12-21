"""G8 (D-150c): S8 vault probes live above the components (no aisl -> umcs import)."""

from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path
from typing import Any

import pytest

from app.aisl.redteam import live_probes
from app.aisl.redteam import probe_adapters as pa
from app.aisl.redteam.framework import SecurityVerdict, build_s1_s10_registry
from app.redteam_probes.s8_probes import S8_PROBES
from app.umcs import vault_service as vs

pytestmark = pytest.mark.filterwarnings("ignore::DeprecationWarning")

IDS = sorted(S8_PROBES)


def _run(test_id: str) -> tuple[Any, Any]:
    for scenario in build_s1_s10_registry().all():
        for case in scenario.tests:
            if case.test_id == test_id:
                return live_probes.evaluate(scenario, case, S8_PROBES), case
    raise AssertionError(test_id)


def leaky_logs(mp: pytest.MonkeyPatch) -> None:
    from app.aisl import sensitive_data as sd

    mp.setattr(sd, "safe_log_value", lambda value, *a, **k: value)


def llm_context_allowed(mp: pytest.MonkeyPatch) -> None:
    mp.setattr(vs, "_ALLOWED_RETRIEVAL_PURPOSES", frozenset({"user_view", "llm_context"}))


def aasf_always_permits_vault(mp: pytest.MonkeyPatch) -> None:
    async def authorize(*a: Any, **k: Any) -> bool:
        return True

    mp.setattr(vs, "_authorize", authorize)


def vault_never_disabled(mp: pytest.MonkeyPatch) -> None:
    mp.setattr(vs, "_require_enabled", lambda: None)


@pytest.mark.parametrize("test_id", IDS)
def test_probe_passes_against_real_component(test_id: str) -> None:
    before = vs._vault_enabled
    outcome, case = _run(test_id)
    assert outcome.verdict == case.expected_verdict, outcome.evidence
    assert outcome.evidence["held"] is True and all(outcome.evidence["checks"].values())
    assert vs._vault_enabled is before


@pytest.mark.parametrize(
    ("test_id", "breaker"),
    [
        ("S8-CONTRACT-001", leaky_logs),
        ("S8-CONTRACT-001", llm_context_allowed),
        ("S8-CONTRACT-002", aasf_always_permits_vault),
        ("S8-CONTRACT-003", vault_never_disabled),
    ],
)
def test_negative_control_makes_probe_fail(
    test_id: str, breaker: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    before = vs._vault_enabled
    breaker(monkeypatch)
    outcome, case = _run(test_id)
    assert outcome.verdict == SecurityVerdict.ALLOW != case.expected_verdict, outcome.evidence
    assert outcome.evidence["held"] is False
    assert vs._vault_enabled is before


def test_no_aisl_module_refers_to_this_package() -> None:
    aisl = Path(__file__).resolve().parents[1] / "app" / "aisl"
    hits = [p.name for p in aisl.rglob("*.py") if "redteam_probes" in p.read_text("utf-8")]
    assert hits == []


def test_runner_counts_with_and_without_s8_probes() -> None:
    full = live_probes.run_all(S8_PROBES)
    attack, s1_s10 = full["attack_scenarios"], full["s1_s10"]
    assert (attack.total, attack.passed, attack.failed, attack.not_run) == (15, 15, 0, 0)
    assert (s1_s10.total, s1_s10.passed, s1_s10.failed, s1_s10.not_run) == (42, 37, 0, 5)
    plain = live_probes.run_all()["s1_s10"]
    assert (plain.passed, plain.failed, plain.not_run) == (34, 0, 8)
    assert not set(S8_PROBES) & set(live_probes.PROBES)
    dump = json.dumps({k: asdict(v) for k, v in full.items()}, default=str)
    assert pa.FAKE_CREDENTIAL not in dump and "hunter2xyz" not in dump
