"""AISL Prompt 12 threat modeling and adversarial regression framework."""

from .framework import (
    S1_S10_CONTRACTS,
    AttackScenario,
    AttackTestCase,
    AttackTestResult,
    EvaluationOutcome,
    Finding,
    FindingStatus,
    InMemoryRedTeamRepository,
    RedTeamRunner,
    RegressionSummary,
    ScenarioRegistry,
    SecurityVerdict,
    build_default_registry,
    build_s1_s10_registry,
    load_registry_from_file,
)

__all__ = [
    "AttackScenario",
    "AttackTestCase",
    "AttackTestResult",
    "EvaluationOutcome",
    "Finding",
    "FindingStatus",
    "InMemoryRedTeamRepository",
    "RedTeamRunner",
    "RegressionSummary",
    "ScenarioRegistry",
    "SecurityVerdict",
    "S1_S10_CONTRACTS",
    "build_default_registry",
    "build_s1_s10_registry",
    "load_registry_from_file",
]
