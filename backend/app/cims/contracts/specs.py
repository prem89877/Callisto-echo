"""Declarative index of every CIMS module contract. A test guards completeness."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from app.shared_types.failures import FailureClass as F

# Mirrors app.contracts.enums.SCHEMA_VERSION without its heavy imports; a test guards drift.
CONTRACT_VERSION = "1.0"


class Wiring(StrEnum):
    PORT_ONLY = "port_only_not_wired"
    ADAPTER = "cims_adapter_present"


@dataclass(frozen=True, slots=True)
class ContractSpec:
    name: str
    caller: str
    receiver: str
    purpose: str
    request: tuple[str, ...]
    response: tuple[str, ...]
    errors: tuple[F, ...]
    auth_context: str
    ids: tuple[str, ...]
    timeout_seconds: float
    retry: str
    owner: str
    wiring: Wiring = Wiring.PORT_ONLY
    version: str = CONTRACT_VERSION


_CID = ("correlation_id",)
_BOTH = ("correlation_id", "idempotency_key")
_USER = "verified user; tenant_id == user_id"
_DOWN = (F.DEPENDENCY_UNAVAILABLE, F.AUTHORIZATION)
_NONE = "no retry; fail closed"

SPECS: tuple[ContractSpec, ...] = (
    ContractSpec("aasf.authorize", "CIMS", "AASF", "final authorization",
                 ("provider_id", "operation_id", "subject_id"), ("allowed: bool",), _DOWN,
                 _USER, _CID, 5.0, _NONE, "AASF", Wiring.ADAPTER),
    ContractSpec("aasf.admin_access", "CIMS", "AASF", "admin RBAC",
                 ("actor_id", "action"), ("allowed: bool",), _DOWN,
                 "verified admin actor", _CID, 5.0, _NONE, "AASF", Wiring.ADAPTER),
    ContractSpec("wore.outcome", "CIMS", "WORE", "normalized provider outcome",
                 ("GatewayResult",), ("WoreOutcome",), (F.OUTCOME_UNCERTAIN,),
                 _USER, _BOTH, 0.0, "WORE owns retry and reconciliation", "WORE", Wiring.ADAPTER),
    ContractSpec("neia.inspect", "CIMS", "NEIA", "page/DOM inspection evidence",
                 ("provider_id", "operation_id"), ("evidence",),
                 (F.INVALID_RESPONSE, F.DEPENDENCY_UNAVAILABLE),
                 _USER, _CID, 15.0, _NONE, "NEIA", Wiring.ADAPTER),
    ContractSpec("brem.available", "CIMS", "BREM", "browser runtime availability",
                 (), ("available: bool",), (F.DEPENDENCY_UNAVAILABLE,),
                 "service", _CID, 3.0, "BREM owns runtime recovery", "BREM", Wiring.ADAPTER),
    ContractSpec("aisl.model_approved", "CIMS", "AISL", "model security approval",
                 ("provider_id", "model_id", "version"), ("approved: bool",), _DOWN,
                 "service", _CID, 5.0, _NONE, "AISL", Wiring.ADAPTER),
    ContractSpec("iare.generate", "IARE", "CIMS", "invoke the model IARE chose",
                 ("provider_id", "model_id", "request"), ("normalized response",),
                 (F.RATE_LIMIT, F.TRANSIENT, F.POLICY), _USER, _CID, 60.0,
                 "bounded provider-call retry only", "IARE chooses; CIMS connects"),
    ContractSpec("drem.no_device_capabilities", "DREM", "CIMS", "external capabilities only",
                 ("capability_id",), ("external capability",), (F.INVALID_REQUEST,),
                 "service", _CID, 5.0, _NONE, "DREM owns device domain"),
    ContractSpec("tome.google", "TOME", "CIMS", "Google operation",
                 ("service", "operation_id", "payload"), ("normalized result",),
                 (F.AUTHORIZATION, F.RATE_LIMIT, F.OUTCOME_UNCERTAIN), _USER, _BOTH, 30.0,
                 "no blind retry of side effects", "TOME owns tasks"),
    ContractSpec("srem.google", "SREM", "CIMS", "Google operation",
                 ("service", "operation_id", "payload"), ("normalized result",),
                 (F.AUTHORIZATION, F.RATE_LIMIT, F.OUTCOME_UNCERTAIN), _USER, _BOTH, 30.0,
                 "no blind retry of side effects", "SREM owns schedules"),
    ContractSpec("srem.notify", "SREM", "CIMS", "provider notification dispatch",
                 ("NotificationDispatch",), ("NotificationDispatchResult",),
                 (F.RATE_LIMIT, F.OUTCOME_UNCERTAIN), _USER,
                 ("correlation_id", "dispatch_id"), 30.0,
                 "SREM owns lifecycle retry and fallback", "SREM"),
    ContractSpec("admin.read", "Shared Admin Website (future)", "CIMS", "redacted operations view",
                 ("actor_id", "view", "provider_id?"), ("AdminView",), _DOWN,
                 "verified admin actor", _CID, 10.0, "caller may repeat reads", "AASF",
                 Wiring.ADAPTER),
)
