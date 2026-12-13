"""Strict public API schemas for AASF decisions and explicit human approval."""

from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class AASFDecisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    wore_run_id: str = Field(min_length=1, max_length=128)
    execution_step_id: str = Field(min_length=1, max_length=128)
    action: str = Field(min_length=1, max_length=100)
    target: str = Field(min_length=1, max_length=512)
    parameters: dict[str, Any] = Field(default_factory=dict)
    clarification_required: bool = False
    user_intervention_required: bool = False


class AuthorizationGrantRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    wore_run_id: str = Field(min_length=1, max_length=128)
    execution_step_id: str = Field(min_length=1, max_length=128)
    original_user_instruction: str = Field(min_length=1, max_length=4000)
    authorized_actions: list[str] = Field(min_length=1, max_length=30)
    authorized_parameters: dict[str, Any] = Field(default_factory=dict)
    target: str = Field(min_length=1, max_length=512)
    flow: str | None = Field(default=None, max_length=80)
    ttl_seconds: int = Field(default=3600, ge=1, le=86400)


class HumanApprovalRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    wore_run_id: str = Field(min_length=1, max_length=128)
    execution_step_id: str = Field(min_length=1, max_length=128)
    action: str = Field(min_length=1, max_length=100)
    target: str = Field(min_length=1, max_length=512)
    parameters: dict[str, Any] = Field(default_factory=dict)
    ttl_seconds: int = Field(default=300, ge=1, le=900)


class AASFDecisionResponse(BaseModel):
    status: str
    allowed: bool
    reason_code: str
    risk_level: str
    risk_factors: list[str]
    side_effects: list[str]
    recovery_options: list[str]
    parameter_fingerprint: str
    requires_fresh_authorization: bool


class ApprovalDecisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    parameter_fingerprint: str = Field(min_length=64, max_length=64)  # what the user saw


class StandingApprovalRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    actions: list[str] = Field(min_length=1, max_length=10)
    target: str = Field(min_length=1, max_length=512)
    account: str | None = Field(default=None, max_length=256)
    max_amount: float | None = Field(default=None, ge=0, allow_inf_nan=False)
    currency: str | None = Field(default=None, pattern="^[A-Z]{3}$")
    max_uses: int = Field(ge=1, le=1000)
    ttl_seconds: int = Field(ge=60, le=2_592_000)


class SensitiveVerificationSubmit(BaseModel):
    model_config = ConfigDict(extra="forbid")
    challenge_id: str = Field(min_length=36, max_length=36)
    code: str = Field(pattern=r"^[0-9]{6}$")


class ThresholdPolicyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    currency: str = Field(default="INR", pattern=r"^[A-Z]{3}$")
    threshold_minor: int = Field(ge=0)
    user_scope: str | None = Field(default=None, max_length=128)
    action_category: str = Field(min_length=1, max_length=80)
    effective_at: str = Field(min_length=20, max_length=40)
    policy_version: str = Field(min_length=1, max_length=64)
