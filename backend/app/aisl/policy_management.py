"""AISL-owned security policy lifecycle. AASF authorization policies are out of scope.

All mutating operations require an injected AASF administrative authorization gate. The gate
must verify a real authenticated principal; role strings supplied by callers are never trusted.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any, Protocol


class PolicyState(StrEnum):
    DRAFT = "DRAFT"
    REVIEW = "REVIEW"
    VALIDATE = "VALIDATE"
    APPROVE = "APPROVE"
    PUBLISH = "PUBLISH"
    MONITOR = "MONITOR"
    ROLLBACK = "ROLLBACK"


class PolicyError(RuntimeError):
    pass


class PolicyConflictError(PolicyError):
    pass


class PolicyAuthorizationError(PolicyError):
    pass


class AdminAuthorizationGate(Protocol):
    def authorize(
        self, *, principal: Any, action: str, resource: str, environment: str
    ) -> bool: ...


@dataclass(frozen=True, slots=True)
class PolicyDefinition:
    policy_id: str
    version: str
    environment: str
    category: str
    content: dict[str, Any]
    high_impact: bool = False
    state: PolicyState = PolicyState.DRAFT
    created_by: str = ""
    reviewer_id: str | None = None
    approver_id: str | None = None
    checksum_sha256: str = ""
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    published_at: datetime | None = None
    previous_version: str | None = None

    def __post_init__(self) -> None:
        if not re.fullmatch(r"[a-z][a-z0-9_.-]{1,95}", self.policy_id):
            raise ValueError("invalid policy_id")
        if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", self.version):
            raise ValueError("policy version must use semantic versioning")
        if not re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", self.environment) or not self.category:
            raise ValueError("environment and category are required")

    @property
    def digest(self) -> str:
        raw = json.dumps(
            self.content, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
        ).encode()
        return hashlib.sha256(raw).hexdigest()


@dataclass(frozen=True, slots=True)
class PolicyAuditEntry:
    policy_id: str
    version: str
    environment: str
    action: str
    actor_id: str
    timestamp: datetime
    checksum_sha256: str
    detail: str = ""


class GitPolicyStore:
    """Writes versioned policy documents under a repository-controlled directory."""

    def __init__(self, root: Path | str) -> None:
        self.root = Path(root).resolve()

    def write(self, policy: PolicyDefinition) -> Path:
        target = (
            self.root / policy.environment / f"{policy.policy_id}.{policy.version}.json"
        ).resolve()
        if self.root not in target.parents:
            raise PolicyError("policy path escaped repository root")
        target.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "policy_id": policy.policy_id,
            "version": policy.version,
            "environment": policy.environment,
            "category": policy.category,
            "high_impact": policy.high_impact,
            "content": policy.content,
            "checksum_sha256": policy.digest,
        }
        serialized = json.dumps(payload, sort_keys=True, indent=2, allow_nan=False) + "\n"
        if target.exists():
            if target.read_text(encoding="utf-8") != serialized:
                raise PolicyError(
                    "immutable Git policy version already exists with different content"
                )
            return target
        target.write_text(serialized, encoding="utf-8")
        return target

    def verify(self, policy: PolicyDefinition) -> bool:
        target = self.root / policy.environment / f"{policy.policy_id}.{policy.version}.json"
        if not target.is_file():
            return False
        try:
            data = json.loads(target.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return False
        expected = {
            "policy_id": policy.policy_id,
            "version": policy.version,
            "environment": policy.environment,
            "category": policy.category,
            "content": policy.content,
            "checksum_sha256": policy.digest,
        }
        return all(data.get(key) == value for key, value in expected.items())


class PolicyValidator:
    """Strict generic validation and deterministic conflict detection for AISL policy data."""

    ALLOWED_CATEGORIES = frozenset(
        {
            "prompt_injection",
            "jailbreak",
            "model_security",
            "tool_security",
            "data_classification",
            "destination_restrictions",
            "taint",
            "dlp",
            "sandbox",
            "rate_limits",
            "retention",
            "incident_response",
            "feature_flags",
            "shared_contracts",
        }
    )

    def validate(
        self, policy: PolicyDefinition, active: tuple[PolicyDefinition, ...] = ()
    ) -> tuple[str, ...]:
        if policy.category not in self.ALLOWED_CATEGORIES:
            raise PolicyError("policy category is not AISL-owned or is unsupported")
        if not isinstance(policy.content, dict) or not policy.content:
            raise PolicyError("policy content must be a non-empty object")
        self._validate_tree(policy.content)
        for name in ("restrictions", "deny_if_in", "equals_restrictions"):
            section = policy.content.get(name, {})
            if not isinstance(section, dict):
                raise PolicyError(f"{name} must be an object")
            if name != "equals_restrictions" and not all(
                isinstance(v, list) for v in section.values()
            ):
                raise PolicyError(f"{name} values must be lists")
        if not all(
            isinstance(item, str)
            for values in policy.content.get("restrictions", {}).values()
            for item in values
        ):
            raise PolicyError("restrictions must be strings")
        conflicts = []
        for other in active:
            if (
                other.policy_id != policy.policy_id
                and other.environment == policy.environment
                and other.category == policy.category
            ):
                left, right = other.content, policy.content
                if left.get("scope", "*") == right.get("scope", "*"):
                    shared = set(left) & set(right)
                    for key in shared:
                        if (
                            key in {"allow", "deny", "enabled", "threshold", "mode"}
                            and left[key] != right[key]
                        ):
                            conflicts.append(f"{other.policy_id} conflicts on {key}")
        if conflicts:
            raise PolicyConflictError("; ".join(conflicts))
        return ()

    def _validate_tree(self, value: Any, depth: int = 0) -> None:
        if depth > 12:
            raise PolicyError("policy nesting exceeds limit")
        if isinstance(value, dict):
            if len(value) > 256:
                raise PolicyError("policy object too large")
            for k, v in value.items():
                if not isinstance(k, str) or not k or len(k) > 128:
                    raise PolicyError("invalid policy key")
                self._validate_tree(v, depth + 1)
        elif isinstance(value, list):
            if len(value) > 2048:
                raise PolicyError("policy list too large")
            for item in value:
                self._validate_tree(item, depth + 1)
        elif isinstance(value, str):
            if len(value) > 8192:
                raise PolicyError("policy string too long")
        elif isinstance(value, float):
            import math

            if not math.isfinite(value):
                raise PolicyError("non-finite policy numbers are forbidden")
        elif value is not None and not isinstance(value, (bool, int)):
            raise PolicyError("unsupported policy value")


class PolicyRepository:
    def __init__(
        self,
        *,
        authorization: AdminAuthorizationGate,
        git_store: GitPolicyStore,
        validator: PolicyValidator | None = None,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._auth = authorization
        self._git = git_store
        self._validator = validator or PolicyValidator()
        self._clock = clock
        self._versions: dict[tuple[str, str, str], PolicyDefinition] = {}
        self._published: dict[tuple[str, str], str] = {}
        self._audit: list[PolicyAuditEntry] = []

    def _authorize(self, principal: Any, action: str, policy: PolicyDefinition) -> str:
        # LLMs, agents and services are refused even if the gate is misconfigured.
        if (
            getattr(principal, "principal_type", None) != "human_admin"
            or self._auth.authorize(
                principal=principal,
                action=action,
                resource=f"aisl-policy:{policy.policy_id}:{policy.version}",
                environment=policy.environment,
            )
            is not True
        ):
            who = getattr(principal, "subject_id", None)
            self._record(
                policy, "DENIED", who if isinstance(who, str) and who else "unauthenticated", action
            )
            raise PolicyAuthorizationError("AASF administrative authorization denied")
        actor = getattr(principal, "subject_id", None) or getattr(principal, "id", None)
        if not isinstance(actor, str) or not actor:
            raise PolicyAuthorizationError("authenticated principal identity is required")
        return actor

    def create(self, policy: PolicyDefinition, *, principal: Any) -> PolicyDefinition:
        actor = self._authorize(principal, "aisl.policy.create", policy)
        if policy.state is not PolicyState.DRAFT:
            raise PolicyError("new policy versions must start in DRAFT")
        key = (policy.policy_id, policy.version, policy.environment)
        if key in self._versions:
            raise PolicyError("policy version already exists; versions are immutable")
        # Snapshot caller data: frozen dataclasses do not freeze nested dictionaries/lists.
        policy = _with(
            policy,
            content=copy.deepcopy(policy.content),
            created_by=actor,
            checksum_sha256=policy.digest,
            # Impact is derived, so an author cannot opt out of two-person review.
            high_impact=(
                policy.high_impact
                or policy.environment in {"prod", "production"}
                or policy.category not in {"rate_limits", "retention"}
            ),
        )
        self._versions[key] = policy
        self._record(policy, "DRAFT_CREATED", actor)
        return _clone_policy(policy)

    def transition(
        self,
        policy_id: str,
        version: str,
        environment: str,
        target: PolicyState,
        *,
        principal: Any,
        regression_passed: bool = False,
        reviewer_id: str | None = None,
        approver_id: str | None = None,
        previous_known_good: str | None = None,
    ) -> PolicyDefinition:
        key = (policy_id, version, environment)
        policy = self._versions.get(key)
        if not policy:
            raise KeyError("policy version not found")
        actor = self._authorize(principal, f"aisl.policy.{target.value.lower()}", policy)
        allowed = {
            PolicyState.DRAFT: {PolicyState.REVIEW},
            PolicyState.REVIEW: {PolicyState.VALIDATE},
            PolicyState.VALIDATE: {PolicyState.APPROVE},
            PolicyState.APPROVE: {PolicyState.PUBLISH},
            PolicyState.PUBLISH: {PolicyState.MONITOR, PolicyState.ROLLBACK},
            PolicyState.MONITOR: {PolicyState.ROLLBACK},
            PolicyState.ROLLBACK: set(),
        }
        if target not in allowed[policy.state]:
            raise PolicyError(f"invalid transition {policy.state} -> {target}")
        if target is PolicyState.REVIEW:
            policy = _with(policy, reviewer_id=actor)
        elif target is PolicyState.VALIDATE:
            self._validator.validate(policy, self._active(environment))
            if not self._git.verify(policy):
                self._git.write(policy)
            if not self._git.verify(policy):
                raise PolicyError("Git policy integrity verification failed")
        elif target is PolicyState.APPROVE:
            if not regression_passed:
                raise PolicyError("policy regression tests must pass before approval")
            if policy.high_impact and (
                not policy.reviewer_id or policy.reviewer_id in {actor, policy.created_by}
            ):
                raise PolicyAuthorizationError(
                    "high-impact policy requires a reviewer distinct from author and approver"
                )
            if policy.high_impact and actor == policy.created_by:
                raise PolicyAuthorizationError(
                    "high-impact policy approver must be distinct from author"
                )
            policy = _with(policy, approver_id=actor)
        elif target is PolicyState.PUBLISH:
            if (
                not policy.checksum_sha256
                or policy.checksum_sha256 != policy.digest
                or not self._git.verify(policy)
            ):
                raise PolicyError("policy integrity check failed")
            self._validator.validate(policy, self._active(environment))  # may have changed
            current = self._published.get((policy_id, environment))
            self._published[(policy_id, environment)] = version
            policy = _with(policy, previous_version=current)
            policy = _with(policy, published_at=self._clock())
        elif target is PolicyState.ROLLBACK:
            if not previous_known_good:
                raise PolicyError("known-good rollback version is required")
            if (
                self._published.get((policy_id, environment)) != version
                or previous_known_good == version
            ):
                raise PolicyError(
                    "only the current version can be rolled back, to a different version"
                )
            prior = self._versions.get((policy_id, previous_known_good, environment))
            if (
                not prior
                or prior.state not in {PolicyState.PUBLISH, PolicyState.MONITOR}
                or not self._git.verify(prior)
            ):
                raise PolicyError("rollback target is not a verified published version")
            self._published[(policy_id, environment)] = previous_known_good
        policy = _with(policy, state=target)
        self._versions[key] = policy
        self._record(
            policy,
            target.value,
            actor,
            f"rollback_to={previous_known_good}" if target is PolicyState.ROLLBACK else "",
        )
        return _clone_policy(policy)

    def emergency_restrict(
        self,
        policy_id: str,
        base_version: str,
        new_version: str,
        environment: str,
        content: dict[str, Any],
        *,
        principal: Any,
    ) -> PolicyDefinition:
        """Emergency path permits additive restrictions only and always requires AASF admin approval."""  # noqa: E501
        base = self._versions.get((policy_id, base_version, environment))
        if not base:
            raise KeyError("base policy version not found")
        actor = self._authorize(principal, "aisl.policy.emergency_restrict", base)
        if self._published.get((policy_id, environment)) != base_version:
            raise PolicyError("emergency updates must build on the current published version")
        fixed = {"restrictions", "deny_if_in"}
        if {k: v for k, v in base.content.items() if k not in fixed} != {
            k: v for k, v in content.items() if k not in fixed
        }:
            raise PolicyError("emergency updates cannot change settings other than restrictions")
        old_deny, new_deny = base.content.get("deny_if_in", {}), content.get("deny_if_in", {})
        if not isinstance(new_deny, dict) or any(
            not isinstance(new_deny.get(k), list) or any(v not in new_deny[k] for v in values)
            for k, values in old_deny.items()
        ):
            raise PolicyError("emergency updates cannot remove deny conditions")
        old_map = base.content.get("restrictions", {})
        new_map = content.get("restrictions", {})
        if not isinstance(old_map, dict) or not isinstance(new_map, dict):
            raise PolicyError("emergency restriction maps must be objects")
        for scope, old_values in old_map.items():
            if not isinstance(old_values, list) or not isinstance(new_map.get(scope, []), list):
                raise PolicyError("emergency restrictions must be lists")
            if not set(old_values).issubset(set(new_map.get(scope, []))):
                raise PolicyError(
                    "emergency updates may add restrictions only; they cannot weaken policy"
                )
        emergency = PolicyDefinition(
            policy_id,
            new_version,
            environment,
            base.category,
            copy.deepcopy(content),
            high_impact=True,
            state=PolicyState.MONITOR,
            created_by=actor,
            reviewer_id=actor,
            approver_id=actor,
            checksum_sha256="",
            published_at=self._clock(),
            previous_version=base_version,
        )
        key = (policy_id, new_version, environment)
        if key in self._versions:
            raise PolicyError("policy version already exists")
        self._validator.validate(emergency)
        emergency = _with(emergency, checksum_sha256=emergency.digest)
        self._git.write(emergency)
        if not self._git.verify(emergency):
            raise PolicyError("emergency policy integrity check failed")
        self._versions[key] = emergency
        self._published[(policy_id, environment)] = new_version
        self._record(emergency, "EMERGENCY_RESTRICT_PUBLISHED", actor, f"base={base_version}")
        return _clone_policy(emergency)

    def _active(self, environment: str) -> tuple[PolicyDefinition, ...]:
        return tuple(
            self._versions[(pid, version, env)]
            for (pid, env), version in self._published.items()
            if env == environment
        )

    def current(self, policy_id: str, environment: str) -> PolicyDefinition | None:
        version = self._published.get((policy_id, environment))
        policy = self._versions.get((policy_id, version, environment)) if version else None
        return _clone_policy(policy) if policy else None

    def audit_history(self) -> tuple[PolicyAuditEntry, ...]:
        return tuple(self._audit)

    def _record(self, policy: PolicyDefinition, action: str, actor: str, detail: str = "") -> None:
        self._audit.append(
            PolicyAuditEntry(
                policy.policy_id,
                policy.version,
                policy.environment,
                action,
                actor,
                self._clock(),
                policy.checksum_sha256 or policy.digest,
                detail,
            )
        )


def _clone_policy(policy: PolicyDefinition) -> PolicyDefinition:
    return _with(policy, content=copy.deepcopy(policy.content))


def _with(policy: PolicyDefinition, **changes: Any) -> PolicyDefinition:
    values = {name: getattr(policy, name) for name in policy.__dataclass_fields__}
    values.update(changes)
    return PolicyDefinition(**values)


@dataclass(frozen=True, slots=True)
class PolicyEvaluation:
    policy_id: str
    version: str
    restrictions: tuple[str, ...]
    findings: tuple[str, ...]
    outcome: str = "RECOMMENDATION_ONLY"
    authorization_granted: bool = False


def evaluate_aisl_policy(policy: PolicyDefinition, context: dict[str, Any]) -> PolicyEvaluation:
    """Small deterministic policy interpreter. It can add restrictions, never grant access."""
    if policy.state not in {PolicyState.PUBLISH, PolicyState.MONITOR}:
        raise PolicyError("only published or monitored policy versions may be evaluated")
    if policy.checksum_sha256 and policy.checksum_sha256 != policy.digest:
        raise PolicyError("policy integrity check failed")
    content = policy.content
    configured = content.get("restrictions", {})
    restrictions: set[str] = set(configured.get("_all", []))
    findings: set[str] = set()
    for key, expected in content.get("equals_restrictions", {}).items():
        if context.get(key) == expected:
            restrictions.update(configured.get(key, ["deny_execution"]))
            findings.add(f"policy:{policy.policy_id}:{key}")
    for key, values in content.get("deny_if_in", {}).items():
        if context.get(key) in values:
            restrictions.update({"deny_execution", *configured.get(key, [])})
            findings.add(f"policy:{policy.policy_id}:{key}")
    return PolicyEvaluation(
        policy.policy_id, policy.version, tuple(sorted(restrictions)), tuple(sorted(findings))
    )


class SQLAlchemyPolicyStore:
    """PostgreSQL persistence adapter for policy versions and append-only audit entries."""

    def __init__(self, session: Any) -> None:
        self.session = session

    async def save_policy(
        self, policy: PolicyDefinition, *, record_id: str, git_path: str | None = None
    ) -> None:
        from sqlalchemy import select

        from app.db.models.aisl_policy_management import AislSecurityPolicy

        row = await self.session.scalar(
            select(AislSecurityPolicy).where(
                AislSecurityPolicy.policy_id == policy.policy_id,
                AislSecurityPolicy.version == policy.version,
                AislSecurityPolicy.environment == policy.environment,
            )
        )
        values = dict(
            state=policy.state.value,
            high_impact=policy.high_impact,
            content=policy.content,
            checksum_sha256=policy.checksum_sha256 or policy.digest,
            git_path=git_path,
            created_by=policy.created_by,
            reviewer_id=policy.reviewer_id,
            approver_id=policy.approver_id,
            published_at=policy.published_at,
        )
        if row is None:
            self.session.add(
                AislSecurityPolicy(
                    policy_record_id=record_id,
                    policy_id=policy.policy_id,
                    version=policy.version,
                    environment=policy.environment,
                    category=policy.category,
                    **values,
                )
            )
        else:
            if row.checksum_sha256 != policy.digest:
                raise PolicyError("immutable persisted policy version checksum conflict")
            for key, value in values.items():
                setattr(row, key, value)
        await self.session.flush()

    async def append_audit(self, entry: PolicyAuditEntry, *, audit_id: str) -> None:
        from app.db.models.aisl_policy_management import AislSecurityPolicyAudit

        self.session.add(
            AislSecurityPolicyAudit(
                audit_id=audit_id,
                policy_id=entry.policy_id,
                version=entry.version,
                environment=entry.environment,
                action=entry.action,
                actor_id=entry.actor_id,
                checksum_sha256=entry.checksum_sha256,
                detail=entry.detail,
                occurred_at=entry.timestamp,
            )
        )
        await self.session.flush()
