"""Pure (no I/O) signed-approval and standing-approval rules. Immutable guardrails live here."""

from __future__ import annotations

import hashlib
import hmac
import json
from urllib.parse import urlsplit

from app.aasf.approvals import parameter_fingerprint, standing_eligible

SIGNED_FIELDS = (
    "id",
    "user_id",
    "run_id",
    "step_id",
    "action",
    "target",
    "parameters",
    "parameter_fingerprint",
    "nonce",
    "issued_at",
    "expires_at",
)


def sign(record: dict, key: str) -> str:
    if not key or len(key) < 32:
        raise ValueError("approval signing key must be at least 32 characters")
    body = json.dumps({f: record[f] for f in SIGNED_FIELDS}, sort_keys=True, separators=(",", ":"))
    return hmac.new(key.encode(), body.encode(), hashlib.sha256).hexdigest()


def rejection_reason(
    record: dict,
    *,
    key: str,
    user_id: str,
    run_id: str,
    step_id: str,
    action: str,
    target: str,
    parameters: dict,
    now: float,
) -> str | None:
    """None means valid; any other value is why execution must be refused."""
    status = record["status"]
    if status != "APPROVED":
        return {"CONSUMED": "nonce_reused", "SUPERSEDED": "superseded"}.get(status, "not_approved")
    if not hmac.compare_digest(record.get("signature") or "", sign(record, key)):
        return "invalid_signature"
    for name, value in (
        ("user_id", user_id),
        ("run_id", run_id),
        ("step_id", step_id),
        ("action", action),
        ("target", target),
    ):
        if record[name] != value:
            return f"wrong_{name}"
    if record["parameter_fingerprint"] != parameter_fingerprint(action, target, parameters):
        return "parameters_changed"
    if not record["issued_at"] <= now < record["expires_at"]:
        return "expired"
    return None


def standing_matches(
    rule: dict, *, user_id: str, action: str, target: str, parameters: dict, now: float
) -> bool:
    """Exact scope only: nothing widens to a new account, provider, action or amount."""
    if (
        not standing_eligible(action)
        or rule["revoked"]
        or rule["user_id"] != user_id
        or action not in rule["actions"]
        or rule["target"] != target
        or rule["account"] != parameters.get("account")
        or now >= rule["expires_at"]
        or rule["used_count"] >= rule["max_uses"]
    ):
        return False
    amount = parameters.get("amount")
    max_amount = rule["max_amount"]
    if max_amount is None:
        return amount is None
    return bool(
        amount is not None
        and type(amount) in (int, float)
        and 0 <= amount <= max_amount
        and parameters.get("currency") == rule["currency"]
    )


def targets_own_ui(target: str, own_urls: list[str]) -> bool:
    """True when automation is aimed at CALLISTO ECHO itself (e.g. its approval screen)."""

    def host(url: str) -> str:
        h = (urlsplit(url if "://" in url else f"https://{url}").hostname or "").rstrip(".")
        return "localhost" if h in {"127.0.0.1", "::1", "0.0.0.0"} else h

    return host(target) in {host(u) for u in own_urls} - {""}
