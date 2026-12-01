"""Health check schema."""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field


class HealthResponse(BaseModel):
    """Liveness: the process is up. Does not touch the database."""

    status: Literal["ok"] = Field(description="Service status.")
    app_name: str
    version: str = Field(description="Application version.")
    api_version: str = Field(description="API version served by this prefix.")
    environment: str = Field(description="Runtime environment.")
    timestamp: datetime = Field(description="Server time (UTC).")

    model_config = {
        "json_schema_extra": {
            "examples": [
                {
                    "status": "ok",
                    "app_name": "CALLISTO ECHO",
                    "version": "0.1.0",
                    "api_version": "v1",
                    "environment": "development",
                    "timestamp": "2026-12-01T10:00:00Z",
                }
            ]
        }
    }


class ComponentStatus(BaseModel):
    status: Literal["ok"]


class DatabaseStatus(BaseModel):
    status: Literal["ok", "unavailable", "not_configured"] = Field(
        description="Result of a real connection test."
    )
    latency_ms: float | None = Field(default=None, description="Round-trip of SELECT 1.")
    reason: Literal["timeout", "connection_failed"] | None = Field(
        default=None, description="Safe failure category; never contains connection details."
    )


class ReadinessResponse(BaseModel):
    """Readiness: the application AND its database dependency are usable."""

    status: Literal["ready", "not_ready"]
    application: ComponentStatus
    database: DatabaseStatus
    timestamp: datetime = Field(description="Server time (UTC).")

    model_config = {
        "json_schema_extra": {
            "examples": [
                {
                    "status": "ready",
                    "application": {"status": "ok"},
                    "database": {"status": "ok", "latency_ms": 12.3},
                    "timestamp": "2026-12-01T10:00:00Z",
                },
                {
                    "status": "not_ready",
                    "application": {"status": "ok"},
                    "database": {"status": "unavailable", "reason": "connection_failed"},
                    "timestamp": "2026-12-01T10:00:00Z",
                },
            ]
        }
    }
