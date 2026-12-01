"""Schemas shared across the API."""

from pydantic import BaseModel, Field


class ErrorDetail(BaseModel):
    """A single problem, e.g. one invalid request field."""

    field: str | None = Field(default=None, description="Dotted path of the offending field.")
    message: str = Field(description="Human-readable explanation.")
    type: str | None = Field(default=None, description="Machine-readable problem type.")


class ErrorBody(BaseModel):
    code: str = Field(description="Stable machine-readable error code.")
    message: str = Field(description="Safe, human-readable message.")
    details: list[ErrorDetail] | None = None
    request_id: str | None = Field(default=None, description="Matches the X-Request-ID header.")


class ErrorResponse(BaseModel):
    """Consistent error envelope returned for every failed request."""

    error: ErrorBody

    model_config = {
        "json_schema_extra": {
            "examples": [
                {
                    "error": {
                        "code": "not_found",
                        "message": "Not Found",
                        "request_id": "3f2b9c1e7a4d4c0e9a1b2c3d4e5f6a7b",
                    }
                }
            ]
        }
    }
