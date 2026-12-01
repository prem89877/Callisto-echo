"""API information schema."""

from pydantic import BaseModel, Field


class ApiInfoResponse(BaseModel):
    name: str
    description: str
    version: str = Field(description="Application version.")
    api_version: str
    environment: str
    health_url: str
    docs_url: str | None = Field(default=None, description="Null when docs are disabled.")
    redoc_url: str | None = Field(default=None, description="Null when docs are disabled.")
    openapi_url: str | None = Field(default=None, description="Null when docs are disabled.")

    model_config = {
        "json_schema_extra": {
            "examples": [
                {
                    "name": "CALLISTO ECHO",
                    "description": "India-focused autonomous AI action platform API.",
                    "version": "0.1.0",
                    "api_version": "v1",
                    "environment": "development",
                    "health_url": "/api/v1/health",
                    "docs_url": "/docs",
                    "redoc_url": "/redoc",
                    "openapi_url": "/api/v1/openapi.json",
                }
            ]
        }
    }
