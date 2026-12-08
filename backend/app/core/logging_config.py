"""Logging configuration."""

import logging.config

from app.core.config import Settings


def configure_logging(settings: Settings) -> None:
    """Configure application logging. Safe to call more than once."""
    app_level = settings.log_level.upper()
    if app_level == "TRACE":
        app_level = "DEBUG"
    if settings.is_production and app_level == "DEBUG":
        app_level = "INFO"
    logging.config.dictConfig(
        {
            "version": 1,
            "disable_existing_loggers": False,
            "filters": {"redact": {"()": "app.security.redaction.RedactingFilter"}},
            "formatters": {
                "default": {"format": "%(asctime)s %(levelname)s [%(name)s] %(message)s"},
            },
            "handlers": {
                "console": {
                    "class": "logging.StreamHandler",
                    "formatter": "default",
                    "filters": ["redact"],
                    "stream": "ext://sys.stdout",
                },
            },
            "loggers": {
                "callisto": {"level": app_level, "handlers": ["console"], "propagate": False},
                # Request logging is done by our middleware (it includes the request id).
                "uvicorn.access": {"level": "WARNING"},
            },
            "root": {"level": "INFO", "handlers": ["console"]},
        }
    )
