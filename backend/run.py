"""Production/development Uvicorn runner configured entirely by environment."""

import os

import uvicorn


def _positive_int(name: str, default: int, maximum: int = 64) -> int:
    raw = os.getenv(name, str(default))
    try:
        value = int(raw)
    except ValueError:
        raise SystemExit(f"{name} must be an integer.") from None
    if not 1 <= value <= maximum:
        raise SystemExit(f"{name} must be between 1 and {maximum}.")
    return value


def main() -> None:
    env = os.getenv("APP_ENV", "development").strip().lower()
    if env not in {"development", "test", "production"}:
        raise SystemExit("APP_ENV must be development, test, or production.")
    workers = _positive_int("UVICORN_WORKERS", 1)
    reload_flag = os.getenv("UVICORN_RELOAD", "false").lower() in {"1", "true", "yes"}
    reload = env == "development" and reload_flag
    if reload and workers != 1:
        raise SystemExit("UVICORN_WORKERS must be 1 when reload is enabled.")
    uvicorn.run(
        "app.main:app",
        host=os.getenv("HOST", "0.0.0.0"),
        port=_positive_int("PORT", 8000, 65535),
        workers=workers,
        reload=reload,
        log_level=os.getenv("LOG_LEVEL", "info").lower(),
        proxy_headers=os.getenv("UVICORN_PROXY_HEADERS", "true").lower() in {"1", "true", "yes"},
        forwarded_allow_ips=os.getenv("UVICORN_FORWARDED_ALLOW_IPS", "127.0.0.1"),
        timeout_graceful_shutdown=_positive_int("UVICORN_GRACEFUL_SHUTDOWN_SECONDS", 30, 600),
    )


if __name__ == "__main__":
    main()
