"""The service-role key must never be referenced by frontend code or public env names."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FRONTEND_DIRS = ("app", "components", "config", "hooks", "lib", "types", "public")
FORBIDDEN = re.compile(r"service[_-]?role|sb_secret_|SUPABASE_SERVICE", re.IGNORECASE)
PUBLIC_SECRET_ENV = re.compile(r"NEXT_PUBLIC_\w*(SECRET|SERVICE|PRIVATE)\w*")


def _frontend_files() -> list[Path]:
    files: list[Path] = []
    for name in FRONTEND_DIRS:
        base = ROOT / name
        if base.is_dir():
            files.extend(
                p
                for p in base.rglob("*")
                if p.is_file()
                and p.suffix in {".ts", ".tsx", ".js", ".jsx", ".mjs", ".css", ".json", ".env"}
            )
    files.extend(p for p in (ROOT / "next.config.ts", ROOT / "package.json") if p.is_file())
    return files


def test_frontend_scan_finds_files() -> None:
    assert _frontend_files(), "frontend directories not found; the scan would prove nothing"


def test_frontend_never_references_service_role() -> None:
    offenders = [
        str(p) for p in _frontend_files() if FORBIDDEN.search(p.read_text("utf-8", "ignore"))
    ]
    assert offenders == []


def test_no_public_env_var_carries_a_secret_name() -> None:
    offenders = [
        str(p)
        for p in _frontend_files()
        if PUBLIC_SECRET_ENV.search(p.read_text("utf-8", "ignore"))
    ]
    assert offenders == []
