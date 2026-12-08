"""The backend must refuse a service-role / secret key as its Supabase key."""

import base64
import json

import pytest
from pydantic import ValidationError

from tests.helpers import SettingsFactory


def _service_role_jwt() -> str:
    def part(data: dict[str, str]) -> str:
        return base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()

    return f"{part({'alg': 'HS256'})}.{part({'role': 'service_role'})}.sig"


def test_service_role_jwt_rejected_as_anon_key(make_settings: SettingsFactory) -> None:
    with pytest.raises(ValidationError):
        make_settings(supabase_anon_key=_service_role_jwt())


def test_sb_secret_key_rejected_as_anon_key(make_settings: SettingsFactory) -> None:
    with pytest.raises(ValidationError):
        make_settings(supabase_anon_key="sb_secret_abcdef123456")


def test_normal_anon_key_accepted(make_settings: SettingsFactory) -> None:
    assert make_settings(supabase_anon_key="anon-key").supabase_anon_key is not None
