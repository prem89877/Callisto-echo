"""Regression tests for checklist finding F3: secret-guard phrasing gaps.

Before the fix ``card CVV 123 exp 04/29`` was accepted (201) while
``my UPI PIN is 482913`` / ``password is ...`` were rejected (422).
"""

from __future__ import annotations

import pytest

from app.umcs.secret_guard import AuthenticationSecretRejected, reject_authentication_secrets

REJECTED_TEXT = [
    # the phrasing found in the manual run
    "card CVV 123 exp 04/29",
    # CVV / CVC phrasings without ':' '=' 'is'
    "CVV 123",
    "my cvv2 4821 expires 04/29",
    "CVC: 123",
    "card security code 1234",
    "card verification value 321",
    # PIN phrasings without ':' '=' 'is'
    "my UPI PIN 482913",
    "ATM pin 4829",
    "debit card PIN 1234",
    "card pin is 4829",
    # previously covered, must stay covered
    "my UPI PIN is 482913",
    "my website password is hunter2hunter2",
    "cvv: 123",
]

ACCEPTED_TEXT = [
    "password reset flow needs a design review",
    "The CVV on the back of the card has three digits",
    "The CVV is printed on the back of the card",
    "UPI PIN is required for every payment",
    "my ATM pin is something I should change",
    "CVV codes are three digits long",
    "PIN setup flow for the UPI onboarding screen",
    "We rotate the API key every 90 days",
    "my API key is stored in 1Password",
    "api key rotation policy: quarterly",
    "Meeting at 3 PM, room 123, card reader demo",
    "Order 4821 shipped; card ending 4242",
    "risk-assessment-framework-for-2024-planning",
    "task-management-and-deadline-tracking",
    "CSC 101 starts on 12/01",
    "Use the access token flow described in the OAuth RFC",
]

REJECTED_FIELDS = [
    "password",
    "cvv",
]

ACCEPTED_FIELDS = ["source", "tags", "token_count", "keyboard", "pin_board", "project", "api_key"]


@pytest.mark.parametrize("text", REJECTED_TEXT)
def test_f3_secret_text_is_rejected(text: str) -> None:
    with pytest.raises(AuthenticationSecretRejected):
        reject_authentication_secrets(text=text)


@pytest.mark.parametrize("text", ACCEPTED_TEXT)
def test_f3_ordinary_prose_is_still_storable(text: str) -> None:
    reject_authentication_secrets(text=text)


@pytest.mark.parametrize("name", REJECTED_FIELDS)
def test_f3_secret_field_names_are_rejected(name: str) -> None:
    with pytest.raises(AuthenticationSecretRejected):
        reject_authentication_secrets(field_names=(name,))


@pytest.mark.parametrize("name", ACCEPTED_FIELDS)
def test_f3_ordinary_field_names_are_storable(name: str) -> None:
    reject_authentication_secrets(field_names=(name,))


# API keys are deliberately NOT rejected by this guard: UMCS stores them as AISL-classified
# SECRET memories that are excluded from embeddings, vector search and context assembly
# (see test_umcs_prompt5_embedding_engine.py::
# test_sensitive_content_excluded_and_cims_never_called).
# Only passwords, UPI/ATM PINs and card security codes are hard-rejected here.
@pytest.mark.parametrize(
    "text",
    ["My api_key is sk-1234567890abcdef12345", "api key: abcd1234efgh5678ijkl"],
)
def test_f3_api_keys_remain_storable_as_secret_memories(text: str) -> None:
    reject_authentication_secrets(text=text)
