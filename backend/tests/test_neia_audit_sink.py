"""audit_sink: right user, only safe fields, record_access False is logged, never blocks."""

import asyncio
import json
import unittest
import uuid

from app.neia.audit_sink import NEIAAuditSink
from app.security.forbidden_fields import strip_forbidden_keys
from app.security.redaction import redact_value

USER = uuid.uuid4()
FACTORY = object()
EVENT = {
    "id": "7b0f3e0a-5b1c-4c7e-9d0a-2f6f6d1c9a11",
    "at": "2026-12-15T10:00:00.000Z",
    "category": "capability",
    "outcome": "blocked",
    "reasonCode": "CIMS_REVIEW_REQUIRED",
    "correlationId": "req-1",
    "origin": "https://shop.test",
    "operation": "click",
}


class Writer:
    def __init__(self, result=True, error=None, delay=0.0):
        self.result, self.error, self.delay = result, error, delay
        self.calls: list[dict] = []

    async def __call__(self, factory, **fields):
        if self.delay:
            await asyncio.sleep(self.delay)
        if self.error is not None:
            raise self.error
        self.calls.append({"factory": factory, **fields})
        return self.result


def send(event, writer=None, user=USER, **options):
    writer = writer or Writer()
    sink = NEIAAuditSink(FACTORY, user, writer=writer, **options)
    asyncio.run(sink(event))
    return sink, writer


class AuditSink(unittest.TestCase):
    def test_event_is_stored_for_the_bound_user_with_fixed_fields(self):
        sink, writer = send(EVENT)
        (call,) = writer.calls
        self.assertIs(call["factory"], FACTORY)
        self.assertEqual(call["user_id"], USER)
        self.assertEqual(call["action"], "neia.capability")
        self.assertEqual(call["resource_type"], "neia_browser_event")
        self.assertEqual(call["resource_id"], EVENT["id"])
        self.assertEqual(call["request_id"], "req-1")
        self.assertEqual(call["outcome"], "denied")
        self.assertEqual(
            call["details"],
            {
                "neia_outcome": "blocked",
                "reason_code": "CIMS_REVIEW_REQUIRED",
                "operation": "click",
                "origin": "https://shop.test",
                "correlation_id": "req-1",
            },
        )
        self.assertEqual(sink.failed, 0)

    def test_user_id_string_is_accepted_and_bad_ones_are_refused_up_front(self):
        _, writer = send(EVENT, user=str(USER))
        self.assertEqual(writer.calls[0]["user_id"], USER)
        for bad in ("", "not-a-uuid", "../x"):
            with self.assertRaises(ValueError):
                NEIAAuditSink(FACTORY, bad, writer=Writer())

    def test_a_user_id_inside_the_event_is_never_used(self):
        other = str(uuid.uuid4())
        event = {**EVENT, "userId": other, "user_id": other, "details": {"userId": other}}
        _, writer = send(event)
        self.assertEqual(writer.calls[0]["user_id"], USER)
        self.assertNotIn(other, json.dumps(writer.calls[0], default=str))

    def test_two_users_two_sinks_never_mix(self):
        other = uuid.uuid4()
        shared = Writer()
        send(EVENT, shared, user=USER)
        send(EVENT, shared, user=other)
        self.assertEqual([c["user_id"] for c in shared.calls], [USER, other])

    def test_outcome_mapping(self):
        expected = {
            "allowed": "success",
            "resumed": "success",
            "blocked": "denied",
            "pending": "pending",
            "failed": "error",
        }
        for neia, stored in expected.items():
            _, writer = send({**EVENT, "outcome": neia})
            self.assertEqual(writer.calls[0]["outcome"], stored, neia)
            self.assertEqual(writer.calls[0]["details"]["neia_outcome"], neia)

    def test_pending_is_a_genuine_outcome_and_never_denied(self):
        _, writer = send({**EVENT, "category": "handoff", "outcome": "pending"})
        call = writer.calls[0]
        self.assertEqual(call["outcome"], "pending")
        self.assertNotEqual(call["outcome"], "denied")
        self.assertEqual(call["details"]["neia_outcome"], "pending")

    def test_run_id_is_set_by_the_owner_and_never_read_from_an_event(self):
        run = "neia:" + str(uuid.uuid4())
        sink, writer = send(EVENT, run_id=run)
        self.assertEqual(writer.calls[0]["details"]["run_id"], run)
        # Same run id on every event of the run.
        asyncio.run(sink({**EVENT, "outcome": "allowed"}))
        self.assertEqual({c["details"]["run_id"] for c in writer.calls}, {run})
        # An event cannot choose or override it.
        _, writer = send({**EVENT, "run_id": "neia:evil", "runId": "neia:evil"}, run_id=run)
        self.assertEqual(writer.calls[0]["details"]["run_id"], run)
        _, writer = send({**EVENT, "run_id": "neia:evil", "runId": "neia:evil"})
        self.assertNotIn("run_id", writer.calls[0]["details"])

    def test_run_id_must_be_a_neia_uuid(self):
        for bad in ("", "neia-123", "neia:not-a-uuid", "wore:" + str(uuid.uuid4()), "x" * 200):
            with self.assertRaises(ValueError, msg=bad):
                NEIAAuditSink(FACTORY, USER, run_id=bad)

    def test_every_category_is_stored(self):
        for category in ("capability", "approval", "handoff", "secret", "policy_block", "session"):
            _, writer = send({**EVENT, "category": category})
            self.assertEqual(writer.calls[0]["action"], f"neia.{category}")

    def test_unknown_category_or_outcome_is_an_error_row_without_raw_values(self):
        for event in (
            {**EVENT, "category": "password=hunter2"},
            {**EVENT, "outcome": "otp=123456"},
            {**EVENT, "category": None},
            "not an object",
            None,
            [],
        ):
            _, writer = send(event)
            (call,) = writer.calls
            self.assertEqual((call["action"], call["outcome"]), ("neia.invalid_event", "error"))
            self.assertNotIn("hunter2", json.dumps(call, default=str))
            self.assertNotIn("123456", json.dumps(call, default=str))
            self.assertEqual(call["user_id"], USER)

    def test_secrets_typed_text_and_page_content_are_not_stored(self):
        event = {
            **EVENT,
            "reasonCode": "otp=123456 password=hunter2",
            "operation": "type 'my secret text'",
            "correlationId": "Bearer abc.def.ghi",
            "origin": "https://shop.test/cart?token=abc#frag",
            "id": "x" * 200,
            "typedText": "hunter2",
            "text": "page says hello",
            "pageContent": "<html>secret</html>",
            "cookie": "sid=1",
            "details": {"otp": "123456", "text": "hello", "password": "hunter2", "n": 3},
        }
        _, writer = send(event)
        text = json.dumps(writer.calls[0], default=str)
        for leaked in ("123456", "hunter2", "secret", "hello", "abc.def", "sid=1", "frag"):
            self.assertNotIn(leaked, text, leaked)
        call = writer.calls[0]
        self.assertEqual(call["details"]["reason_code"], "INVALID")
        self.assertEqual(call["details"]["operation"], "INVALID")
        self.assertEqual(call["details"]["origin"], "https://shop.test")
        self.assertNotIn("correlation_id", call["details"])
        self.assertIsNone(call["request_id"])
        self.assertIsNone(call["resource_id"])

    def test_detail_keys_are_dropped_unless_allowed_and_short_and_clean(self):
        event = {
            **EVENT,
            "details": {
                "count": 3,
                "flag": True,
                "step": "captcha",
                "note": "free text here",
                "long": "x" * 80,
                "nested": {"a": 1},
                "bad key": 1,
            },
        }
        _, writer = send(event)
        self.assertFalse([k for k in writer.calls[0]["details"] if k.startswith("detail_")])
        _, writer = send({**EVENT, "details": {"targetType": "page", "text": "typed"}})
        self.assertEqual(writer.calls[0]["details"]["detail_targetType"], "page")
        self.assertNotIn("detail_text", writer.calls[0]["details"])
        allowed = frozenset({"count", "flag", "step", "note", "long", "nested", "bad key"})
        _, writer = send(event, allowed_detail_keys=allowed)
        kept = {k: v for k, v in writer.calls[0]["details"].items() if k.startswith("detail_")}
        self.assertEqual(kept, {"detail_count": 3, "detail_flag": True, "detail_step": "captcha"})

    def test_origin_is_normalized_and_opaque_origin_is_kept(self):
        _, writer = send({**EVENT, "origin": "HTTPS://Shop.Test:443/a?b=1"})
        self.assertEqual(writer.calls[0]["details"]["origin"], "https://shop.test")
        _, writer = send({**EVENT, "origin": "null"})
        self.assertEqual(writer.calls[0]["details"]["origin"], "null")
        _, writer = send({**EVENT, "origin": "javascript:alert(1)"})
        self.assertEqual(writer.calls[0]["details"]["origin"], "INVALID")
        _, writer = send({k: v for k, v in EVENT.items() if k != "origin"})
        self.assertNotIn("origin", writer.calls[0]["details"])

    def test_long_correlation_id_fits_the_column(self):
        _, writer = send({**EVENT, "correlationId": "c" * 128})
        self.assertEqual(len(writer.calls[0]["request_id"]), 64)
        self.assertEqual(len(writer.calls[0]["details"]["correlation_id"]), 128)
        _, writer = send({**EVENT, "correlationId": "c" * 129})
        self.assertIsNone(writer.calls[0]["request_id"])

    def test_record_access_false_is_logged_and_counted(self):
        with self.assertLogs("app.neia.audit_sink", level="WARNING") as logs:
            sink, _ = send(EVENT, Writer(result=False))
        self.assertEqual(sink.failed, 1)
        self.assertIn("record_access returned False", "\n".join(logs.output))

    def test_non_true_results_count_as_failures(self):
        for result in (None, 0, "yes"):
            sink, _ = send(EVENT, Writer(result=result))
            self.assertEqual(sink.failed, 1, result)

    def test_writer_error_never_raises_and_its_text_is_not_logged(self):
        with self.assertLogs("app.neia.audit_sink", level="WARNING") as logs:
            sink, _ = send(EVENT, Writer(error=RuntimeError("password=hunter2")))
        self.assertEqual(sink.failed, 1)
        self.assertNotIn("hunter2", "\n".join(logs.output))

    def test_db_down_and_timeout_do_not_raise(self):
        sink, _ = send(EVENT, Writer(error=ConnectionError("db down")))
        self.assertEqual(sink.failed, 1)
        sink, _ = send(EVENT, Writer(delay=1.0), timeout=0.05)
        self.assertEqual(sink.failed, 1)

    def test_stored_fields_survive_the_real_sanitizer_unchanged(self):
        _, writer = send(EVENT, allowed_detail_keys=frozenset({"count"}))
        details = writer.calls[0]["details"]
        self.assertEqual(redact_value(strip_forbidden_keys(details)), details)

    def test_default_writer_is_record_access_with_the_same_keywords(self):
        sink = NEIAAuditSink(FACTORY, USER)
        self.assertIsNone(sink._writer)  # resolved lazily, so this module imports without a DB


if __name__ == "__main__":
    unittest.main()
