"""Bridge tests: a fake server for protocol safety, then the real TypeScript one."""

import asyncio
import json
import shutil
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from app.neia.actions import build_request, parse_result, succeeded
from app.neia.bridge import NEIABridge, NEIABridgeError
from tests.helpers import allow_permit

FAKE = """
import json, sys
for line in sys.stdin:
    message = json.loads(line)
    if message["method"] == "action.execute":
        ask = {"id": "approval-1", "method": "approval.request", "params": {"summary": "Pay"}}
        print(json.dumps(ask), flush=True)
        reply = json.loads(sys.stdin.readline())
        print(json.dumps({"id": message["id"], "result": reply["result"]}), flush=True)
    else:
        sys.exit(0)
"""


async def _approve(_: str) -> bool:
    return True


async def _broken(_: str) -> bool:
    raise RuntimeError("boom")


@pytest.mark.parametrize(
    ("handler", "decision"), [(None, "denied"), (_broken, "denied"), (_approve, "approved")]
)
def test_approval_is_denied_unless_explicit(handler: object, decision: str) -> None:
    async def run() -> None:
        async with NEIABridge(
            permit_check=allow_permit, approve=handler, command=[sys.executable, "-c", FAKE]
        ) as bridge:  # type: ignore[arg-type]
            assert json.loads(await bridge.execute("{}")) == {"decision": decision}

    asyncio.run(run())


def test_process_exit_fails_pending_calls() -> None:
    async def run() -> None:
        async with NEIABridge(
            permit_check=allow_permit, command=[sys.executable, "-c", FAKE]
        ) as bridge:
            with pytest.raises(NEIABridgeError) as caught:
                await bridge.new_tab()
            assert caught.value.code == "BRIDGE_CLOSED"

    asyncio.run(run())


def _browser_available() -> bool:
    node = shutil.which("node")
    if node is None:
        return False
    launcher = Path(__file__).resolve().parents[2] / "neia" / "src" / "infra" / "launcher.ts"
    probe = f"import({json.dumps(launcher.as_uri())}).then((m) => m.findChrome())"
    command = [node, "--experimental-strip-types", "-e", probe]
    return subprocess.run(command, capture_output=True, check=False).returncode == 0


class _Page(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        self.send_response(200)
        self.send_header("content-type", "text/html")
        self.end_headers()
        self.wfile.write(
            b"<title>bridge</title><label><input type=checkbox> News</label>"
            b"<button onclick=\"this.textContent='Paid'\">Pay</button>"
        )

    def log_message(self, *_: object) -> None:
        pass


async def cims(origin: str, operation: str) -> dict[str, object]:
    return {
        "providerRef": "test",
        "origin": origin,
        "automation": "allowed",
        "allowedOperations": [operation],
        "restrictedOperations": [],
        "requiredAuthentication": [],
        "route": "browser",
        "humanSteps": [],
        "limitations": [],
        "reviewStatus": "reviewed",
    }


class _Approver:
    def __init__(self, approve):
        self._approve = approve

    async def request_approval(self, request):
        ok = await self._approve(request["summary"])
        return {
            "decision": "approved" if ok else "denied",
            "approvalId": "a1",
            "requestId": request["requestId"],
            "policyVersion": "test",
            "targetFingerprint": request["targetFingerprint"],
            "expiresAt": "2099-01-01T00:00:00Z",
            "authorizationRef": "test-ref",
        }

    async def verify_receipt(self, receipt, request):
        return receipt["authorizationRef"] == "test-ref"


@pytest.mark.skipif(not _browser_available(), reason="needs Node 22.6+ and Chrome")
def test_python_drives_the_real_browser(tmp_path: Path) -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Page)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_address[1]}/"
    summaries: list[str] = []

    async def approve(summary: str) -> bool:
        summaries.append(summary)
        return len(summaries) > 1  # deny first, then approve

    async def run() -> None:
        env = {"NEIA_ALLOW_PRIVATE_HOSTS": "1", "NEIA_PROFILE_ROOT": str(tmp_path)}
        async with NEIABridge(
            permit_check=allow_permit,
            env=env,
            capability_handler=cims,
            aasf_handler=_Approver(approve),
        ) as bridge:
            await bridge.start_session("tester", "bridge", headless=True)
            tab = await bridge.new_tab()

            async def act(request_id: str, kind: str, **params: object) -> dict[str, object]:
                request = build_request(request_id=request_id, target_id=tab, kind=kind, **params)
                return parse_result(await bridge.execute(request), request_id=request_id)

            assert succeeded(await act("1", "navigate", url=url))
            assert "News" in (await bridge.capture_and_inspect(tab)).raw_content
            assert succeeded(await act("2", "click", target={"query": {"name": "News"}}))
            pay = {
                "target": {"query": {"name": "Pay"}},
                "expect": {"type": "text", "includes": "Paid"},
            }
            denied = await act("3", "click", **pay)
            assert denied["dispatched"] is False
            assert succeeded(await act("4", "click", **pay))
            with pytest.raises(NEIABridgeError) as caught:
                await act("5", "press", key="F12")
            assert caught.value.code == "INVALID_PARAMS"

    try:
        asyncio.run(run())
    finally:
        server.shutdown()
