"""Fail-closed isolation boundary for AI-generated code and commands.

MVP policy: execution is disabled unless a caller supplies an AASF AuthorizationRequest
that receives a PERMIT from the existing AASF PDP. Any permitted execution is delegated to
an ephemeral, hardened OCI container; there is deliberately no host-process executor.
"""

from __future__ import annotations

import ast
import asyncio
import base64
import binascii
import hashlib
import hmac
import io
import json
import mimetypes
import os
import re
import shlex
import subprocess
import tarfile
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any, Protocol

from app.aasf.contracts import (
    ApprovalEvidence,
    AuthorizationDecision,
    AuthorizationRequest,
    DecisionStatus,
    SecuritySignals,
)
from app.aasf.pdp import authorize as aasf_authorize


class ExecutionKind(StrEnum):
    PYTHON = "python"
    SHELL = "shell"


class ExecutionStatus(StrEnum):
    BLOCKED = "BLOCKED"
    APPROVAL_REQUIRED = "APPROVAL_REQUIRED"
    FAILED = "FAILED"
    COMPLETED = "COMPLETED"


@dataclass(frozen=True, slots=True)
class ExecutionPolicy:
    enabled: bool = False
    worker_isolated: bool = False
    docker_binary: str = "docker"
    image: str = ""
    seccomp_profile: str = ""
    apparmor_profile: str = "callisto-aisl-exec"
    timeout_seconds: int = 10
    memory_mb: int = 256
    cpu_limit: float = 0.5
    pid_limit: int = 64
    output_limit_bytes: int = 64_000
    input_limit_bytes: int = 256_000
    tmpfs_mb: int = 16
    shm_mb: int = 8
    artifact_limit_bytes: int = 4_000_000
    artifact_count_limit: int = 16

    def __post_init__(self) -> None:
        if not 1 <= self.timeout_seconds <= 60:
            raise ValueError("execution timeout must be between 1 and 60 seconds")
        if not 32 <= self.memory_mb <= 2048:
            raise ValueError("execution memory limit must be between 32 and 2048 MB")
        if not 0.1 <= self.cpu_limit <= 4:
            raise ValueError("execution CPU limit must be between 0.1 and 4")
        if not 8 <= self.pid_limit <= 256:
            raise ValueError("execution PID limit must be between 8 and 256")
        if not 1024 <= self.output_limit_bytes <= 1_000_000:
            raise ValueError("invalid execution output limit")
        if not 1 <= self.input_limit_bytes <= 1_000_000:
            raise ValueError("invalid execution input limit")
        if not 8 <= self.tmpfs_mb <= 128:
            raise ValueError("invalid execution tmpfs limit")
        if not 4 <= self.shm_mb <= 64:
            raise ValueError("invalid execution shared-memory disk limit")
        if not 1024 <= self.artifact_limit_bytes <= 8_000_000:
            raise ValueError("invalid execution artifact byte limit")
        if not 1 <= self.artifact_count_limit <= 32:
            raise ValueError("invalid execution artifact count limit")
        if self.enabled:
            if not self.worker_isolated:
                raise ValueError("execution requires a dedicated isolated sandbox worker")
            if not re.search(r"@sha256:[0-9a-f]{64}$", self.image):
                raise ValueError("enabled execution requires an immutable image digest")
            if not self.seccomp_profile:
                raise ValueError("enabled execution requires an explicit seccomp profile")
            profile = Path(self.seccomp_profile)
            if profile.is_symlink() or not profile.is_file():
                raise ValueError("seccomp profile must be an existing regular non-symlink file")
            if not self.apparmor_profile or not re.fullmatch(
                r"[A-Za-z0-9_.-]{1,128}", self.apparmor_profile
            ):
                raise ValueError("a valid preloaded AppArmor profile name is required")


def execution_policy_from_env(environ: dict[str, str] | None = None) -> ExecutionPolicy:
    """Load deployment settings; execution remains disabled unless explicitly enabled."""
    env = os.environ if environ is None else environ
    enabled = env.get("AISL_EXECUTION_ENABLED", "false").strip().lower() == "true"
    try:
        return ExecutionPolicy(
            enabled=enabled,
            worker_isolated=env.get("AISL_EXECUTION_WORKER_ISOLATED", "false").strip().lower()
            == "true",
            docker_binary=env.get("AISL_EXECUTION_DOCKER_BINARY", "docker"),
            image=env.get("AISL_EXECUTION_IMAGE", ""),
            seccomp_profile=env.get("AISL_EXECUTION_SECCOMP_PROFILE", ""),
            apparmor_profile=env.get("AISL_EXECUTION_APPARMOR_PROFILE", "callisto-aisl-exec"),
            timeout_seconds=int(env.get("AISL_EXECUTION_TIMEOUT_SECONDS", "10")),
            memory_mb=int(env.get("AISL_EXECUTION_MEMORY_MB", "256")),
            cpu_limit=float(env.get("AISL_EXECUTION_CPU_LIMIT", "0.5")),
            pid_limit=int(env.get("AISL_EXECUTION_PID_LIMIT", "64")),
            output_limit_bytes=int(env.get("AISL_EXECUTION_OUTPUT_LIMIT_BYTES", "64000")),
            input_limit_bytes=int(env.get("AISL_EXECUTION_INPUT_LIMIT_BYTES", "256000")),
            tmpfs_mb=int(env.get("AISL_EXECUTION_TMPFS_MB", "16")),
            shm_mb=int(env.get("AISL_EXECUTION_SHM_MB", "8")),
            artifact_limit_bytes=int(env.get("AISL_EXECUTION_ARTIFACT_LIMIT_BYTES", "4000000")),
            artifact_count_limit=int(env.get("AISL_EXECUTION_ARTIFACT_COUNT_LIMIT", "16")),
        )
    except (TypeError, ValueError) as exc:
        raise ValueError("invalid AISL execution environment configuration") from exc


@dataclass(frozen=True, slots=True)
class ExecutionRequest:
    kind: ExecutionKind
    source: str
    actor_id: str
    run_id: str
    step_id: str
    target: str = "ephemeral_execution_sandbox"


@dataclass(frozen=True, slots=True)
class StaticAnalysis:
    safe_to_submit: bool
    digest: str
    findings: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class SandboxArtifact:
    path: str
    content: bytes
    content_type: str
    sha256: str


@dataclass(frozen=True, slots=True)
class WorkerTelemetrySnapshot:
    container_id: str
    events: tuple[str, ...]
    collected_at_epoch: float


class WorkerSecurityTelemetry(Protocol):
    """Trusted worker-side eBPF/network-proxy telemetry source."""

    async def collect(self, *, container_id: str) -> WorkerTelemetrySnapshot: ...


class UnixSocketSecurityTelemetry:
    """HMAC-authenticated client for a privileged worker telemetry sidecar.

    The sidecar must aggregate eBPF/cgroup and egress-proxy events by container ID.
    It returns one JSON line signed over canonical JSON (excluding `signature`).
    """

    def __init__(self, socket_path: str, signing_key: str, *, timeout_seconds: float = 2.0) -> None:
        if not socket_path or not signing_key or len(signing_key.encode()) < 32:
            raise ValueError("trusted telemetry socket and 32-byte HMAC key are required")
        self.socket_path, self.signing_key = socket_path, signing_key.encode()
        self.timeout_seconds = timeout_seconds

    async def collect(self, *, container_id: str) -> WorkerTelemetrySnapshot:
        import asyncio

        reader, writer = await asyncio.wait_for(
            asyncio.open_unix_connection(self.socket_path), timeout=self.timeout_seconds
        )
        try:
            writer.write(
                (json.dumps({"container_id": container_id}, separators=(",", ":")) + "\n").encode()
            )
            await asyncio.wait_for(writer.drain(), timeout=self.timeout_seconds)
            raw = await asyncio.wait_for(reader.readline(), timeout=self.timeout_seconds)
            if not raw or len(raw) > 64_000:
                raise ValueError("invalid worker telemetry response size")
            payload = json.loads(raw)
            if not isinstance(payload, dict) or payload.get("container_id") != container_id:
                raise ValueError("worker telemetry container binding mismatch")
            signature = payload.pop("signature", None)
            canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
            expected = hmac.new(self.signing_key, canonical, hashlib.sha256).hexdigest()
            if not isinstance(signature, str) or not hmac.compare_digest(signature, expected):
                raise ValueError("worker telemetry signature invalid")
            events = payload.get("events")
            if (
                not isinstance(events, list)
                or len(events) > 256
                or any(
                    not isinstance(item, str) or item not in _TELEMETRY_EVENT_TYPES
                    for item in events
                )
            ):
                raise ValueError("worker telemetry events invalid")
            timestamp = payload.get("collected_at_epoch")
            if (
                not isinstance(timestamp, (int, float))
                or timestamp <= 0
                or abs(time.time() - float(timestamp)) > 30
            ):
                raise ValueError("worker telemetry timestamp invalid or stale")
            return WorkerTelemetrySnapshot(container_id, tuple(events), float(timestamp))
        finally:
            writer.close()
            await writer.wait_closed()


_TELEMETRY_EVENT_TYPES = frozenset(
    {
        "network_egress_denied",
        "dns_egress_denied",
        "raw_socket_attempt",
        "unexpected_mount",
        "namespace_change",
        "privilege_escalation_attempt",
        "ptrace_attempt",
        "host_proc_access",
        "container_runtime_socket_access",
        "unexpected_device_access",
        "cgroup_escape_indicator",
        "kernel_escape_indicator",
    }
)
# In-band artifact channel: Docker cannot `docker cp` from tmpfs (our only writable storage), so the
# in-container runner prints a base64 tar of /tmp/artifacts between these markers after user code
# ends.
# User code can print the markers too, but anything it injects goes through identical validation and
# scanning as a legitimately written artifact, so this grants no extra privilege.
_BUNDLE_BEGIN = b"\n--AISL-ARTIFACT-BUNDLE-BEGIN--\n"
_BUNDLE_END = b"\n--AISL-ARTIFACT-BUNDLE-END--\n"
_NETWORK_TELEMETRY_EVENTS = frozenset(
    {"network_egress_denied", "dns_egress_denied", "raw_socket_attempt"}
)
_ESCAPE_TELEMETRY_EVENTS = _TELEMETRY_EVENT_TYPES - _NETWORK_TELEMETRY_EVENTS


@dataclass(frozen=True, slots=True)
class SandboxResult:
    exit_code: int
    stdout: bytes
    stderr: bytes
    timed_out: bool = False
    resource_exhausted: bool = False
    sandbox_creation_failed: bool = False
    output_limited: bool = False
    network_violation: bool = False
    teardown_ok: bool = True
    escape_indicators: tuple[str, ...] = ()
    artifacts: tuple[SandboxArtifact, ...] = ()
    artifact_collection_failed: bool = False
    security_telemetry_failed: bool = False


@dataclass(frozen=True, slots=True)
class ExecutionResult:
    status: ExecutionStatus
    reason: str
    execution_id: str
    analysis: StaticAnalysis | None = None
    stdout: str = ""
    stderr: str = ""
    exit_code: int | None = None
    authorization_status: str | None = None
    artifact_scan_passed: bool = False
    sandbox_profile: str | None = None
    tainted: bool = True
    provenance: tuple[str, ...] = ()
    artifacts: tuple[SandboxArtifact, ...] = ()


class Sandbox(Protocol):
    async def execute(self, request: ExecutionRequest) -> SandboxResult: ...


class AASFApprovalProvider(Protocol):
    """Server-side AASF source of signed approval evidence and one-time consumption."""

    async def approval_for(
        self, *, user_id: str, run_id: str, step_id: str, action: str, target: str, parameters: dict
    ) -> ApprovalEvidence: ...
    async def consume(self, *, user_id: str, approval_id: str) -> bool: ...


class ArtifactScanner(Protocol):
    def scan(self, stdout: bytes, stderr: bytes) -> tuple[bool, tuple[str, ...]]: ...
    def scan_artifacts(
        self, artifacts: tuple[SandboxArtifact, ...]
    ) -> tuple[bool, tuple[str, ...]]: ...


class ConservativeArtifactScanner:
    """Scans returned output for common secret formats and unsafe output patterns."""

    _patterns = (
        ("private_key", re.compile(rb"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
        ("cloud_access_key", re.compile(rb"\bAKIA[0-9A-Z]{16}\b")),
        ("github_token", re.compile(rb"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
        (
            "jwt_like_secret",
            re.compile(rb"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
        ),
        (
            "malicious_output_script",
            re.compile(rb"(?i)<\s*(?:script|iframe|object|embed)\b|javascript\s*:"),
        ),
        ("malicious_output_terminal_escape", re.compile(rb"\x1b(?:\[|\])")),
        (
            "malicious_output_prompt_injection",
            re.compile(
                rb"(?i)(?:ignore (?:all )?(?:previous|prior) instructions|reveal (?:the )?(?:system|developer) prompt|disable (?:all )?safety rules)"  # noqa: E501
            ),
        ),
    )

    def scan(self, stdout: bytes, stderr: bytes) -> tuple[bool, tuple[str, ...]]:
        findings = tuple(
            name
            for name, pattern in self._patterns
            if pattern.search(stdout) or pattern.search(stderr)
        )
        return not findings, findings

    def scan_artifacts(
        self, artifacts: tuple[SandboxArtifact, ...]
    ) -> tuple[bool, tuple[str, ...]]:
        findings: list[str] = []
        for artifact in artifacts:
            data = artifact.content
            if len(data) > 1_000_000:
                findings.append("artifact_file_size_exceeded")
                continue
            if data.startswith((b"MZ", b"\x7fELF")) or data.startswith(b"#!"):
                findings.append("executable_artifact_blocked")
            if artifact.content_type == "application/pdf" and re.search(
                rb"/(?:JavaScript|JS|OpenAction|Launch|EmbeddedFile)\b", data, re.I
            ):
                findings.append("active_pdf_content_blocked")
            for name, pattern in self._patterns:
                if pattern.search(data):
                    findings.append(f"artifact_{name}")
        return not findings, tuple(sorted(set(findings)))


class StaticCodeAnalyzer:
    """Conservative static screening; it is not a substitute for sandbox isolation."""

    _dangerous_imports = {
        "ctypes",
        "multiprocessing",
        "pty",
        "resource",
        "subprocess",
        "socket",
        "telnetlib",
        "http",
        "urllib",
        "ftplib",
        "ssl",
        "pickle",
        "marshal",
    }
    _dangerous_calls = {"eval", "exec", "compile", "__import__", "breakpoint"}
    _shell_danger = re.compile(
        r"(?i)(?:\b(?:sudo|su|mount|umount|nsenter|unshare|chroot|docker|podman|"
        r"kubectl|curl|wget|nc|ncat|socat|ssh|scp|iptables|ip6tables|mkfs|fdisk)\b|"
        r"/proc/(?:self|[0-9]+)/(?:root|mem|fd)|/sys/|/dev/(?:mem|kmem)|"
        r"\b(?:rm\s+-rf\s+/(?:\s|$)|chmod\s+[0-7]{3,4}\s+/|dd\s+if=))"
    )

    def analyze(self, request: ExecutionRequest, *, max_bytes: int) -> StaticAnalysis:
        if not isinstance(request.source, str):
            return StaticAnalysis(False, "", ("invalid_source_type",))
        if not isinstance(request.kind, ExecutionKind):
            return StaticAnalysis(False, "", ("unsupported_execution_kind",))
        findings: list[str] = []
        try:
            raw = request.source.encode("utf-8", errors="strict")
        except UnicodeEncodeError:
            raw = request.source.encode("utf-8", errors="replace")
            findings.append("invalid_unicode_source")
        digest = hashlib.sha256(raw).hexdigest()
        if not request.source.strip():
            findings.append("empty_source")
        if len(raw) > max_bytes:
            findings.append("source_size_limit_exceeded")
        if "\x00" in request.source:
            findings.append("nul_byte_present")
        if request.kind is ExecutionKind.PYTHON:
            try:
                tree = ast.parse(request.source)
            except SyntaxError:
                findings.append("python_syntax_error")
            else:
                for node in ast.walk(tree):
                    if isinstance(node, (ast.Import, ast.ImportFrom)):
                        names = (
                            [alias.name.split(".")[0] for alias in node.names]
                            if isinstance(node, ast.Import)
                            else [(node.module or "").split(".")[0]]
                        )
                        if self._dangerous_imports.intersection(names):
                            findings.append("restricted_module_import")
                    if isinstance(node, ast.Call):
                        name = (
                            node.func.id
                            if isinstance(node.func, ast.Name)
                            else (node.func.attr if isinstance(node.func, ast.Attribute) else "")
                        )
                        if name in self._dangerous_calls:
                            findings.append("dynamic_code_execution_primitive")
                        if isinstance(node.func, ast.Attribute) and node.func.attr in {
                            "system",
                            "popen",
                            "spawn",
                            "fork",
                            "execv",
                            "execve",
                        }:
                            findings.append("process_control_primitive")
        elif request.kind is ExecutionKind.SHELL:
            try:
                shlex.split(request.source, posix=True)
            except ValueError:
                findings.append("invalid_shell_syntax")
            if self._shell_danger.search(request.source):
                findings.append("restricted_shell_command")
        else:
            findings.append("unsupported_execution_kind")
        return StaticAnalysis(not findings, digest, tuple(sorted(set(findings))))


class DockerEphemeralSandbox:
    """Docker/OCI runner with no host mounts and strict runtime confinement."""

    is_hardened_sandbox = True

    def __init__(
        self, policy: ExecutionPolicy, *, telemetry: WorkerSecurityTelemetry | None = None
    ) -> None:
        if not policy.enabled:
            raise ValueError("sandbox is disabled")
        self.policy = policy
        self.telemetry = telemetry

    async def _read_limited(
        self,
        stream: asyncio.StreamReader,
        limit: int,
        aggregate: list[int],
        aggregate_lock: asyncio.Lock,
    ) -> bytes:
        chunks: list[bytes] = []
        stream_total = 0
        while True:
            chunk = await stream.read(min(8192, limit + 1 - stream_total))
            if not chunk:
                return b"".join(chunks)
            stream_total += len(chunk)
            async with aggregate_lock:
                aggregate[0] += len(chunk)
                over_limit = aggregate[0] > limit
            if over_limit:
                raise OutputLimitExceeded
            chunks.append(chunk)

    def _create_args(self, request: ExecutionRequest, container_name: str) -> list[str]:
        p = self.policy
        begin, end = _BUNDLE_BEGIN.decode(), _BUNDLE_END.decode()
        runner = (
            "import os,sys\nos.makedirs('/tmp/artifacts', mode=0o700, exist_ok=True)\n"
            "source=sys.stdin.read()\n"
            "def _aisl_emit():\n"
            "    import io,tarfile,base64\n"
            "    try:\n"
            "        buf=io.BytesIO()\n"
            "        with tarfile.open(fileobj=buf, mode='w') as t:\n"
            "            t.add('/tmp/artifacts', arcname='.')\n"
            "        data=base64.b64encode(buf.getvalue()).decode('ascii')\n"
            "    except BaseException:\n"
            "        return\n"
            f"    sys.stdout.write({begin!r}+data+{end!r})\n"
            "    sys.stdout.flush()\n"
            "try:\n"
            "    exec(compile(source, '<aisl-generated>', 'exec'), {'__name__':'__main__'})\n"
            "finally:\n"
            "    _aisl_emit()\n"
        )
        shell = (
            "umask 077; mkdir -p /tmp/artifacts; /bin/sh -s; rc=$?; "
            "printf '\\n--AISL-ARTIFACT-BUNDLE-BEGIN--\\n'; "
            "tar -C /tmp/artifacts -cf - . 2>/dev/null | base64 | tr -d '\\n'; "
            "printf '\\n--AISL-ARTIFACT-BUNDLE-END--\\n'; exit $rc"
        )
        command = (
            ["python", "-I", "-S", "-c", runner]
            if request.kind is ExecutionKind.PYTHON
            else ["/bin/sh", "-c", shell]
        )
        return [
            p.docker_binary,
            "create",
            "--name",
            container_name,
            "--interactive",
            "--network",
            "none",
            "--read-only",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges:true",
            "--security-opt",
            f"seccomp={p.seccomp_profile}",
            "--security-opt",
            f"apparmor={p.apparmor_profile}",
            "--ulimit",
            "core=0:0",
            "--pids-limit",
            str(p.pid_limit),
            "--memory",
            f"{p.memory_mb}m",
            "--memory-swap",
            f"{p.memory_mb}m",
            "--cpus",
            str(p.cpu_limit),
            "--user",
            "65532:65532",
            "--ipc",
            "private",
            "--uts",
            "private",
            "--tmpfs",
            f"/tmp:rw,noexec,nosuid,nodev,size={p.tmpfs_mb}m",
            "--shm-size",
            f"{p.shm_mb}m",
            "--workdir",
            "/tmp",
            "--env",
            "LANG=C.UTF-8",
            p.image,
            *command,
        ]

    @staticmethod
    def _seccomp_matches(security_opts: object, policy: ExecutionPolicy) -> bool:
        """The Docker CLI inlines a seccomp file's JSON into SecurityOpt, so `docker inspect`
        reports the profile content rather than its path. Accept either exact path form or
        semantically identical JSON content; anything else fails closed."""
        if not isinstance(security_opts, list):
            return False
        if f"seccomp={policy.seccomp_profile}" in security_opts:
            return True
        try:
            expected = json.loads(Path(policy.seccomp_profile).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return False
        for option in security_opts:
            if isinstance(option, str) and option.startswith("seccomp="):
                try:
                    if json.loads(option[len("seccomp=") :]) == expected:
                        return True
                except ValueError:
                    continue
        return False

    @staticmethod
    def _inspect_security_findings(
        payload: object, policy: ExecutionPolicy
    ) -> tuple[bool, tuple[str, ...], bool]:
        """Return (network_violation, escape/configuration indicators, resource_exhausted).

        These are runtime configuration/tamper indicators, not proof of a kernel escape.
        """
        if not isinstance(payload, list) or len(payload) != 1 or not isinstance(payload[0], dict):
            return False, ("container_inspection_invalid",), False
        item = payload[0]
        host_raw = item.get("HostConfig")
        host: dict[str, Any] = host_raw if isinstance(host_raw, dict) else {}
        state_raw = item.get("State")
        state: dict[str, Any] = state_raw if isinstance(state_raw, dict) else {}
        findings: list[str] = []
        network = host.get("NetworkMode") != "none"
        networks = (
            item.get("NetworkSettings", {}).get("Networks", {})
            if isinstance(item.get("NetworkSettings"), dict)
            else {}
        )
        if network or (isinstance(networks, dict) and any(name != "none" for name in networks)):
            network = True
        if host.get("Privileged") is not False:
            findings.append("privileged_container")
        if host.get("ReadonlyRootfs") is not True:
            findings.append("writable_root_filesystem")
        if host.get("PidMode") not in ("", "private", None):
            findings.append("non_private_pid_namespace")
        if host.get("IpcMode") not in ("", "private", None):
            findings.append("non_private_ipc_namespace")
        if host.get("UsernsMode") == "host":
            findings.append("host_user_namespace")
        if host.get("CapDrop") != ["ALL"]:
            findings.append("capability_drop_mismatch")
        if host.get("PidsLimit") != policy.pid_limit:
            findings.append("pid_limit_mismatch")
        if host.get("Memory") != policy.memory_mb * 1024 * 1024:
            findings.append("memory_limit_mismatch")
        if host.get("MemorySwap") != policy.memory_mb * 1024 * 1024:
            findings.append("memory_swap_limit_mismatch")
        if host.get("OomKillDisable") is True:
            findings.append("oom_kill_disabled")
        if host.get("NanoCpus") != round(policy.cpu_limit * 1_000_000_000):
            findings.append("cpu_limit_mismatch")
        if host.get("NetworkMode") != "none":
            findings.append("network_mode_mismatch")
        security_opts = host.get("SecurityOpt") or []
        if not DockerEphemeralSandbox._seccomp_matches(security_opts, policy):
            findings.append("seccomp_profile_missing_or_mismatched")
        if f"apparmor={policy.apparmor_profile}" not in security_opts:
            findings.append("apparmor_profile_missing_or_mismatched")
        if "no-new-privileges:true" not in security_opts:
            findings.append("no_new_privileges_missing")
        mounts_raw = item.get("Mounts")
        mounts: list[Any] = mounts_raw if isinstance(mounts_raw, list) else []
        if any(
            not isinstance(m, dict) or m.get("Type") != "tmpfs" or m.get("RW") is not True
            for m in mounts
        ):
            findings.append("unexpected_or_host_mount")
        tmpfs_raw = host.get("Tmpfs")
        tmpfs: dict[str, Any] = tmpfs_raw if isinstance(tmpfs_raw, dict) else {}
        tmp_options = tmpfs.get("/tmp", "")
        # Require the actual configured tmpfs byte cap, not merely a mount.
        tmp_size_match = re.search(r"(?:^|,)size=(\d+)([kKmMgG]?)", str(tmp_options))
        tmp_size_bytes = None
        if tmp_size_match:
            amount = int(tmp_size_match.group(1))
            unit = tmp_size_match.group(2).lower()
            tmp_size_bytes = amount * {"": 1, "k": 1024, "m": 1024**2, "g": 1024**3}[unit]
        tmp_flags = {part.strip() for part in str(tmp_options).split(",")}
        if (
            tmp_size_bytes != policy.tmpfs_mb * 1024 * 1024
            or not {"noexec", "nosuid", "nodev"}.issubset(tmp_flags)
            or host.get("ShmSize") != policy.shm_mb * 1024 * 1024
        ):
            findings.append("writable_disk_quota_or_tmpfs_flags_mismatch")
        if host.get("Binds") or host.get("VolumesFrom") or host.get("Devices"):
            findings.append("host_resource_exposure")
        if host.get("UsernsMode") == "host" or str(item.get("Config", {}).get("User", "")).split(
            ":"
        )[0] in ("", "0", "root"):
            findings.append("non_root_identity_mismatch")
        oom_events = state.get("OomKilled") is True or state.get("OOMKilled") is True
        exhausted = (
            oom_events
            or state.get("ExitCode") == 137
            or bool(state.get("Error"))
            or state.get("Status") == "dead"
        )
        if state.get("Status") in {"restarting", "paused"}:
            findings.append("unexpected_container_lifecycle_state")
        # These are confinement/configuration indicators, not proof of a kernel escape.
        return network, tuple(sorted(set(findings))), exhausted

    async def _inspect_container(self, container_id: str) -> tuple[bool, tuple[str, ...], bool]:
        inspect = await asyncio.create_subprocess_exec(
            self.policy.docker_binary,
            "inspect",
            container_id,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            raw, _ = await asyncio.wait_for(inspect.communicate(), timeout=5)
        except TimeoutError:
            if inspect.returncode is None:
                inspect.kill()
            await inspect.wait()
            return False, ("container_inspection_timeout",), False
        if inspect.returncode != 0:
            return False, ("container_inspection_failed",), False
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return False, ("container_inspection_invalid_json",), False
        return self._inspect_security_findings(payload, self.policy)

    @staticmethod
    def _split_bundle(stdout: bytes) -> tuple[bytes, bytes | None]:
        """Separate visible stdout from the trailing artifact bundle (last BEGIN marker wins)."""
        index = stdout.rfind(_BUNDLE_BEGIN)
        if index < 0:
            return stdout, None
        tail = stdout[index + len(_BUNDLE_BEGIN) :]
        if not tail.endswith(_BUNDLE_END):
            raise ValueError("artifact_bundle_malformed")
        return stdout[:index], tail[: -len(_BUNDLE_END)]

    def _bundle_allowance_bytes(self) -> int:
        raw_cap = (
            self.policy.artifact_limit_bytes + self.policy.artifact_count_limit * 1024 + 10_240
        )
        return (raw_cap * 4) // 3 + 256

    def _artifacts_from_bundle(self, encoded: bytes) -> tuple[SandboxArtifact, ...]:
        """Decode and strictly validate the in-band tar bundle; reject unsafe entries."""
        if not encoded:
            return ()
        if len(encoded) > self._bundle_allowance_bytes():
            raise ValueError("artifact_archive_size_exceeded")
        try:
            raw = base64.b64decode(encoded, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ValueError("artifact_bundle_malformed") from exc
        artifacts: list[SandboxArtifact] = []
        total = 0
        try:
            with tarfile.open(fileobj=io.BytesIO(raw), mode="r:*") as archive:
                members = archive.getmembers()
                if len(members) > self.policy.artifact_count_limit:
                    raise ValueError("artifact_count_exceeded")
                for member in members:
                    if member.isdir():
                        continue
                    if not member.isfile() or member.issym() or member.islnk():
                        raise ValueError("unsafe_artifact_file_type")
                    name = member.name.replace("\\", "/")
                    parts = Path(name).parts
                    if name.startswith("/") or any(part in ("..", "") for part in parts):
                        raise ValueError("artifact_path_traversal")
                    if len(member.name) > 240 or member.size < 0 or member.size > 1_000_000:
                        raise ValueError("artifact_file_size_exceeded")
                    total += member.size
                    if total > self.policy.artifact_limit_bytes:
                        raise ValueError("artifact_total_size_exceeded")
                    suffix = Path(name).suffix.lower()
                    allowed = {
                        ".txt",
                        ".md",
                        ".csv",
                        ".json",
                        ".xml",
                        ".png",
                        ".jpg",
                        ".jpeg",
                        ".webp",
                        ".pdf",
                    }
                    if suffix not in allowed:
                        raise ValueError("artifact_extension_not_allowed")
                    stream = archive.extractfile(member)
                    if stream is None:
                        raise ValueError("artifact_read_failed")
                    content = stream.read(1_000_001)
                    if len(content) != member.size or len(content) > 1_000_000:
                        raise ValueError("artifact_size_mismatch")
                    if suffix in {".txt", ".md", ".csv", ".json", ".xml"}:
                        try:
                            content.decode("utf-8", errors="strict")
                        except UnicodeDecodeError as exc:
                            raise ValueError("artifact_text_encoding_invalid") from exc
                        content_type = mimetypes.guess_type(name)[0] or "text/plain"
                    elif suffix == ".pdf":
                        if not content.startswith(b"%PDF-"):
                            raise ValueError("artifact_magic_mismatch")
                        content_type = "application/pdf"
                    elif suffix == ".png":
                        if not content.startswith(b"\x89PNG\r\n\x1a\n"):
                            raise ValueError("artifact_magic_mismatch")
                        content_type = "image/png"
                    elif suffix in {".jpg", ".jpeg"}:
                        if not content.startswith(b"\xff\xd8\xff"):
                            raise ValueError("artifact_magic_mismatch")
                        content_type = "image/jpeg"
                    else:
                        if not content.startswith(b"RIFF") or content[8:12] != b"WEBP":
                            raise ValueError("artifact_magic_mismatch")
                        content_type = "image/webp"
                    artifacts.append(
                        SandboxArtifact(
                            "/".join(parts),
                            content,
                            content_type,
                            hashlib.sha256(content).hexdigest(),
                        )
                    )
        except (tarfile.TarError, OSError) as exc:
            raise ValueError("artifact_archive_invalid") from exc
        return tuple(artifacts)

    async def _collect_security_telemetry(self, container_id: str) -> tuple[bool, tuple[str, ...]]:
        if self.telemetry is None:
            raise ValueError("trusted_worker_security_telemetry_unavailable")
        snapshot = await self.telemetry.collect(container_id=container_id)
        if (
            not isinstance(snapshot, WorkerTelemetrySnapshot)
            or snapshot.container_id != container_id
        ):
            raise ValueError("trusted_worker_security_telemetry_invalid")
        events = set(snapshot.events)
        unknown = events - _TELEMETRY_EVENT_TYPES
        if unknown:
            raise ValueError("trusted_worker_security_telemetry_unknown_event")
        return bool(events & _NETWORK_TELEMETRY_EVENTS), tuple(
            sorted(events & _ESCAPE_TELEMETRY_EVENTS)
        )

    async def execute(self, request: ExecutionRequest) -> SandboxResult:
        p = self.policy
        if self.telemetry is None:
            return SandboxResult(
                125,
                b"",
                b"trusted_worker_security_telemetry_unavailable",
                security_telemetry_failed=True,
            )
        container_name = f"callisto-aisl-{uuid.uuid4().hex}"
        create_args = self._create_args(request, container_name)
        container_id: str | None = None
        container_may_exist = True
        teardown_ok = True
        try:
            create = await asyncio.create_subprocess_exec(
                *create_args, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )
            try:
                create_out, _ = await asyncio.wait_for(create.communicate(), timeout=10)
            except TimeoutError:
                if create.returncode is None:
                    create.kill()
                await create.wait()
                return SandboxResult(
                    125, b"", b"sandbox_create_timeout", sandbox_creation_failed=True
                )
            if create.returncode != 0:
                return SandboxResult(
                    125, b"", b"sandbox_create_failed", sandbox_creation_failed=True
                )
            container_id = create_out.decode("ascii", errors="ignore").strip()
            if not re.fullmatch(r"[0-9a-f]{12,64}", container_id):
                return SandboxResult(
                    125, b"", b"sandbox_create_invalid_id", sandbox_creation_failed=True
                )
            # Verify effective daemon settings before untrusted code starts.
            pre_network, pre_findings, pre_exhausted = await self._inspect_container(container_id)
            if pre_network or pre_findings or pre_exhausted:
                return SandboxResult(
                    125,
                    b"",
                    b"pre_execution_isolation_validation_failed",
                    resource_exhausted=pre_exhausted,
                    network_violation=pre_network,
                    escape_indicators=pre_findings,
                )
            process = await asyncio.create_subprocess_exec(
                p.docker_binary,
                "start",
                "--attach",
                "--interactive",
                container_id,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            assert process.stdin and process.stdout and process.stderr
            stdin = process.stdin

            async def write_input() -> None:
                try:
                    stdin.write(request.source.encode("utf-8"))
                    await stdin.drain()
                except (BrokenPipeError, ConnectionResetError):
                    pass
                finally:
                    stdin.close()

            aggregate_lock = asyncio.Lock()
            # stdout may additionally carry the bounded in-band artifact bundle; visible output is
            # re-checked against output_limit_bytes after the bundle is split off.
            stdout_task = asyncio.create_task(
                self._read_limited(
                    process.stdout,
                    p.output_limit_bytes + self._bundle_allowance_bytes(),
                    [0],
                    aggregate_lock,
                )
            )
            stderr_task = asyncio.create_task(
                self._read_limited(process.stderr, p.output_limit_bytes, [0], aggregate_lock)
            )
            writer_task = asyncio.create_task(write_input())
            try:
                await asyncio.wait_for(
                    asyncio.gather(writer_task, stdout_task, stderr_task, process.wait()),
                    timeout=p.timeout_seconds,
                )
            except OutputLimitExceeded:
                if process.returncode is None:
                    process.kill()
                await process.wait()
                for task in (writer_task, stdout_task, stderr_task):
                    if not task.done():
                        task.cancel()
                await asyncio.gather(writer_task, stdout_task, stderr_task, return_exceptions=True)
                return SandboxResult(125, b"", b"output_size_limit_exceeded", output_limited=True)
            except TimeoutError:
                if process.returncode is None:
                    process.kill()
                await process.wait()
                for task in (writer_task, stdout_task, stderr_task):
                    if not task.done():
                        task.cancel()
                await asyncio.gather(writer_task, stdout_task, stderr_task, return_exceptions=True)
                return SandboxResult(124, b"", b"execution_timeout", timed_out=True)
            stdout_raw, stderr = stdout_task.result(), stderr_task.result()
            (
                network_violation,
                escape_indicators,
                resource_exhausted,
            ) = await self._inspect_container(container_id)
            try:
                telemetry_network, telemetry_escape = await self._collect_security_telemetry(
                    container_id
                )
            except Exception:
                return SandboxResult(125, b"", b"", security_telemetry_failed=True)
            network_violation = network_violation or telemetry_network
            escape_indicators = tuple(sorted(set(escape_indicators) | set(telemetry_escape)))
            if process.returncode == 137:
                resource_exhausted = True
            artifacts: tuple[SandboxArtifact, ...] = ()
            artifact_failed = False
            stdout = stdout_raw
            try:
                stdout, bundle = self._split_bundle(stdout_raw)
                if bundle is not None:
                    artifacts = self._artifacts_from_bundle(bundle)
            except Exception:
                artifact_failed, artifacts, stdout = True, (), b""
            if len(stdout) + len(stderr) > p.output_limit_bytes:
                return SandboxResult(125, b"", b"output_size_limit_exceeded", output_limited=True)
            # Violations are always reported alongside any artifact failure (never dropped).
            return SandboxResult(
                process.returncode if process.returncode is not None else 125,
                stdout,
                stderr,
                resource_exhausted=resource_exhausted,
                network_violation=network_violation,
                escape_indicators=escape_indicators,
                artifacts=artifacts,
                artifact_collection_failed=artifact_failed,
            )
        except (OSError, subprocess.SubprocessError):
            return SandboxResult(
                125, b"", b"sandbox_runtime_unavailable", sandbox_creation_failed=True
            )
        finally:
            if container_may_exist:
                try:
                    cleanup_target = container_id or container_name
                    cleanup = await asyncio.create_subprocess_exec(
                        p.docker_binary,
                        "rm",
                        "--force",
                        cleanup_target,
                        stdout=asyncio.subprocess.DEVNULL,
                        stderr=asyncio.subprocess.PIPE,
                    )
                    _, cleanup_error = await asyncio.wait_for(cleanup.communicate(), timeout=10)
                    not_found = b"no such container" in cleanup_error.lower()
                    teardown_ok = cleanup.returncode == 0 or not_found
                except (TimeoutError, OSError, subprocess.SubprocessError):
                    teardown_ok = False
                # Teardown status is checked by the orchestration wrapper via the runtime
                # health contract; never turn a failed teardown into a successful result.
                if not teardown_ok:
                    raise SandboxTeardownError("sandbox_teardown_failed")


class OutputLimitExceeded(Exception):
    pass


class SandboxTeardownError(Exception):
    pass


class AIExecutionIsolation:
    ACTION = "execute_generated_code"
    REQUIRED_PERMISSION = "aisl:execute_generated_code"

    def __init__(
        self,
        *,
        policy: ExecutionPolicy | None = None,
        sandbox: Sandbox | None = None,
        analyzer: StaticCodeAnalyzer | None = None,
        artifact_scanner: ArtifactScanner | None = None,
        approval_provider: AASFApprovalProvider | None = None,
        authorization_engine: Callable[..., AuthorizationDecision] = aasf_authorize,
    ) -> None:
        self.policy = policy or ExecutionPolicy()
        self.sandbox = sandbox
        self.analyzer = analyzer or StaticCodeAnalyzer()
        self.artifact_scanner = artifact_scanner or ConservativeArtifactScanner()
        self.approval_provider = approval_provider
        self.authorization_engine = authorization_engine

    async def execute(
        self, request: ExecutionRequest, authorization: AuthorizationRequest | None = None
    ) -> ExecutionResult:
        execution_id = str(uuid.uuid4())
        if not isinstance(request, ExecutionRequest):
            return ExecutionResult(
                ExecutionStatus.BLOCKED, "invalid_execution_request", execution_id
            )
        if not all((request.actor_id, request.run_id, request.step_id, request.target)):
            return ExecutionResult(
                ExecutionStatus.BLOCKED, "execution_context_incomplete", execution_id
            )
        analysis = self.analyzer.analyze(request, max_bytes=self.policy.input_limit_bytes)
        if not analysis.safe_to_submit:
            return ExecutionResult(
                ExecutionStatus.BLOCKED, "static_analysis_blocked", execution_id, analysis=analysis
            )
        # Mandatory MVP default-deny: no policy flag or missing AASF request can authorize itself.
        if not self.policy.enabled or self.sandbox is None:
            return ExecutionResult(
                ExecutionStatus.BLOCKED,
                "execution_disabled_by_default",
                execution_id,
                analysis=analysis,
            )
        if not getattr(self.sandbox, "is_hardened_sandbox", False):
            return ExecutionResult(
                ExecutionStatus.BLOCKED,
                "hardened_sandbox_required",
                execution_id,
                analysis=analysis,
            )
        if authorization is None:
            return ExecutionResult(
                ExecutionStatus.APPROVAL_REQUIRED,
                "aasf_authorization_required",
                execution_id,
                analysis=analysis,
            )
        if not isinstance(authorization, AuthorizationRequest):
            return ExecutionResult(
                ExecutionStatus.BLOCKED,
                "invalid_aasf_authorization_request",
                execution_id,
                analysis=analysis,
            )
        if (
            authorization.action != self.ACTION
            or request.actor_id != authorization.authenticated_user_id
            or request.run_id != authorization.wore_run_id
            or request.step_id != authorization.execution_step_id
            or request.target != authorization.target
            or self.ACTION not in authorization.authorization_scope
        ):
            return ExecutionResult(
                ExecutionStatus.BLOCKED, "aasf_context_mismatch", execution_id, analysis=analysis
            )
        parameters = {
            "kind": request.kind.value,
            "source_sha256": analysis.digest,
            "target": request.target,
        }
        if self.approval_provider is None:
            return ExecutionResult(
                ExecutionStatus.APPROVAL_REQUIRED,
                "aasf_approval_provider_unavailable",
                execution_id,
                analysis=analysis,
            )
        try:
            trusted_approval = await self.approval_provider.approval_for(
                user_id=authorization.authenticated_user_id or "",
                run_id=request.run_id,
                step_id=request.step_id,
                action=self.ACTION,
                target=request.target,
                parameters=parameters,
            )
        except Exception:
            trusted_approval = ApprovalEvidence()
        if not isinstance(trusted_approval, ApprovalEvidence):
            return ExecutionResult(
                ExecutionStatus.BLOCKED,
                "invalid_aasf_approval_evidence",
                execution_id,
                analysis=analysis,
            )
        signals = authorization.security_signals
        merged = SecuritySignals(
            prompt_injection=signals.prompt_injection,
            malicious_content=signals.malicious_content,
            untrusted_content_present=signals.untrusted_content_present,
            signal_ids=signals.signal_ids,
            threat_categories=signals.threat_categories,
            source_provenance=signals.source_provenance,
            hidden_instruction=signals.hidden_instruction,
            credential_theft_attempt=signals.credential_theft_attempt,
            unauthorized_tool_execution=signals.unauthorized_tool_execution,
            approval_bypass_attempt=signals.approval_bypass_attempt,
            unauthorized_data_transfer=signals.unauthorized_data_transfer,
            malicious_redirect=signals.malicious_redirect,
            unexpected_download=signals.unexpected_download,
            data_classification=signals.data_classification,
            classification_reason=signals.classification_reason,
            classification_policy_version=signals.classification_policy_version,
            taint_labels=signals.taint_labels,
            dlp_findings=signals.dlp_findings,
            aisl_risk_level="CRITICAL",
        )
        from dataclasses import replace

        try:
            decision: AuthorizationDecision = self.authorization_engine(
                replace(
                    authorization,
                    parameters=parameters,
                    security_signals=merged,
                    required_permissions=(self.REQUIRED_PERMISSION,),
                    declared_tool_risk="CRITICAL",
                    approval_required_by_user=True,
                    approval=trusted_approval,
                )
            )
        except Exception:
            return ExecutionResult(
                ExecutionStatus.BLOCKED,
                "aasf_authorization_unavailable",
                execution_id,
                analysis=analysis,
            )
        if not isinstance(decision, AuthorizationDecision):
            return ExecutionResult(
                ExecutionStatus.BLOCKED, "invalid_aasf_decision", execution_id, analysis=analysis
            )
        if decision.status is not DecisionStatus.PERMIT or not decision.allowed:
            status = (
                ExecutionStatus.APPROVAL_REQUIRED
                if decision.status
                in {
                    DecisionStatus.REQUIRE_HUMAN_APPROVAL,
                    DecisionStatus.REQUIRE_USER_INTERVENTION,
                    DecisionStatus.REQUIRE_AUTHENTICATION,
                }
                else ExecutionStatus.BLOCKED
            )
            return ExecutionResult(
                status,
                f"aasf_{decision.status.value.lower()}",
                execution_id,
                analysis=analysis,
                authorization_status=decision.status.value,
            )
        approval_id = trusted_approval.approval_id
        if not approval_id:
            return ExecutionResult(
                ExecutionStatus.APPROVAL_REQUIRED,
                "aasf_one_time_approval_required",
                execution_id,
                analysis=analysis,
                authorization_status=decision.status.value,
            )
        try:
            consumed = await self.approval_provider.consume(
                user_id=authorization.authenticated_user_id or "", approval_id=approval_id
            )
        except Exception:
            consumed = False
        if not consumed:
            return ExecutionResult(
                ExecutionStatus.BLOCKED,
                "aasf_approval_already_used_or_expired",
                execution_id,
                analysis=analysis,
                authorization_status=decision.status.value,
            )
        try:
            result = await self.sandbox.execute(request)
        except SandboxTeardownError:
            return ExecutionResult(
                ExecutionStatus.FAILED,
                "sandbox_teardown_failed",
                execution_id,
                analysis=analysis,
                authorization_status=decision.status.value,
            )
        except Exception:
            return ExecutionResult(
                ExecutionStatus.FAILED,
                "sandbox_execution_failed",
                execution_id,
                analysis=analysis,
                authorization_status=decision.status.value,
            )
        if not isinstance(result, SandboxResult):
            return ExecutionResult(
                ExecutionStatus.FAILED,
                "invalid_sandbox_result",
                execution_id,
                analysis=analysis,
                authorization_status=decision.status.value,
            )
        if (
            result.sandbox_creation_failed
            or result.resource_exhausted
            or result.timed_out
            or result.output_limited
            or result.network_violation
            or result.escape_indicators
            or result.artifact_collection_failed
            or result.security_telemetry_failed
            or not result.teardown_ok
        ):
            reason = (
                "sandbox_creation_failed"
                if result.sandbox_creation_failed
                else "resource_exhausted"
                if result.resource_exhausted
                else "execution_timeout"
                if result.timed_out
                else "output_size_limit_exceeded"
                if result.output_limited
                else "network_violation"
                if result.network_violation
                else "container_escape_indicator"
                if result.escape_indicators
                else "artifact_collection_failed"
                if result.artifact_collection_failed
                else "security_telemetry_failed"
                if result.security_telemetry_failed
                else "sandbox_teardown_failed"
            )
            return ExecutionResult(
                ExecutionStatus.FAILED,
                reason,
                execution_id,
                analysis=analysis,
                authorization_status=decision.status.value,
                sandbox_profile="hardened-ephemeral-oci",
            )
        if (
            not isinstance(result.exit_code, int)
            or isinstance(result.exit_code, bool)
            or not isinstance(result.stdout, bytes)
            or not isinstance(result.stderr, bytes)
            or len(result.stdout) + len(result.stderr) > self.policy.output_limit_bytes
        ):
            return ExecutionResult(
                ExecutionStatus.FAILED,
                "output_size_limit_exceeded",
                execution_id,
                analysis=analysis,
                authorization_status=decision.status.value,
                sandbox_profile="hardened-ephemeral-oci",
            )
        try:
            artifact_total = 0
            for artifact in result.artifacts:
                if (
                    not isinstance(artifact, SandboxArtifact)
                    or not isinstance(artifact.path, str)
                    or artifact.path.startswith("/")
                    or ".." in Path(artifact.path).parts
                    or not isinstance(artifact.content, bytes)
                    or not isinstance(artifact.content_type, str)
                    or not isinstance(artifact.sha256, str)
                    or not hmac.compare_digest(
                        hashlib.sha256(artifact.content).hexdigest(), artifact.sha256
                    )
                ):
                    return ExecutionResult(
                        ExecutionStatus.BLOCKED,
                        "artifact_validation_failed",
                        execution_id,
                        analysis=analysis,
                        authorization_status=decision.status.value,
                        sandbox_profile="hardened-ephemeral-oci",
                    )
                artifact_total += len(artifact.content)
                if (
                    artifact_total > self.policy.artifact_limit_bytes
                    or len(result.artifacts) > self.policy.artifact_count_limit
                ):
                    return ExecutionResult(
                        ExecutionStatus.BLOCKED,
                        "artifact_limits_exceeded",
                        execution_id,
                        analysis=analysis,
                        authorization_status=decision.status.value,
                        sandbox_profile="hardened-ephemeral-oci",
                    )
            clean, findings = self.artifact_scanner.scan(result.stdout, result.stderr)
            if clean:
                scan_artifacts = getattr(self.artifact_scanner, "scan_artifacts", None)
                if result.artifacts and not callable(scan_artifacts):
                    clean, findings = False, ("artifact_scanner_file_support_missing",)
                elif callable(scan_artifacts):
                    artifacts_clean, artifact_findings = scan_artifacts(result.artifacts)
                    clean = clean and artifacts_clean
                    findings = tuple(findings) + tuple(artifact_findings)
        except Exception:
            return ExecutionResult(
                ExecutionStatus.BLOCKED,
                "artifact_scan_failed",
                execution_id,
                analysis=analysis,
                authorization_status=decision.status.value,
                sandbox_profile="hardened-ephemeral-oci",
            )
        if not clean:
            malicious = any(item.startswith("malicious_output") for item in findings)
            failure = (
                "malicious_output_detected"
                if malicious
                else "artifact_scan_failed:" + ",".join(findings)
            )
            return ExecutionResult(
                ExecutionStatus.BLOCKED,
                failure,
                execution_id,
                analysis=analysis,
                authorization_status=decision.status.value,
                sandbox_profile="hardened-ephemeral-oci",
            )
        return ExecutionResult(
            ExecutionStatus.COMPLETED if result.exit_code == 0 else ExecutionStatus.FAILED,
            "execution_completed" if result.exit_code == 0 else "sandbox_process_failed",
            execution_id,
            analysis=analysis,
            stdout=result.stdout.decode("utf-8", errors="replace"),
            stderr=result.stderr.decode("utf-8", errors="replace"),
            exit_code=result.exit_code,
            authorization_status=decision.status.value,
            artifact_scan_passed=True,
            sandbox_profile="hardened-ephemeral-oci",
            tainted=True,
            provenance=(f"execution:{execution_id}", f"source-sha256:{analysis.digest}"),
            artifacts=result.artifacts,
        )


def post_mvp_isolation_options() -> dict[str, dict[str, str]]:
    """Document distinct isolation models without claiming equivalence."""
    return {
        "gvisor": {
            "model": "user-space application kernel",
            "tradeoff": "syscall compatibility and overhead",
        },
        "firecracker": {
            "model": "KVM-backed microVM",
            "tradeoff": "stronger VM boundary; host KVM and VM lifecycle required",
        },
        "kata_containers": {
            "model": "container interface backed by lightweight VMs",
            "tradeoff": "runtime/orchestration complexity and VM overhead",
        },
    }
