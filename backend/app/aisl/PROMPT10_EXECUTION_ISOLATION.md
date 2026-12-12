# AISL Prompt 10 — AI Execution Isolation

## Security decision

AI-generated code and commands are **disabled by default**. `ExecutionPolicy()` and
`execution_policy_from_env({})` both disable execution. Static analysis is screening only;
it is not treated as a sandbox and never grants permission. No `subprocess`, shell, Python,
or host-process fallback exists in the orchestration layer.

Execution can proceed only when all of these conditions hold:

1. An operator explicitly enables `AISL_EXECUTION_ENABLED=true`.
2. `AISL_EXECUTION_WORKER_ISOLATED=true` confirms this adapter is running on a dedicated,
   isolated sandbox worker, not the CALLISTO API/application host.
3. An immutable OCI image digest, an existing non-symlink seccomp profile, and a preloaded
   AppArmor profile are configured.
4. Static analysis has no blocking findings.
5. The caller provides a complete server-side AASF `AuthorizationRequest` for
   `execute_generated_code`, bound to the same user, WORE run, step and target. Its scope
   must include both `execute_generated_code` and `aisl:execute_generated_code`.
6. The injected existing AASF `DatabaseApprovalProvider` retrieves signed approval evidence
   for the exact source SHA-256, user, run, step, action and target. The caller-supplied
   `AuthorizationRequest.approval` is ignored; AISL uses only evidence fetched by this
   server-side provider. The existing AASF PDP returns `PERMIT` at CRITICAL risk.
7. The same AASF provider atomically consumes the one-time approval before provisioning.
   AISL contains no separate authorization or approval engine.
8. Execution is performed only by the configured hardened ephemeral OCI sandbox adapter.

## MVP container controls

The Docker OCI adapter creates a new named container per execution and removes it in a
`finally` path. It applies: `--network none`; read-only root filesystem; non-root UID/GID
65532; all Linux capabilities dropped; `no-new-privileges`; explicit seccomp profile;
preloaded AppArmor profile; CPU, memory/swap, PID, writable-storage and timeout limits; a bounded
stdin payload and a single aggregate stdout+stderr output budget; private IPC/UTS namespaces;
and a small `/tmp` tmpfs with `noexec,nosuid,nodev` plus a separately bounded `/dev/shm`.
The root filesystem is read-only and these bounded tmpfs mounts are the only writable
application storage. The adapter inspects the created container **before starting untrusted code**
and again after execution, checking network mode/endpoints, privilege, namespaces, capabilities,
mounts, user identity, exact seccomp/AppArmor options, tmpfs byte quota and flags, memory/swap,
CPU and PID limit drift. A container that fails preflight is never started. OOM/exit-137 and
runtime inspection failures are treated as fail-closed resource or isolation indicators. It does not mount host paths, pass secrets,
expose cloud metadata, or allow package installation. Python uses isolated/no-site mode;
shell execution uses only `/bin/sh -s` inside the same restricted container.

The seccomp profile in `backend/deploy/security/aisl-execution-seccomp.json` uses a
syscall allowlist and default-deny. The AppArmor profile in
`backend/deploy/security/callisto-aisl-exec.apparmor` must be loaded by the host operator.
The selected image must contain the requested runtime and be pinned by immutable digest.

**Important deployment boundary:** access to a Docker daemon is highly privileged. Do not
mount `/var/run/docker.sock` into the CALLISTO API service or run this adapter on the API
host. Run it only on a dedicated, disposable sandbox worker (prefer rootless Docker or a
separate VM/host) with strict worker isolation, no production credentials, no shared
application volumes, and tightly restricted worker ingress. The `worker_isolated` setting
is an explicit operator assertion, not remote attestation.

## Pipeline

`AI-generated source → static analysis → existing AASF PDP → ephemeral sandbox → output/artifact scan → result validation → forced teardown`

AASF is the only authorization decision point. Missing AASF, non-PERMIT decisions,
context mismatches, static-analysis findings, unavailable sandbox, timeout, output limit,
network/escape indicators, artifact-scan findings, and teardown failures all fail closed.

The `build_ai_execution_isolation()` composition-root builder in `app/aisl/runtime.py` loads
the fail-closed environment policy and can construct the existing AASF `DatabaseApprovalProvider`
from a request-scoped database session and `APPROVAL_SIGNING_KEY`, or accept an already-built
provider. The provider supplies signed approval evidence and atomic one-time consumption.
The runner creates a dedicated `/tmp/artifacts` directory inside the ephemeral container.
`docker cp` cannot read tmpfs (the only writable storage), so after user code ends the in-container
runner prints a base64 tar of that directory to stdout between fixed markers (in-band channel).
The host splits it off (last BEGIN marker wins), enforces a bounded size, then validates it: 4 MB
total by default, 1 MB per file, 16 files; rejects absolute/traversal paths, symlinks, hardlinks,
devices, unsupported extensions, invalid UTF-8 text, mismatched image/PDF magic bytes and
size/count overruns. User code can print the markers itself, but forged bundles pass through the
same validation and scanning as real ones, so the channel adds no privilege. Visible stdout+stderr
is still held to the output limit after the bundle is removed. The shell runner needs `tar`,
`base64` and `tr` in the image. Only validated file bytes and SHA-256 metadata are passed
upstream. The artifact scanner checks file contents for common secret formats, executable
payload signatures and active PDF features; scanner or transfer failure blocks the result.
Artifacts are returned only after scanning, and remain tainted with execution/source-digest
provenance. The caller must still treat them as untrusted; this is scanning, not a guarantee of
malware-free content or automatic public publication.

## Network-attempt and escape-indicator telemetry

`DockerEphemeralSandbox` requires a trusted `WorkerSecurityTelemetry` provider before it will
start a container. The production composition root creates `UnixSocketSecurityTelemetry` from
`AISL_EXECUTION_TELEMETRY_SOCKET` and the secret-manager supplied
`AISL_EXECUTION_TELEMETRY_HMAC_KEY` (minimum 32 bytes). The client binds each response to the
exact container ID, verifies HMAC-SHA256 over canonical JSON, enforces a 30-second freshness
window, bounds response size/event count, and rejects unknown event names. It consumes events
for denied network/DNS egress and raw-socket attempts, plus escape indicators including
unexpected mounts, namespace changes, privilege escalation, ptrace, host proc access,
runtime-socket access, device access and cgroup/kernel escape signals. Any missing, stale,
invalidly signed or malformed telemetry fails closed.

The Unix-socket sidecar is a trusted worker integration boundary, not an eBPF implementation
inside the API. The socket must be owned by the telemetry service and accessible only to the
sandbox worker identity; the HMAC key must be injected from a secret manager and rotated. The
dedicated worker operator must deploy a sidecar that obtains events from
host eBPF/cgroup instrumentation and the egress-deny proxy, indexes them by container ID, and
returns the documented signed response. Docker `--network none` remains the enforcement layer;
telemetry detects attempted egress and suspicious host/kernel events only when the worker agent
actually observes and reports them. Unit tests validate the authenticated protocol and event
handling, not the underlying eBPF sensors or real kernel escape detection. No claim of proven
container-escape resistance is made.

## Post-MVP evaluation (not enabled)

| Technology | Isolation model | Distinct trade-off |
|---|---|---|
| gVisor | User-space application kernel | Syscall compatibility and runtime overhead |
| Firecracker | KVM-backed microVM | Strong VM boundary; requires KVM and VM lifecycle management |
| Kata Containers | Container interface backed by lightweight VMs | Runtime/orchestration complexity and VM overhead |

They are not equivalent and this implementation does not claim any of them is deployed.
Future work should add per-task microVMs where the threat model justifies it, egress through
a dedicated allowlist proxy (never direct network), independent secret broker, artifact
quarantine/scanning, runtime telemetry, and worker destruction/re-imaging.

## Configuration

All settings are optional and execution remains off unless explicitly enabled. See the
new `AISL_EXECUTION_*` entries in `.env.example`. Enabling execution without the isolated
worker assertion, immutable image digest, seccomp profile, and AppArmor profile fails
configuration validation. Do not use mutable tags such as `latest`.

## Verification and unresolved external requirements

- 30 focused Prompt 10 tests pass, including default deny, AASF exact-source approval and
  one-time consumption, identity/run/step binding, CRITICAL-risk authorization, OCI confinement
  arguments, writable-storage quotas, aggregate output controls, runtime inspection checks for
  network/mount/privilege/namespace/capability/user/limit drift, static-analysis blocks,
  malicious/secret output detection, and sandbox creation/resource/timeout/network/escape/teardown
  failure paths.
- 25 Prompt 9 agent-security/model-abuse regression tests pass with Prompt 10 package/runtime changes.
- Python compilation and seccomp JSON parsing pass. Ruff is not installed in the environment.
- Docker is not installed in the environment, so no live container, seccomp, AppArmor, cgroup,
  worker-isolation, network-deny, storage-quota or teardown test was possible. Runtime inspection
  checks are unit-tested with representative Docker inspect payloads, not live daemon evidence.
  Network is denied by Docker network mode, AppArmor network denial and seccomp's default-deny
  syscall policy; this code detects effective network-configuration drift, not every attempted
  connection from inside the sandbox. Host/kernel escape detection cannot be proven by Docker
  inspect and is not claimed; inspect checks detect configuration and namespace/mount anomalies. The full backend pytest suite is still blocked
  at collection by the pre-existing `AISLChatGate.__init__()` / `sensitive_detector` mismatch
  in `tests/conftest.py`; the focused tests were run isolated from that unrelated import failure.
- Docker daemon, actual seccomp/AppArmor enforcement, rootless worker isolation, cgroup and
  tmpfs quota enforcement, real network-deny behavior, container escape resistance, and production
  teardown behavior require deployment-level tests on the dedicated worker. Runtime drift signals
  are not proof of kernel escape detection. No sandbox escape resistance is claimed based on unit tests.
- Production must inject the request-scoped existing AASF `DatabaseApprovalProvider`; its
  `approval_for()` and `consume()` operations require the existing AASF database/session and
  signing-key configuration. The focused tests use a provider contract double; live database
  approval signing/consumption still needs integration testing. This component calls the
  existing PDP and never creates a parallel approval system.
- Manual validation is deferred until **Prompt 14 implementation is complete** and the
  complete AISL architecture is assembled. Do not run this manual checklist earlier.

## Review fixes (post-delivery audit)

- Artifact collection no longer uses `docker cp` (unsupported for tmpfs, would have failed every run); in-band bundle described above. Artifact failures no longer hide network/escape/resource indicators in the same result.
- Docker inlines the seccomp file's JSON into `SecurityOpt`; preflight now compares the profile content (or exact path form) instead of only `seccomp=<path>`, which would have rejected every container. Any other profile still fails closed.
- Seccomp allowlist was missing process-start syscalls (`execve`, `clone`, `wait4`, `mkdir*`, etc.), so the container could not start. Added; `socket`, `connect`, `bind`, `ptrace`, `mount`, `setns`, `unshare`, `bpf`, `keyctl` remain denied.
- CPU quota comparison uses `round()` to avoid float truncation mismatches.

**Not live-tested:** none of the Docker, seccomp, AppArmor, telemetry sidecar or tar/base64 image behaviour was run against a real Docker daemon. The in-band format and inspection logic were unit-tested only. No sandbox-escape resistance is claimed.
