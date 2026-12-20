# AISL agent transport (mTLS): threat model (G6, D-148)

Transport: `backend/app/aisl/agent_transport.py`. stdlib asyncio TLS server + client, separate port, 4-byte
big-endian length + JSON frames (max 256 KiB, read timeout, max 64 connections). Identity comes only from the
TLS-verified certificate URI SAN (`spiffe://callisto/agent/<id>`), passed to `AgentMessageGuard.validate(
mtls_peer_agent_id=...)`. Disabled by default (`AISL_AGENT_TRANSPORT_ENABLED=false`).

| # | Threat | Attack | Mitigation | Residual |
|---|---|---|---|---|
| S1 | Spoofed agent | Client without / wrong-CA / expired cert | `CERT_REQUIRED` server context; handshake refused (tests) | CA compromise: rotate CA |
| S2 | Identity from message | Header/payload claims another agent | Identity only from cert SAN; unknown message keys rejected; sender must equal cert id | none |
| S3 | Cert without agent SAN | Valid CA cert, no URI SAN | Connection closed, no frame read | none |
| S4 | Rogue server | MITM presents other cert | Client: CA pinned, `check_hostname`, TLS 1.2+ | Wrong hostname config |
| T1 | Downgrade | TLS 1.0/1.1 client | `minimum_version=TLSv1_2` (test with permissive control server) | Cipher policy review open |
| T2 | Tampered message | Altered payload | HMAC signature in `AgentMessageGuard` | Secret leak |
| R1 | Repudiation | Denied sender | Signed message + cert identity; content-free logs with agent id | No persistent audit sink yet |
| I1 | Disclosure | Payload/cert/key in logs or errors | Logs: agent id + reason code only; errors are fixed codes | none known |
| D1 | Oversize frame | Huge length header | Length cap, close on violation | none |
| D2 | Slowloris / flood | Stalled or many connections | Read/handshake timeouts, max connections | No per-peer rate limit (open) |
| D3 | Replay | Same signed message again | Guard replay store (nonce) | In-memory only: not shared across workers (open, F-145) |
| E1 | Missing guard deps | Start without identities / AASF verifier | Startup refuses (fail closed, every env) | Real injection is a later integration |
| E2 | No handler | Valid message, nothing consumes it | Structured `no_handler` error, never success | Production handler open |
| E3 | Expired cert | Server/CA cert past notAfter | Startup refuses; warning when < warn days | Runtime expiry needs restart/rotation |
| X1 | Revoked cert | Compromised agent cert | Not covered | CRL/OCSP open |

## Operations
- One worker process per listener (port bind); replay state is per process.
- Certificate rotation: replace files, restart. CA rotation: trust both CAs during overlap, then drop the old.
- Real certs/CA are provisioned by the operator; nothing in the repo contains key material.

## Open items
Redis/shared replay (F-145) · real certificate provisioning · CA rotation procedure · CRL/OCSP revocation ·
TLS cipher policy review · per-peer rate limit · production handler and AASF verifier/identity injection.
