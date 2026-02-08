# SORP — Secure Orchestrated Request Protocol

SORP is a minimal, enforceable agent-to-agent security envelope designed for:
- mTLS transport identity
- message integrity (signature)
- anti-replay (jti/msg_id + TTL)
- policy hooks (intent + capability)
- gateway friendliness (NGFW/MCP inspection)

## Repo contents
- `SPEC.md` — protocol v0 specification
- `cmd/sorp-gateway` — reference gateway (HTTP) that verifies envelopes and enforces simple policy
- `internal/sorp` — envelope, signing, verification, replay cache
- `internal/policy` — pluggable allow/deny logic

## Quick start (local)
Generate keys:
```bash
openssl genpkey -algorithm ed25519 -out ed25519_sk.pem
openssl pkey -in ed25519_sk.pem -pubout -out ed25519_pk.pem
```

Run gateway:

```bash
go run ./cmd/sorp-gateway --listen :8080 --pubkey ed25519_pk.pem
```

Send an example request (build your own envelope):
See `SPEC.md` and `examples/send.sh`.
