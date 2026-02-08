# SORP v0 — Secure Orchestrated Request Protocol (Envelope)

## Goals
- Strong sender identity binding (mTLS identity should match `sender`)
- Message integrity (signature)
- Freshness + anti-replay (TTL + `msg_id`)
- Policy enforcement hooks for gateways (intent/capability/risk)
- Minimal complexity; JSON-based

## Envelope (JSON)
Top-level object:

- `v` (string): protocol version, e.g. "sorp/0"
- `msg_id` (string): UUIDv4 recommended
- `ts` (string): RFC3339 timestamp (UTC)
- `ttl_ms` (int): time-to-live in ms (recommend 5_000 to 30_000)
- `sender` (string): sender workload/agent identity (SPIFFE ID or stable service ID)
- `recipient` (string): intended receiver identity (audience restriction)
- `intent` (string): "ask" | "delegate" | "tool_call" | "tool_result" | "notify"
- `cap` (string): capability/scope label (e.g. "dns.read", "mcp.tool:whois")
- `risk` (string): "low" | "med" | "high"  (optional, default "low")
- `body` (object|string|null): payload (can be opaque)
- `body_hash` (string): base64url(SHA-256(canonical(body)))
- `sig` (object): signature container
  - `alg` (string): "EdDSA"
  - `kid` (string): key id (optional)
  - `value` (string): base64url(signature over canonical(header_fields + body_hash))

## Canonicalization
- Use JSON Canonicalization Scheme (JCS) for signing inputs.
- Signing input is the canonical JSON of an object containing all fields except `sig.value` (and excluding `sig` entirely), plus `body_hash`.

## Validation rules
Receiver MUST reject if:
- `now > ts + ttl_ms`
- `msg_id` seen before within TTL window (replay)
- `recipient` does not match receiver identity (or configured audience)
- signature invalid
- `cap` not allowed by local policy
- optional: `sender` does not match mTLS authenticated identity

## Gateway policy hooks
Gateways should log (structured):
- msg_id, sender, recipient, intent, cap, risk, decision, reason
