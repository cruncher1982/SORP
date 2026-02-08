# AGENTS.md

## Scope
This file defines mandatory agent workflow rules for this repository (`SPEC.md`, `cmd/sorp-gateway`, `internal/sorp`, `internal/policy`).
It applies to every task unless overridden by higher-priority system or developer instructions.

## Mandatory Workflow
1. Analyze protocol impact first.
2. Propose changes second.
3. Implement only after documenting protocol risks and assumptions.

The initial analysis pass is always required and must cover both:
- A2A protocol implications.
- MCP protocol implications.

## A2A Analysis Checklist
Evaluate and document impact on:
- Identity binding and sender/recipient trust boundaries.
- Message semantics and intent/capability constraints.
- Replay/freshness controls (`msg_id`, `ts`, `ttl_ms` behavior).
- Envelope integrity and signature verification assumptions.

## MCP Analysis Checklist
Evaluate and document impact on:
- Tool boundary and invocation surface.
- Policy and control points (allow/deny decisions, enforcement location).
- Data exposure paths and payload handling risks.
- Gateway/inspection behavior and observability implications.

## Response Requirements
For each task response, include:
- Explicit A2A findings.
- Explicit MCP findings.
- Affected files/components.
- Unresolved risks/assumptions.

## Exception Handling
If a task appears unrelated to A2A or MCP, still provide a brief determination:
- `A2A impact: not impacted` (with short rationale).
- `MCP impact: not impacted` (with short rationale).
