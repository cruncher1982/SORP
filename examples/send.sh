#!/usr/bin/env bash
set -euo pipefail
echo "Build an envelope per SPEC.md and POST to /ingest"
echo "curl -sS -X POST http://localhost:8080/ingest -d @envelope.json -H 'content-type: application/json'"
