#!/usr/bin/env bash
set -euo pipefail

TARGET_URL="${1:-http://paypa1-secure-verify.xyz/login?id=8842}"

echo "[PhishGuard ML] Running classifier tests..."
python3 -m unittest discover -s tests -v

echo "[PhishGuard ML] Scanning URL: ${TARGET_URL}"
python3 -m engine.phishguard scan "$TARGET_URL"
