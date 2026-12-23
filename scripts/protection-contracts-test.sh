#!/usr/bin/env bash
# Fixture-only exact-image investigation. Existing Compose tests remain intact.
set -euo pipefail
cd "$(dirname "$0")/.."
: "${RUNNER_TEMP:?native runner scratch is required}"
: "${NUNTIUS_POSTFIX_IMAGE:?verified image ID is required}"
: "${NUNTIUS_OLEFY_IMAGE:?verified image ID is required}"
: "${NUNTIUS_UNBOUND_IMAGE:?verified image ID is required}"
protection_scratch="$RUNNER_TEMP/protection-contracts"
mkdir -m 700 "$protection_scratch"
PYTHONDONTWRITEBYTECODE=1 python3 scripts/testdata/protection/run_all.py \
  --native --scratch "$protection_scratch"
