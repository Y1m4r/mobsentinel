#!/usr/bin/env bash
set -euo pipefail

TEST_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"

"${TEST_DIR}/test-target-contract.sh"
"${TEST_DIR}/test-offline-integration.sh"
