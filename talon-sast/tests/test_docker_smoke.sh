#!/usr/bin/env bash
# test_docker_smoke.sh — Build + run smoke test for talon-sast container image.
#
# Must be run from the repo root (so the build context includes both talon-sast/ and skills/):
#   bash talon-sast/tests/test_docker_smoke.sh
#
# Behaviour:
#   - If `docker` is not on PATH: prints a skip message and exits 0 (CI-safe).
#   - If `docker` is present: builds the image, runs --help, asserts usage output appears.

set -euo pipefail

IMAGE="talon-sast:dev"
DOCKERFILE="talon-sast/Dockerfile"

# ── Guard: skip gracefully when Docker is unavailable ────────────────────────
if ! command -v docker &>/dev/null; then
    echo "SKIP: docker not available on PATH — skipping container smoke test."
    echo "      Run this script on a docker-enabled machine or CI runner to verify the build."
    exit 0
fi

# ── Verify we're in the repo root (build context check) ──────────────────────
if [[ ! -f "$DOCKERFILE" ]]; then
    echo "ERROR: $DOCKERFILE not found. Run this script from the repo root." >&2
    exit 1
fi

if [[ ! -d "skills/" ]]; then
    echo "ERROR: skills/ directory not found. Run this script from the repo root." >&2
    exit 1
fi

echo "==> Building image: $IMAGE"
echo "    Context: $(pwd)"
echo "    Dockerfile: $DOCKERFILE"
docker build -t "$IMAGE" -f "$DOCKERFILE" .

echo ""
echo "==> Running smoke test: docker run --rm $IMAGE --help"
OUTPUT=$(docker run --rm "$IMAGE" --help 2>&1 || true)

echo "$OUTPUT"

# Assert that the usage output contains the expected CLI signature
if echo "$OUTPUT" | grep -q "talon-sast"; then
    echo ""
    echo "PASS: smoke test passed — 'talon-sast' found in --help output."
    exit 0
else
    echo ""
    echo "FAIL: smoke test failed — 'talon-sast' not found in --help output." >&2
    echo "      Full output was:" >&2
    echo "$OUTPUT" >&2
    exit 1
fi
