#!/usr/bin/env bash
# Build and run tools/pq_verify_bench.cpp (PROTOTYPE - NOT AUDITED).
# Requires a prior ./scripts/build.sh (liboqs portable install + Bitcoin Core build).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OQS="${LIBOQS_ROOT:-$ROOT/oqs-install-portable}"
SECP="$ROOT/bitcoin/build-pq/src/secp256k1/lib/libsecp256k1.a"
SECP_INC="$ROOT/bitcoin/src/secp256k1/include"
if [ ! -f "$OQS/lib/liboqs.a" ]; then
  echo "missing $OQS/lib/liboqs.a — run ./scripts/build.sh first" >&2
  exit 1
fi
if [ ! -f "$SECP" ]; then
  echo "missing $SECP — run ./scripts/build.sh first" >&2
  exit 1
fi
OUT="${1:-$ROOT/pq_verify_bench}"
c++ -O2 -std=c++17 "$ROOT/tools/pq_verify_bench.cpp" \
  -I "$OQS/include" -I "$SECP_INC" \
  "$OQS/lib/liboqs.a" "$SECP" \
  -lpthread -o "$OUT"
echo "built $OUT"
"$OUT" "${2:-1}"
