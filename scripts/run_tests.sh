#!/usr/bin/env bash
# Run the prototype's tests (after scripts/build.sh).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT/bitcoin"
build-pq/bin/test_bitcoin --run_test=p2mr_pq_tests,versionbits_tests,script_tests,transaction_tests,sighash_tests,script_standard_tests,txvalidationcache_tests
# Worst-case block benchmark (prints BENCH lines):
PQ_BENCH=1 build-pq/bin/test_bitcoin --run_test=p2mr_pq_tests/p2mr_pq_worstcase_bench --log_level=message | grep BENCH || true
python3 build-pq/test/functional/test_runner.py --jobs=4 feature_p2mr_pq.py feature_taproot.py feature_block.py feature_segwit.py rpc_blockchain.py mining_basic.py mempool_accept.py feature_versionbits_warning.py
# Official BIP-360 construction vectors (pinned in BIPS_PIN.txt; also cloned by scripts/build.sh).
BIPS_PIN="$(awk 'NR==1{print; exit}' "$ROOT/BIPS_PIN.txt")"
vectors="$ROOT/bips-ref/bip-0360/ref-impl/common/tests/data/p2mr_construction.json"
if [ ! -f "$vectors" ]; then
  echo "bips-ref/ is missing; cloning bitcoin/bips at $BIPS_PIN"
  rm -rf "$ROOT/bips-ref"
  git clone --filter=blob:none --sparse https://github.com/bitcoin/bips.git "$ROOT/bips-ref"
  git -C "$ROOT/bips-ref" sparse-checkout set bip-0360
  git -C "$ROOT/bips-ref" fetch --depth 1 origin "$BIPS_PIN"
  git -C "$ROOT/bips-ref" checkout --detach "$BIPS_PIN"
fi
if [ ! -f "$vectors" ]; then
  echo "BIP-360 construction vectors still missing after clone; skipping tools/check_bip360_vectors.py" >&2
else
  python3 "$ROOT/tools/check_bip360_vectors.py"
fi
