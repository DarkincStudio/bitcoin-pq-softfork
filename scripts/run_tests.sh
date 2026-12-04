#!/usr/bin/env bash
# Run the prototype's tests (after scripts/build.sh).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT/bitcoin"
build-pq/bin/test_bitcoin --run_test=p2mr_pq_tests,versionbits_tests,script_tests,transaction_tests,sighash_tests,script_standard_tests,txvalidationcache_tests
# Worst-case block benchmark (prints BENCH lines):
PQ_BENCH=1 build-pq/bin/test_bitcoin --run_test=p2mr_pq_tests/p2mr_pq_worstcase_bench --log_level=message | grep BENCH || true
python3 build-pq/test/functional/test_runner.py --jobs=4 feature_p2mr_pq.py feature_taproot.py feature_block.py feature_segwit.py rpc_blockchain.py mining_basic.py mempool_accept.py feature_versionbits_warning.py
python3 "$ROOT/tools/check_bip360_vectors.py"
