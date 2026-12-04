# pq-softfork: progress (updated 2026-11-30, Europe/London)

## Status: prototype complete + security review round 1 done

- Bitcoin Core v32.1 plus 5 local commits, shipped as `patches/0001–0005`. Latest commit on the patched tree: `8469c5a`.
- Consensus liboqs is a portable C build (no CPU dispatch, no OpenSSL; enforced at compile time). See `LIBOQS_PIN.txt`.
- The review is in `docs/BIP-DRAFT.md` → "Known issues & review responses" (R1–R20), with a summary in README.

## R11 resolved (2026-11-30, 17:36 GMT, commit 8469c5a)

- Falcon is kept and named **Falcon-512** everywhere. It is round-3 Falcon from liboqs, to be replaced by FIPS 206 FN-DSA once that is final.
- Opcodes renamed `OP_CHECKFNSIG*` → `OP_CHECKFALCONSIG*`. The rename is cosmetic: same bytes 0xd6–0xd8, same consensus rules.
- `scripts/run_tests.sh` passes: unit tests, worst-case benchmark, 10 functional tests, and 13/13 BIP-360 vectors.

## Fixed in the review session (2026-11-30)

- R1, High: large-element rule. In PQ leaves, elements over 520 B cannot be duplicated or hashed. The worst-case block went from about 2.9 s to 0.26 s on one core.
- R3, High: weights re-derived from the portable benchmark: ML-DSA 150, SLH-DSA 1100, Falcon 100.
- R7, High: liboqs AVX2/AVX-512 runtime dispatch removed from consensus. Version pinned with static_assert plus a runtime check; OpenSSL banned.
- R4, Medium: explicit Falcon header checks, plus negative unit tests and JSON vectors (41 vectors now).
- R9, Medium: PQ signature cache (`SignatureCache::ComputeEntryPQ`).
- R10, Medium:
  - fuzz targets `pqsig_verify` and `p2mr_script` (with a soft-fork property assert);
  - functional steps 8 (the R1 rule) and 9 (reorg across activation);
  - worst-case benchmark `p2mr_pq_worstcase_bench`.

## Test results (2026-11-30)

- All 154 `test_bitcoin` suites pass, including `p2mr_pq_tests` (9 cases), versionbits, script, transaction, sighash, script_standard and txvalidationcache.
- Functional tests pass: feature_p2mr_pq, feature_taproot, feature_block, feature_segwit (v1/v2), rpc_blockchain (v1/v2), mining_basic, mempool_accept, feature_versionbits_warning.
- BIP-360 construction vectors: 13/13.
- Fuzz smoke run: 20k random inputs per target, no failures. No libFuzzer or sanitizer runs yet.

## Still open (see R-numbers in docs/BIP-DRAFT.md)

- R8: vendor or audit the PQ verifiers; liboqs is still an external dependency.
- R12: opcode bytes 0xd0–0xd8 overlap Elements opcodes. Consider a new leaf version.
- R13: one deployment or two.
- R5: key_version registry.
- R15: policy for large junk items.
- R19: cross-platform runs (ARM, big-endian, macOS, Windows).
- R20: wallet, descriptor and PSBT support.
- Long fuzzing campaigns under ASan/UBSan with libFuzzer.
