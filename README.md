# bitcoin-pq-softfork: P2MR (BIP-360) + post-quantum signatures for Bitcoin Core

> **Unaudited regtest prototype. Not for real funds, not for mainnet.**
> This is a research implementation meant to support a BIP discussion. It has not
> been independently audited. Real deployment would need public review on
> bitcoin-dev, independent audits of both the consensus code and liboqs, and
> miner/node signalling under an agreed activation method.

This repository ships **patches against Bitcoin Core v32.1**, not a fork of the
full tree. Apply the series to a clean `v32.1` checkout, then build and test as
below.

## What this is

Two soft-fork deployments added to Bitcoin Core v32.1:

| Deployment | BIP9 bit | What it enables |
|---|---|---|
| `p2mr` | 3 | **BIP-360 Pay-to-Merkle-Root** (v0.12.1 text): SegWit **v2** outputs whose 32-byte program is a tapscript Merkle root; no key-path spend (address prefix `bc1z…` / `bcrt1z…`). |
| `pqsig` | 4 | **Post-quantum signature opcodes** inside P2MR tapscript leaves: `OP_CHECKMLSIG{,VERIFY,ADD}` (ML-DSA-44), `OP_CHECKSLHSIG{,VERIFY,ADD}` (SLH-DSA-SHA2-128s), `OP_CHECKFALCONSIG{,VERIFY,ADD}` (**Falcon-512**), redefining OP_SUCCESSx `0xd0–0xd8`. |

All post-quantum maths is done by **liboqs 0.16.0** (Open Quantum Safe, pinned
commit in `LIBOQS_PIN.txt`). No cryptography is written here;
`src/script/pqsig.cpp` is just a wrapper.

**Falcon-512** in this prototype is liboqs `Falcon-padded-512` (round-3 Falcon).
It is **not** the FIPS 206 FN-DSA standard, which is not final yet. The opcodes
are `OP_CHECKFALCONSIG*`. Once FIPS 206 is published, this scheme should be
replaced by official FN-DSA (that would need a new opcode or leaf version).

The full spec, sizes, costs, deviations from BIP-360 and open questions are in
**[`docs/BIP-DRAFT.md`](docs/BIP-DRAFT.md)**. A short brief and silent demo
videos are in [`presentation/`](presentation/).

## Layout

```
README.md                  this file
LICENSE                    licences (MIT for most original work and the
                           Core patches; BSD-3-Clause for the BIP texts)
BIPS_PIN.txt              bitcoin/bips commit for bip-0360.mediawiki and
                           the official construction vectors
PROGRESS.md                status and open review items
docs/BIP-DRAFT.md          BIP-style specification + design notes
patches/                   git format-patch series against Bitcoin Core v32.1
                           (0001–0005; latest patched-tree commit 8469c5a)
test-vectors/              p2mr_pq_vectors.json, benchmark + functional test output
tools/                     gen_test_vectors.py, check_bip360_vectors.py,
                           bench_verify.c, pq_verify_bench.cpp
scripts/build.sh           clone liboqs + (if needed) v32.1, apply patches, build
scripts/run_tests.sh       unit, functional and BIP-360 vector tests
scripts/bench.sh           optional: build and run tools/pq_verify_bench.cpp
LIBOQS_PIN.txt             liboqs 0.16.0 pin and required portable-build flags
bip-0360.mediawiki         BIP-360 text from bitcoin/bips (BSD-3-Clause;
                           see attribution below). Version 0.12.1 plus the
                           typo and citation fixes in commit 5fd96e901f0e
presentation/              demo videos (1080×1920 and 1920×1080) and one-page brief
```

After you apply the patches, the interesting files live in the Bitcoin Core tree
at `src/script/pqsig.{h,cpp}`, `src/script/interpreter.*`, `src/script/sigcache.*`,
`src/test/p2mr_pq_tests.cpp`, `test/functional/feature_p2mr_pq.py` and
`test/functional/test_framework/p2mr.py`.

## Apply the patches to Bitcoin Core v32.1

You need `git`, and later `cmake`, `ninja`, a C++ compiler, and the usual Bitcoin
Core build dependencies. The commands below are from this repository's root.

```bash
# 1. Clean Bitcoin Core v32.1 checkout (not included in this repo)
git clone --branch v32.1 --depth 1 https://github.com/bitcoin/bitcoin.git bitcoin

# 2. Check, then apply, each patch in order (0001 then 0002 … 0005)
for p in patches/*.patch; do
  echo "Checking $p"
  git -C bitcoin apply --check "$PWD/$p"
  git -C bitcoin apply "$PWD/$p"
done
```

`git apply --check` must succeed on a fresh `v32.1` tree before you apply.
Do not apply these patches to any other Bitcoin Core version.

`./scripts/build.sh` will do the clone and apply itself if `bitcoin/` is missing
or does not yet contain `src/script/pqsig.cpp`.

## Build

```bash
./scripts/build.sh
```

This builds liboqs 0.16.0 (portable static library for consensus, plus a shared
library for the Python tests) and then `bitcoind`, `bitcoin-cli` and
`test_bitcoin` into `bitcoin/build-pq`.

Builds on Debian 13 / GCC 14. The patched `CMakeLists` reads liboqs from
`../oqs-install-portable` (override with `-DLIBOQS_ROOT=…`).
`src/script/pqsig.cpp` refuses to compile against anything other than liboqs
0.16.0 built portable, with no AVX2/AVX-512 runtime dispatch and no OpenSSL
(see `LIBOQS_PIN.txt`). The Python tests load
`../oqs-install-shared/lib/liboqs.so` (override with `PQ_LIBOQS=…`).

## Run tests

```bash
./scripts/run_tests.sh
# or individually, after the build:
bitcoin/build-pq/bin/test_bitcoin --run_test=p2mr_pq_tests
python3 bitcoin/build-pq/test/functional/feature_p2mr_pq.py
```

`scripts/build.sh` (and `scripts/run_tests.sh` if needed) clone `bitcoin/bips` into
`bips-ref/` (sparse, BIP-360 only), checked out at the commit in `BIPS_PIN.txt`, so
the official construction-vector check can run. To run that check on its own:

```bash
git clone --filter=blob:none --sparse https://github.com/bitcoin/bips.git bips-ref
git -C bips-ref sparse-checkout set bip-0360
git -C bips-ref fetch --depth 1 origin "$(awk 'NR==1{print; exit}' BIPS_PIN.txt)"
git -C bips-ref checkout --detach "$(awk 'NR==1{print; exit}' BIPS_PIN.txt)"
python3 tools/check_bip360_vectors.py
```

Both deployments are **off by default on every network, including regtest**.
To try them on regtest, start bitcoind with

```
-vbparams=p2mr:0:9223372036854775807 -vbparams=pqsig:0:9223372036854775807
```

and mine 432 blocks. That is 3 × 144-block periods: defined → started →
locked_in → active, with a threshold of 108/144.

### What `feature_p2mr_pq.py` demonstrates (it passes)

1. Before activation, a valid P2MR spend is **non-standard** ("Witness version reserved for
   soft-fork upgrades"). A block spending a P2MR output with a garbage witness is **accepted**
   (old rules treat it as anyone-can-spend), which shows this is a soft fork.
2. BIP9 activation by signalling: `p2mr` and `pqsig` are `active` from height 432.
3. For **each scheme**: keygen (liboqs), fund a depth-1 P2MR output, then try 9 invalid spends.
   Each is rejected by **both** mempool and block validation:
   - a signature from another key;
   - a bit-flipped signature;
   - a signature over the key_version=0 message (cross-scheme replay);
   - a truncated signature;
   - an explicit 0x00 hashtype;
   - an empty signature;
   - a control byte with the wrong parity;
   - a bad Merkle path;
   - a signature made for a different transaction.

   Then a valid spend is accepted and mined.
4. A hybrid **2-of-3** leaf (ML-DSA + SLH-DSA + Falcon-512 via the `…ADD` opcodes) is spent with 2 signatures.
5. A depth-zero P2MR tree is consensus anyone-can-spend (BIP-360 v0.12.0) but non-standard.
6. An **old node** (deployments never active) accepts a block stealing a P2MR output with a zeroed
   signature. The upgraded node rejects that block with `block-script-verify-flag-failed (Invalid post-quantum signature)`.
7. Re-checking one SLH-DSA signature through `OP_DUP` is rejected by mempool and block validation.
   The same two checks with two copies of the signature in the witness are accepted.
8. **Reorg across activation:** the chain is invalidated back to before LOCKED_IN. The disconnected
   PQ spend is dropped from the mempool and refused, and a garbage-witness P2MR spend is mined under
   the old rules. After `reconsiderblock`, the node is back on the original chain with both
   deployments active.

## Security review (2026-11-30)

A first review found 20 issues; see **docs/BIP-DRAFT.md → "Known issues & review responses"**.
This was an internal review, not an independent audit. Fixed in code with tests:

- R1: DoS through 8000-byte elements and signature re-use. New large-element rule; the worst-case
  block went from about 2.9 s to 0.26 s.
- R3: validation weights re-derived from the portable build (150/1100/100).
- R4: explicit encoding checks plus negative vectors.
- R7: liboqs CPU-dispatch removed from consensus and the build enforced.
- R9: PQ signature cache.
- R10: two fuzz targets, negative vectors and a reorg test.
- R11: Falcon kept and renamed **Falcon-512** everywhere, with opcodes `OP_CHECKFALCONSIG*`
  (cosmetic rename; same bytes, same rules).

Still open, mostly design decisions:

- vendoring and audit of the PQ verifiers (R8);
- opcode-range clashes with Elements, where a new leaf version is probably better (R12);
- one deployment or two (R13);
- cross-platform testing (R19);
- wallet support (R20).

### Test results (2026-11-30, after the review fixes)

| Test | Result |
|---|---|
| `test_bitcoin -t p2mr_pq_tests`: 9 cases, covering the liboqs size check, native sign/verify ×3, 41 JSON vectors (Python↔C++ sighash cross-check), encoding-strictness negatives, the large-element rule, element-size scoping, sighash domain separation, the PQ signature cache, and the worst-case benchmark (opt-in) | pass |
| `versionbits_tests`, `script_tests`, `transaction_tests`, `sighash_tests`, `script_standard_tests`, `txvalidationcache_tests` | pass |
| `feature_p2mr_pq.py` (9 steps, including R1 and the reorg across activation) | pass |
| existing `feature_taproot.py`, `feature_block.py`, `feature_segwit.py` (v1/v2), `rpc_blockchain.py` (v1/v2), `mining_basic.py`, `mempool_accept.py`, `feature_versionbits_warning.py` | pass |
| `tools/check_bip360_vectors.py` (official BIP-360 construction vectors) | 13/13 pass (3 error-only vectors skipped) |
| fuzz `pqsig_verify` and `p2mr_script` (smoke run, no libFuzzer or sanitizers) | no crashes or assertion failures (20,000 random inputs each; `build-fuzz/`) |
| full `ctest` unit suite | all 154 `test_bitcoin` suites pass (run per suite, 6 in parallel) |

## Sizes (measured)

| Scheme (opcode) | Pubkey | Signature | Leaf script `<pk> OP_CHECK…SIG` | 1-in/1-out spend vsize | Verify time* |
|---|---|---|---|---|---|
| BIP340 Schnorr (reference) | 32 | 64 | 34 | ~111 vB (P2TR key path) | 27–34 µs |
| ML-DSA-44 (`OP_CHECKMLSIG`) | 1312 | 2420 | 1316 | 1039 vB (4156 WU) | 67–73 µs (portable; 14–17 µs with AVX2) |
| SLH-DSA-SHA2-128s (`OP_CHECKSLHSIG`) | 32 | 7856 | 34 | 2077 vB (8307 WU) | 476–514 µs |
| Falcon-512 padded (`OP_CHECKFALCONSIG`) | 897 | 666 | 901 | 497 vB (1986 WU) | 34–37 µs |

\* single core, portable liboqs build, from `tools/pq_verify_bench.cpp` and `p2mr_pq_worstcase_bench`. Output is in `test-vectors/bench_verify_portable_output.txt` and `test-vectors/worstcase_block_bench_output.txt`. The older AVX2 figures are in `test-vectors/bench_verify_output.txt`.

## Caveats

- **Prototype, unaudited.** Consensus code can lose money if it is wrong. Treat this as a reference for discussion only. Do not send real bitcoin to these outputs.
- **BIP-360 itself does not define PQ signatures.** It now specifies only P2MR, and the PQ opcode
  part here is a companion design, modelled on the informative plan in BIP-360 and the
  bitcoin-dev discussion. Opcode numbers, costs and encodings are proposals, not standards.
- **Falcon-512** is round-3 Falcon from liboqs, not the FIPS 206 standard, which is not final yet.
  It is called "Falcon-512" everywhere and should be replaced by the FIPS 206 version once that is
  published (R11).
- No wallet, descriptor, PSBT or signing-provider support. Spends are built by the Python test framework.
- Activation parameters for mainnet are deliberately unset (`NEVER_ACTIVE`).

## Licence

See [`LICENSE`](LICENSE) for the full text. In short:

- The files in `patches/` are patches against Bitcoin Core v32.1 and are a
  derivative of Bitcoin Core, which is MIT-licensed, Copyright (c) The Bitcoin
  Core developers. Modifications in those patches that are original to this
  project are also MIT, Copyright (c) 2026 Dark Inc / DarkincStudio.
- [`bip-0360.mediawiki`](bip-0360.mediawiki) is the BIP-360 draft by Hunter
  Beast, Ethan Heilman and Isabel Foxen Duke, under the **3-clause BSD
  licence**. The copy here is the unmodified file from bitcoin/bips commit
  [`5fd96e901f0e`](https://github.com/bitcoin/bips/commit/5fd96e901f0e92c94ed22d6f8e38222384fede09)
  (2 December 2026), which is Version 0.12.1 plus typo and citation fixes.
- [`docs/BIP-DRAFT.md`](docs/BIP-DRAFT.md), the companion specification for the
  PQ opcodes, is under the **3-clause BSD licence** (BIP convention),
  Copyright (c) 2026 Dark Inc / DarkincStudio.
- Other original work in this repository (tools, scripts, test vectors,
  presentation materials, and the remaining documentation) is under the
  **MIT Licence**, Copyright (c) 2026 Dark Inc / DarkincStudio.
