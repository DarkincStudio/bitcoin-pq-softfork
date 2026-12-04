<pre>
  BIP: ? (draft, unassigned)
  Layer: Consensus (soft fork)
  Title: Post-Quantum Signature Opcodes for P2MR Leaf Scripts (companion to BIP-360)
  Authors: (to be filled in by the proposer)
  Status: Draft - PROTOTYPE, NOT SUBMITTED
  Type: Specification
  Requires: 340, 341, 342, 360
  License: BSD-3-Clause
</pre>

> This draft describes the prototype in `bitcoin/` (Bitcoin Core v32.1 + local patches). It is a
> starting point for discussion, not a reviewed proposal. Every number in it is open to change.

## Abstract

BIP-360 (v0.12.1, "Pay-to-Merkle-Root", P2MR) defines a SegWit v2 output that commits to a
tapscript Merkle root with no key-path spend. That protects against *long-exposure* quantum
attacks. BIP-360 leaves post-quantum (PQ) signatures to a future proposal, which would add PQ
`CHECKSIG` opcodes through the tapscript OP_SUCCESSx upgrade path. This document specifies such
opcodes for three NIST schemes:

- **ML-DSA-44** (FIPS 204);
- **SLH-DSA-SHA2-128s** (FIPS 205);
- **Falcon-512** (round-3 Falcon as implemented in liboqs; not FIPS 206, which is not yet final).

It also defines a larger element size limit inside leaves that use them, per-scheme
validation-weight costs, and signature-hash domain separation. Combined with P2MR, the opcodes give
protection against *short-exposure* attacks too. Both soft forks were implemented and tested on regtest.

## Motivation

- A P2MR leaf `<schnorr_pk> OP_CHECKSIG` still exposes an ECC key when it is spent. Only PQ
  signatures remove that exposure.
- Three schemes with different assumptions give redundancy:
  - lattice: ML-DSA and Falcon;
  - hash-based: SLH-DSA, the most conservative.

  This allows script trees like *"ML-DSA OR SLH-DSA"* or *"2-of-3 across schemes"*, so funds survive a
  break of any one assumption. That is the cold-storage use case discussed in earlier BIP-360 drafts.

## Specification

### 1. P2MR (deployment `p2mr`)

This follows BIP-360 v0.12.1 script validation exactly (`VerifyWitnessProgram`, branch `witversion == 2`):

- Output: `OP_2 <32-byte merkle root>`, native only (not P2SH-wrapped).
- Witness: `[stack…, script, control]` with an optional annex. The rules:
  - fewer than 2 elements fails;
  - exactly 2 elements where the last starts with `0x50` fails;
  - with 3 or more elements, a trailing `0x50…` element is the annex and is removed.
- Control block: `1 + 32·m` bytes, with `0 ≤ m ≤ 128`. The low bit of `c[0]` must be 1. The leaf
  version is `c[0] & 0xfe`.
- Merkle root: `TapLeaf`/`TapBranch` tagged hashes exactly as in BIP-341, compared directly with the program.
- Depth `m = 0` succeeds immediately (anyone-can-spend, reserved).
- Leaf version `0xc0` runs tapscript under the BIP-342 rules and validation-weight budget
  (`witness size + 50`). Other leaf versions succeed.
- Signature message: BIP-342 common signature message (`ext_flag = 1`).

### 2. PQ opcodes (deployment `pqsig`)

The opcodes are only defined when **all** of these hold: P2MR is active, `pqsig` is active, and
the script is a P2MR leaf with version `0xc0`. Everywhere else the bytes keep their previous meaning:
- OP_SUCCESSx in P2TR tapscript;
- invalid in legacy and witness v0 scripts.

| Byte | Opcode | Scheme (key_version) | Pubkey | Sig (+opt. hashtype) | Validation weight |
|---|---|---|---|---|---|
| 0xd0 / 0xd1 / 0xd2 | `OP_CHECKMLSIG` / `…VERIFY` / `…ADD` | ML-DSA-44 (1) | 1312 | 2420 (+1) | 150 |
| 0xd3 / 0xd4 / 0xd5 | `OP_CHECKSLHSIG` / `…VERIFY` / `…ADD` | SLH-DSA-SHA2-128s (2) | 32 | 7856 (+1) | 1100 |
| 0xd6 / 0xd7 / 0xd8 | `OP_CHECKFALCONSIG` / `…VERIFY` / `…ADD` | Falcon-512, padded (3) | 897 | 666 (+1) | 100 |

**Pre-scan.** During the tapscript OP_SUCCESSx pre-scan of a P2MR leaf with `pqsig` active, the
bytes `0xd0–0xd8` are **not** treated as OP_SUCCESSx, and the leaf is marked *PQ-enabled*. Any
other OP_SUCCESSx in the leaf still makes it succeed.

**Element size.** In PQ-enabled leaves the maximum size of script pushes and initial witness stack
elements is **8000 bytes** instead of 520. Leaves without PQ opcodes keep 520. Because the relaxation
only applies to scripts that were unconditionally valid before (they contained OP_SUCCESSx), it is a
soft fork even if `pqsig` activates after `p2mr`.

**Large-element rule** (added after review, see R1 below). In PQ-enabled leaves, an element larger than
520 bytes may not be **duplicated or hashed**. The script fails (`PQ_LARGE_ELEMENT`) if any of these
opcodes would read such an element: `OP_DUP`, `OP_IFDUP`, `OP_TUCK`, `OP_2DUP`, `OP_3DUP`, `OP_OVER`,
`OP_2OVER`, `OP_PICK`, `OP_RIPEMD160`, `OP_SHA1`, `OP_SHA256`, `OP_HASH160`, `OP_HASH256`. Large
elements can still be moved (`OP_SWAP`, `OP_ROLL`, alt stack…), dropped, measured (`OP_SIZE`),
compared (`OP_EQUAL`) or consumed by a signature opcode. So every large element on the stack is backed by
its own bytes in the witness, and the number of PQ verifications in a block is bounded by
`block weight / signature size`.

**Semantics** (mirroring BIP-342 `OP_CHECKSIG` / `OP_CHECKSIGVERIFY` / `OP_CHECKSIGADD`):

1. Pop `pubkey`, then `sig` (and for `…ADD`, `n` in between, as `sig n pubkey`).
2. If `sig` is non-empty, subtract the scheme's validation weight from the budget. A negative
   budget fails (`TAPSCRIPT_VALIDATION_WEIGHT`).
3. If `len(pubkey)` is not the scheme's exact size, fail (`PQ_PUBKEY_SIZE`). There are no
   upgradable key types inside these opcodes.
4. If `sig` is empty, the result is false: push an empty vector, or `n` for `…ADD`.
   `…VERIFY` fails.
5. Otherwise `sig` must be exactly `S` bytes (hashtype = `SIGHASH_DEFAULT`) or `S+1` bytes, where the
   last byte is the hashtype and must not be `0x00`. Anything else fails (`PQ_SIG_SIZE` or hashtype error).
6. `msg = TapSighash` per BIP-342, with **`key_version` = scheme id** (1, 2, 3) instead of 0. This
   domain-separates schemes from each other and from Schnorr, so a signature cannot be replayed across them.
7. `Verify(pubkey, msg, sig)` uses the scheme's pure (non-prehash) verification with an empty
   context string. In the prototype this is liboqs `OQS_SIG_verify`. Failure fails the script (`PQ_SIG`), as with BIP-342 NULLFAIL.
8. Push 1, or `n+1` for `…ADD`. `…VERIFY` pushes nothing.

### 3. Deployment

| Name | Bit | Mainnet/testnets/signet | Regtest |
|---|---|---|---|
| `p2mr` | 3 | `NEVER_ACTIVE` | `NEVER_ACTIVE` by default; `-vbparams=p2mr:0:9223372036854775807` enables BIP9 signalling (period 144, threshold 108) |
| `pqsig` | 4 | `NEVER_ACTIVE` | same, `-vbparams=pqsig:…` |

Bit choice: Bitcoin Core v32 only accepts bits 0–4 for real deployments (`VERSIONBITS_NUM_BITS = 5`).
The method (BIP9, BIP8 or speedy trial) and the parameters are left to community process.

### 4. Policy (relay, not consensus)

- Before activation, witness v2 spends are rejected through `DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM`.
- After activation, the following are non-standard:
  - depth-zero P2MR trees;
  - unknown leaf versions;
  - annexes in P2MR inputs.
- The 80-byte tapscript stack-item policy limit is **not** applied to P2MR, because PQ signatures are large.

## Sizes, weight and fees

Witness bytes for a depth-1 single-key leaf, counting the item count, signature, leaf script and
33-byte control block (all with length prefixes):

| Scheme | Witness bytes | Spend vsize (1-in/1-out, measured) | vs. P2TR key path (~111 vB) |
|---|---|---|---|
| ML-DSA-44 | ≈ 3,777 | 1,039 vB | ≈ 9.4× |
| SLH-DSA-SHA2-128s | ≈ 7,929 | 2,077 vB | ≈ 18.7× |
| Falcon-512 | ≈ 1,608 | 497 vB | ≈ 4.5× |
| Hybrid 2-of-3 leaf (ML-DSA + SLH-DSA + Falcon-512, 2 sigs) | leaf 2,253 B + sigs | n/a | n/a |

At 4 MWU per block, about 960 ML-DSA, 480 SLH-DSA or 2,000 Falcon single-input spends fit in
a block. That compares with about 9,000 P2TR key-path spends. Block space and fees are the main
practical cost of PQ signatures.

## Validation cost and DoS

Benchmark on an x86_64 Linux machine (Intel Xeon, one core). liboqs is the **portable** build that consensus now
requires (no AVX2 code paths, see R7). Output files: `test-vectors/bench_verify_portable_output.txt`
(`tools/pq_verify_bench.cpp`) and `test-vectors/worstcase_block_bench_output.txt`
(`PQ_BENCH=1 test_bitcoin -t p2mr_pq_tests/p2mr_pq_worstcase_bench`).

| Scheme | Verify (portable) | Fair weight (50 × t/t_schnorr) | Weight used |
|---|---|---|---|
| Schnorr (libsecp256k1) | 27–34 µs | 50 | 50 |
| ML-DSA-44 | 67–73 µs | 102–125 | **150** |
| SLH-DSA-SHA2-128s | 476–514 µs | 755–890 | **1100** |
| Falcon-512 | 34–37 µs | 52–63 | **100** |

(The earlier 14 µs ML-DSA figure came from liboqs' AVX2 path, and the old weight of 100 under-charged
the portable code by up to 25%.)

**Worst-case block.** The script-level benchmark builds, for each scheme, one P2MR input of about
100 kB of witness that forces as many verifications as possible under the current rules: N copies
of a signature in the witness and N `<pk> OP_CHECK…SIGVERIFY` in the leaf. It then times real
`VerifyScript` with no signature cache and scales to a 4,000,000 WU block. All bytes are counted as
witness, so the figure is an upper bound.

| Scheme | Checks per block | Worst block, 1 core | Before R1 (sig re-use via OP_DUP, budget-bound) |
|---|---|---|---|
| ML-DSA-44 | ≈ 1,070 | **0.08 s** | ≈ 2.8–2.9 s |
| SLH-DSA-SHA2-128s | ≈ 507 | **0.26 s** | ≈ 2.0 s |
| Falcon-512 | ≈ 2,550 | **0.09 s** | ≈ 1.4–1.5 s |
| Taproot reference (80,000 Schnorr checks) | 80,000 | 2.6–2.7 s | n/a |

After the large-element rule, a block of PQ checks costs at most about 10% of the existing Taproot
worst case. Before the rule, an ML-DSA block could already exceed it. The validation-weight budget
still bounds mixes of PQ and Schnorr checks in the same way as BIP-342, because any witness bytes,
including PQ signatures, fund Schnorr checks at the same rate as in Taproot today.

## Deviations from BIP-360 (v0.12.1) and its reference material

1. **PQ signatures are in scope here; BIP-360 explicitly excludes them.** This document is a
   companion proposal. The P2MR part follows BIP-360 v0.12.1 without intended deviation, and passes
   all 13 BIP-360 construction vectors (`tools/check_bip360_vectors.py`).
2. **Falcon is included.** BIP-360 v0.8.0 reduced its PQ plans to ML-DSA and SLH-DSA, citing
   ML-DSA/Falcon redundancy. This prototype includes all three. Falcon here is liboqs *Falcon-padded-512*
   (fixed 666-byte signatures, round-3 Falcon), named **Falcon-512** throughout. It is not the FIPS 206 standard, which is not final yet.
3. **Opcode numbers `0xd0–0xd8` are our own choice.** The BIP-360 reference construction vectors use
   `<pk> OP_SUBSTR` (`0x7f`) as a placeholder PQ CHECKSIG for SLH-DSA. We avoid `0x7f` because it is a
   disabled opcode in legacy script, and avoid bytes used by other proposals (e.g. `0xcc` CSFS,
   `0xcb` INTERNALKEY, `0xcd` PAIRCOMMIT).
4. **The opcodes are defined only inside P2MR leaves**, not in P2TR tapscript. BIP-360's informative
   plan speaks of redefining OP_SUCCESSx generally. Restricting them is simpler and quantum-meaningful,
   because P2TR keeps an ECC key path. Extending them to P2TR would also be a valid soft fork.
5. **Two deployments**, `p2mr` and `pqsig`. This matches BIP-360's note that P2MR and PQ signatures
   could activate together or separately. Tests cover both the together case and the case where P2MR
   is active but `pqsig` is not (the opcodes stay OP_SUCCESSx).
6. **Element size 8000** in PQ-enabled leaves. BIP-360 says an increase is needed but gives no number.
7. **Sighash `key_version` = scheme id.** BIP-360 says P2MR uses the BIP-342 message unchanged. That
   is true here for Schnorr; PQ opcodes use key_version 1, 2 or 3, which BIP-342 reserves for new key types.
8. **Validation weights** (150/1100/100) are our own, derived from the portable-build benchmark above.
9. **Large-element rule** (no duplicating or hashing elements over 520 bytes in PQ leaves) is our own addition; see R1.
10. **Policy**: depth-zero trees and annexes are non-standard. BIP-360 defines only consensus.
11. Old BIP-360 drafts (P2QRH, ≤ v0.7) had an "attestation" structure, algorithm-ID bitmasks and
    witness v3. None of that is used; the current text superseded it.

## Test vectors

- `test-vectors/p2mr_pq_vectors.json` holds 41 vectors. It is also embedded at
  `bitcoin/src/test/data/p2mr_pq_vectors.json`. It covers, for each scheme:
  - valid spends with hashtype 0x00 and 0x81, each with its `sighash`;
  - forged signature, wrong key_version, truncated signature;
  - pre-activation and P2MR-without-pqsig cases (both OK);
  - plus generic P2MR rules, the 520-byte limit kept without PQ opcodes, PQ opcodes inside P2TR
    staying OP_SUCCESSx;
  - encoding-strictness negatives: a bit-flipped signature for each scheme, non-zero Falcon padding,
    a bad Falcon header, and an ML-DSA hint count above omega;
  - the large-element rule: OP_DUP re-use of an SLH-DSA signature and OP_SHA256 of 521 bytes rejected,
    520 bytes allowed, and 4 SLH checks with 4 signature copies accepted.
- Every vector is checked by the C++ consensus code (`p2mr_pq_tests/json_vectors`). The C++ code
  re-derives each `sighash` independently of the Python generator.
- liboqs signing is randomised, so re-running `tools/gen_test_vectors.py` gives different but equally valid vectors.

## Security considerations and risks

- **Unaudited prototype.** A consensus bug in a soft fork is a chain-split or theft risk.
- **Library risk.** liboqs is research-grade and advertises itself as not for production without
  review. Consensus would need a single, frozen and reviewed implementation of each verifier (possibly
  vendored, like libsecp256k1), including bit-exact acceptance rules and constant behaviour on malformed input.
- **Falcon.** Signing needs careful floating-point and constant-time handling (a side-channel risk for
  wallets). FIPS 206 is not final yet, and its encodings may differ from round-3 Falcon.
- **SLH-DSA.** Huge signatures; slow signing (about 0.5 s on an x86_64 Linux machine, a problem for hardware wallets).
  The 128s parameter set is stateless, so many signatures are safe, but each spend costs about 2 kvB.
- **Block space and fees.** PQ spends are 4.5–19× a P2TR key-path spend. Mass migration would congest blocks.
- **Malleability.** Signatures are covered by the wtxid only (SegWit), as usual. ML-DSA and SLH-DSA are
  randomised by default; that is fine for consensus, which only verifies.
- **Key reuse.** P2MR gives long-exposure protection only if PQ public keys aren't revealed elsewhere,
  and Schnorr leaves still expose ECC keys at spend time.

## Known issues & review responses

What follows is a hostile self-review in the style of a senior Bitcoin Core reviewer (2026-11-30).
Severity is for a real deployment. **Fixed** means code plus tests are in this tree.

| # | Issue | Severity | Status |
|---|---|---|---|
| R1 | 8000-byte element limit amplified DoS: in-script copies let one large PQ signature be re-verified until the budget ran out, and 8000-byte items could be hashed repeatedly | High | **Fixed** |
| R2 | Element-size limit is scoped to the whole leaf, switched on by any PQ opcode, even in an unexecuted branch | Low | Open (acceptable after R1) |
| R3 | Validation weights were set from liboqs' AVX2 path; portable ML-DSA was under-charged by up to 25% | High | **Fixed** |
| R4 | Encoding strictness and malleability were implicit in liboqs | Medium | **Fixed** (explicit checks plus negative vectors) |
| R5 | `key_version` 1–3 use BIP-342's reserved key-version space | Low | Open |
| R6 | Cross-scheme and cross-type signature replay | Info | Not possible (tested) |
| R7 | liboqs picked CPU-specific code (AVX2/AVX-512 for ML-DSA, Falcon, SHA-3) at runtime, so different CPUs ran different consensus code | High | **Fixed** |
| R8 | Consensus depends on an external research library | High | Partly fixed (pinned, static, enforced); vendoring and audit still open |
| R9 | No signature cache for PQ checks | Medium | **Fixed** |
| R10 | Test gaps: no fuzz targets, few negative vectors, no reorg across activation | Medium | **Fixed** (smoke-fuzzed only) |
| R11 | Falcon here is round-3 Falcon, not FIPS 206; it was mislabelled "FN-DSA" | Medium | **Resolved**: kept, renamed Falcon-512 |
| R12 | Opcode bytes `0xd0–0xd8` collide with Elements/Liquid tapscript opcodes and constrain future tapscript soft forks | Medium | Open (design) |
| R13 | Two deployments: if `p2mr` activates before `pqsig`, P2MR leaves with PQ opcodes are anyone-can-spend in between | Low–Medium | Open (decision) |
| R14 | Activation parameters (BIP9, 90%, no timeout) are placeholders | Low | Open by design |
| R15 | Policy: 8000-byte junk elements in PQ leaves are standard (data embedding) | Low | Open |
| R16 | BIP-360 conformance (depth-zero anyone-can-spend, control byte, annex) | Info | Conforms; 13/13 vectors |
| R17 | PQ checks are not counted as block sigops | Info | Same as Taproot; bounded by R1 and R3 |
| R18 | liboqs memory, thread-safety and exception behaviour in verify | Low | Reviewed; OK |
| R19 | Cross-platform determinism (ARM, big-endian, 32-bit, Windows, macOS) is untested | Medium | Open |
| R20 | No wallet, descriptor or PSBT support | Info | Open |

**R1, fixed.** With the 8000-byte limit, `OP_DUP`/`OP_2DUP` let a single signature in the
witness be checked over and over, so the only limit was the validation-weight budget. Measured on
the portable build, a block of ML-DSA re-checks (≈ 40,000 verifies) took about 2.8–2.9 s on one
core. That exceeds the existing Taproot worst case of about 2.6–2.7 s (80,000 Schnorr checks).
SLH-DSA took about 2.0 s and Falcon about 1.4 s. `OP_DUP OP_SHA256 OP_DROP` loops over 8000-byte
items would also hash about 15× more data per script byte than Taproot allows today. The fix is the
large-element rule in §2: in PQ-enabled leaves, elements over 520 bytes cannot be duplicated or
hashed. It only restricts scripts that used to be OP_SUCCESSx, so it remains a soft fork. The worst
case is now 0.08 s (ML-DSA), 0.26 s (SLH-DSA) and 0.09 s (Falcon) per block, about 10% of Taproot's.
Tests:
- `large_element_copy_and_hash_ban` covers all 13 opcodes and the 520/521/8000 boundaries;
- JSON vectors `p2mr_slh_sig_reuse_dup_banned`, `p2mr_large_element_hash_banned` and `p2mr_520_element_hash_ok`;
- functional test step 8;
- the benchmark `p2mr_pq_worstcase_bench`.

**R2, open.** The 8000-byte limit applies to every push and stack item in a leaf that contains any
PQ opcode, including leaves where the opcode is never executed. After R1, extra large items cost only
their own witness bytes, so this is no longer a DoS issue. A per-operand limit (only signature and key
arguments may exceed 520) would be tighter but more complex. Tests (`element_size_limit_scoping`):
- leaves without PQ opcodes keep the 520-byte limit;
- the 8000/8001 boundary holds for witness items and for pushes;
- without `pqsig`, the leaf stays OP_SUCCESSx.

**R3, fixed.** The weights are now ML-DSA 150, SLH-DSA 1100 and Falcon 100. They come from the
portable build with a margin of about 1.2–1.5× (see the "Validation cost and DoS" section). They
still need benchmarks on ARM and on older x86 machines (R19).

**R4, fixed.** `PQVerify` checks exact sizes and, for Falcon, the public-key header `0x09` and the
signature header `0x39`. Deeper encoding rules are enforced by liboqs and checked from source:
- **Falcon:** the compressed `s2` must be canonical (`-0` rejected, unused bits zero), the padding
  after it must be all zero bytes, and public-key coefficients must be below `q = 12289`.
- **ML-DSA:** `z` decoding is a bijection on its range and is then norm-checked. Hint encoding is
  strict (indices increasing, counts ≤ ω = 80, unused slots zero).
- **SLH-DSA:** fixed-length byte strings with no alternative encodings.

A new unit test, `encoding_strictness_negative_vectors`, flips every bit of the header and of the
last 64 bytes, plus random positions, for each scheme. It also covers truncation and extension, a
non-zero Falcon padding byte, the Falcon header variants `0x29`, `0x3a`, `0x49` and `0x59`, a public-key
coefficient ≥ q, and malformed ML-DSA hint counts. Portable JSON vectors were added for other
implementations:
- `*_bitflip_sig` for each scheme;
- `falcon_nonzero_padding` and `falcon_bad_sig_header`;
- `ml_bad_hint_count`.

On malleability: third parties cannot change a valid signature. ML-DSA is SUF-CMA per FIPS 204;
Falcon and SLH-DSA are believed to be. The signer can re-randomise (all three schemes sign with
fresh randomness by default), which changes only the wtxid, as with Schnorr. An explicit `0x00`
hashtype byte is rejected, so a signature has no second length-based encoding.

**R5, open.** Domain separation uses the BIP-342 `key_version` field: 0 for Schnorr, then 1, 2 and 3
for the PQ schemes. This works, and `sighash_domain_separation` checks that a signature made with any
other `key_version` fails. But other proposals could claim the same values. These values need to be
registered in BIP-342/360 terms, or the schemes moved to a separate tagged hash.

**R6, info.** Replay across schemes is impossible: public-key sizes differ and each scheme has its own
`key_version`. Replay between a P2TR and a P2MR spend of the same leaf is also impossible, because the
message commits to the spent `scriptPubKey`s and the outpoint.

**R7, fixed.** Under the default `OQS_DIST_BUILD=ON`, liboqs had compiled in
`ml_dsa_44_x86_64` (AVX2), `falcon_padded_512_avx2` and AVX-512VL SHA-3, and chose between them at
runtime by CPU. A bug in only one of those paths would split the network by hardware. Consensus is
now built against the portable library (`oqs-install-portable`). `pqsig.cpp` fails to compile with
`#error` if it sees any of these: `OQS_DIST_BUILD`, x86_64/aarch64/AVX2 variants, AVX2 or AVX-512
instructions, or OpenSSL. It also `static_assert`s liboqs 0.16.0, rejects pre-releases, and asserts
at startup that `OQS_version()` matches the headers. The same CMake options are recorded in
`LIBOQS_PIN.txt`.

**R8, partly fixed.** liboqs is linked statically, pinned to a commit, limited to a minimal set of
three algorithms, and built without OpenSSL. Still open:
- vendor a frozen, reviewed subset in-tree (as with libsecp256k1, through a subtree with its own
  CI), or write dedicated verifiers;
- get an independent audit;
- get a commitment that acceptance rules never change.
liboqs itself says it is not meant for production use without review.

**R9, fixed.** `SignatureCache::ComputeEntryPQ` builds a salted SHA256 over `'Q'‖scheme‖sighash‖pk‖sig`.
`CachingTransactionSignatureChecker::VerifyPQSignature` stores only valid signatures. Mempool
acceptance (the policy run followed by the consensus run) no longer verifies twice. Test:
`pq_signature_cache`, which also checks that the scheme is bound into the entry and that invalid
signatures are never cached.

**R10, fixed.** Added:
- fuzz target `pqsig_verify`: arbitrary inputs, deterministic result, wrong sizes always rejected;
- fuzz target `p2mr_script`: random leaves, stacks, control blocks and annexes, deterministic result,
  and a soft-fork property assertion that anything valid under the new rules is valid without them;
- functional step 9: reorg back below activation (to the start of the LOCKED_IN period). The
  disconnected PQ spend is dropped from the mempool and refused. A garbage-witness spend is mined
  under the old rules. Then reconsider, return to the original chain, and confirm the deployments are
  active again.
- the new unit tests listed above.
The fuzz targets were only smoke-run on random corpora without libFuzzer or sanitizers. Long runs
under ASan/UBSan/MSan are still needed.

**R11, resolved (2026-11-30): keep Falcon, call it "Falcon-512".** The scheme is
liboqs `Falcon-padded-512`, which is **round-3 Falcon**. It is not FIPS 206 FN-DSA: that standard
isn't final, and its hashing or encoding may differ. Every user-facing name now says Falcon-512, and
the opcodes are renamed to `OP_CHECKFALCONSIG` / `OP_CHECKFALCONSIGVERIFY` / `OP_CHECKFALCONSIGADD`.
The rename is cosmetic: the bytes stay `0xd6–0xd8` and consensus behaviour is unchanged. Once FIPS 206
is final, Falcon-512 should be **replaced by FIPS 206 FN-DSA**. That would need a new opcode or leaf
version, plus a migration path for coins locked to Falcon-512 leaves; the current opcodes would not
change meaning. Verification is integer-only (checked: no floating point in `vrfy.c` or the verify
path). Floating point is used only in signing, which is a wallet side-channel concern.

**R12, open.** `0xd0–0xd8` avoid the Bitcoin proposals we know of: OP_CAT `0x7e`, CTV `0xb3`
(NOP4), CSFS `0xcc`, INTERNALKEY `0xcb` and PAIRCOMMIT `0xcd`. They do overlap Elements/Liquid
tapscript opcodes in that range (introspection and 64-bit arithmetic), which have been suggested for
Bitcoin. Any future soft fork that adds tapscript opcodes generally would also need special handling
inside P2MR. The better design is likely a new leaf version for PQ leaves, which gives a clean opcode
namespace. That is a design change for discussion.

**R13, open.** Separate `p2mr` and `pqsig` deployments are soft-fork-safe in either order. But if
`p2mr` activates first, outputs whose leaves use `0xd0–0xd8` are anyone-can-spend until `pqsig`
activates. Options: a single combined deployment, or wallets refusing to create PQ leaves before
`pqsig` is active.

**R14, open by design.** BIP9, a 90% threshold, `NO_TIMEOUT` and `min_activation_height = 0` are
placeholders. The deployments are `NEVER_ACTIVE` on mainnet, testnet and signet, and opt-in on
regtest.

**R15, open.** Policy applies no per-item size limit inside P2MR, so a PQ leaf can carry 8000-byte
items that are just dropped. A policy rule could allow large items only when a PQ signature opcode
consumes them.

**R16, info.** BIP-360 v0.12.1 conformance holds:
- 2+ witness elements; annex only with 3+;
- `1+32m` control block with `m ≤ 128`;
- control-byte low bit 1;
- depth-zero anyone-can-spend;
- other leaf versions succeed;
- 13/13 construction vectors match.

**R17, info.** As with Taproot, PQ checks are bounded by the per-input validation-weight budget, not
by `MAX_BLOCK_SIGOPS_COST`. With R1 and R3 the block worst case is measured, not assumed.

**R18, reviewed.** In the three verify paths there is no heap allocation, only stack buffers of a
few KB for Falcon. The C code cannot throw. The `OQS_SIG` objects are created once under
`std::call_once` and only read afterwards, so they are safe across script-check threads. If liboqs
fails to start, the node stops on an `assert` by design.

**R19, open.** The portable C code has only been tested on x86_64 Linux with GCC 14. It still needs
the test vectors and fuzz corpora run on aarch64, big-endian (s390x), 32-bit, macOS and Windows, and
benchmarks for the weights on Raspberry-Pi-class hardware.

**R20, open.** There is no wallet, descriptor, PSBT or key-derivation support yet.

## Open questions

1. Which schemes and parameter sets: just ML-DSA-44 + SLH-DSA-128s, as BIP-360 authors suggested, or also Falcon-512 (kept here), to be replaced by the FIPS 206 standard once it is final?
2. Opcodes per scheme (this draft) vs. a new leaf version where `OP_CHECKSIG` dispatches by key type (see R12).
3. The exact element size limit, and whether to allow larger SLH parameter sets (128f: 17 kB signatures).
4. Validation weight values: the portable x86_64 benchmark is done (R3); ARM and low-end hardware remain (R19).
5. Witness discount: should PQ signatures get any extra discount? Not proposed here.
6. Whether to define PQ opcodes in P2TR tapscript too.
7. Activation method and parameters, and whether P2MR and PQ signatures ship together.
8. Wallet standards: descriptors (`mr(...)`), PSBT fields for PQ keys and signatures, and BIP-32-like derivation for PQ keys.

## Reference implementation

`bitcoin/` is git tag `v32.1` plus local commits. The patch series is in `patches/`. Build and test
instructions are in `README.md`.
