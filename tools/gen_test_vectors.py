#!/usr/bin/env python3
"""Generate P2MR + PQ signature consensus test vectors (PROTOTYPE, pq-softfork).

Signatures come from liboqs 0.16.0 (randomised signing / random keys), so a
re-run produces different but equally valid vectors. The committed file is the
reference set; src/test/p2mr_pq_tests.cpp checks every vector against the
C++ consensus code (and re-derives each sighash independently).
"""
import json, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "bitcoin", "test", "functional"))
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut  # noqa: E402
from test_framework.p2mr import SCHEMES, p2mr_construct, p2mr_sighash, pq_keygen, pq_leaf_script  # noqa: E402
from test_framework.script import (CScript, OP_CHECKMLSIG, OP_CHECKSLHSIG, OP_CHECKSLHSIGVERIFY, OP_DUP,  # noqa: E402
                                   OP_RETURN, OP_TRUE, OP_DROP, OP_SHA256, taproot_construct, ANNEX_TAG)
from test_framework.segwit_addr import encode_segwit_address  # noqa: E402

CONSENSUS = ["P2SH", "WITNESS", "TAPROOT", "P2MR", "P2MR_PQSIG"]
PRE_ACTIVATION = ["P2SH", "WITNESS", "TAPROOT"]
P2MR_ONLY = ["P2SH", "WITNESS", "TAPROOT", "P2MR"]
AMOUNT = 100_000_000
PREVOUT = COutPoint(int("11" * 32, 16), 0)
OUT_SPK = CScript([OP_TRUE])  # anyone-can-spend output, irrelevant to the check
NUMS = bytes.fromhex("50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0")

vectors = []

def mk_tx():
    tx = CTransaction(); tx.version = 2
    tx.vin = [CTxIn(PREVOUT)]
    tx.vout = [CTxOut(AMOUNT - 10_000, OUT_SPK)]
    tx.wit.vtxinwit = [CTxInWitness()]
    return tx

def add(id_, comment, spk, tx, flags, expected, extra=None):
    v = dict(id=id_, comment=comment, scriptPubKey=bytes(spk).hex(), spent_amount=AMOUNT,
             tx=tx.serialize().hex(), flags=",".join(flags), expected=expected)
    if extra: v.update(extra)
    vectors.append(v)

for name, info_ in SCHEMES.items():
    key, other = pq_keygen(name), pq_keygen(name)
    info = p2mr_construct([("pq", pq_leaf_script(key)), ("unused", CScript([OP_RETURN]))])
    leaf, cb = info.leaves["pq"][0], info.control_block("pq")
    utxo = CTxOut(AMOUNT, info.scriptPubKey)
    meta = dict(scheme=name, key_version=info_["id"], pubkey=key.pubkey.hex(), leaf_script=leaf.hex(),
                control_block=cb.hex(), merkle_root=info.merkle_root.hex(),
                address_mainnet=encode_segwit_address("bc", 2, info.merkle_root),
                address_regtest=encode_segwit_address("bcrt", 2, info.merkle_root))
    tag = name.split("-")[0].lower()

    for ht in (0x00, 0x81):
        tx = mk_tx()
        msg = p2mr_sighash(tx, [utxo], 0, leaf, info_["id"], ht)
        sig = key.sign(msg) + (bytes([ht]) if ht else b"")
        tx.wit.vtxinwit[0].scriptWitness.stack = [sig, leaf, cb]
        add(f"{tag}_valid_hashtype_{ht:02x}", f"{name}: valid signature, sighash type 0x{ht:02x}", info.scriptPubKey, tx,
            CONSENSUS, "OK", dict(meta, sighash=msg.hex(), hash_type=ht))
        if ht == 0:
            good_tx, good_sig, good_msg = tx, sig, msg

    tx = mk_tx(); tx.wit.vtxinwit[0].scriptWitness.stack = [other.sign(good_msg), leaf, cb]
    add(f"{tag}_forged_other_key", f"{name}: signature from a different key", info.scriptPubKey, tx, CONSENSUS, "PQ_SIG", meta)
    tx = mk_tx(); tx.wit.vtxinwit[0].scriptWitness.stack = [key.sign(p2mr_sighash(tx, [utxo], 0, leaf, 0)), leaf, cb]
    add(f"{tag}_wrong_key_version", f"{name}: signs the key_version=0 (Schnorr) message - cross-scheme replay", info.scriptPubKey, tx, CONSENSUS, "PQ_SIG", meta)
    tx = mk_tx(); tx.wit.vtxinwit[0].scriptWitness.stack = [good_sig[:-1], leaf, cb]
    add(f"{tag}_truncated_sig", f"{name}: signature one byte short", info.scriptPubKey, tx, CONSENSUS, "PQ_SIG_SIZE", meta)
    tx = mk_tx(); tx.wit.vtxinwit[0].scriptWitness.stack = [other.sign(good_msg), leaf, cb]
    add(f"{tag}_forged_pre_activation", f"{name}: forged, but P2MR not active -> unknown witness v2 = anyone-can-spend", info.scriptPubKey, tx, PRE_ACTIVATION, "OK", meta)
    add(f"{tag}_forged_p2mr_without_pqsig", f"{name}: forged, P2MR active but PQSIG not -> opcode is OP_SUCCESSx", info.scriptPubKey, tx, P2MR_ONLY, "OK", meta)
    # Encoding-strictness negative vectors (review response R4): portable for other implementations.
    flipped = bytearray(good_sig); flipped[len(flipped) // 2] ^= 0x01
    tx = mk_tx(); tx.wit.vtxinwit[0].scriptWitness.stack = [bytes(flipped), leaf, cb]
    add(f"{tag}_bitflip_sig", f"{name}: one bit flipped in the middle of a valid signature", info.scriptPubKey, tx, CONSENSUS, "PQ_SIG", meta)
    if tag == "falcon":
        assert good_sig[0] == 0x39 and good_sig[-1] == 0
        pad = bytearray(good_sig); pad[-1] = 0x01
        tx = mk_tx(); tx.wit.vtxinwit[0].scriptWitness.stack = [bytes(pad), leaf, cb]
        add("falcon_nonzero_padding", "Falcon-512 padded: non-zero byte in the zero padding after compressed s2", info.scriptPubKey, tx, CONSENSUS, "PQ_SIG", meta)
        hdr = bytearray(good_sig); hdr[0] = 0x29
        tx = mk_tx(); tx.wit.vtxinwit[0].scriptWitness.stack = [bytes(hdr), leaf, cb]
        add("falcon_bad_sig_header", "Falcon-512: signature header 0x29 (uncompressed format) instead of 0x39", info.scriptPubKey, tx, CONSENSUS, "PQ_SIG", meta)
    if tag == "ml":
        hint = bytearray(good_sig); hint[-1] = 81
        tx = mk_tx(); tx.wit.vtxinwit[0].scriptWitness.stack = [bytes(hint), leaf, cb]
        add("ml_bad_hint_count", "ML-DSA-44: hint count 81 > omega (80), malformed hint encoding", info.scriptPubKey, tx, CONSENSUS, "PQ_SIG", meta)

# --- generic P2MR rules ---
d0 = p2mr_construct([("only", CScript([OP_RETURN]))])
tx = mk_tx(); tx.wit.vtxinwit[0].scriptWitness.stack = [d0.leaves["only"][0], d0.control_block("only")]
add("p2mr_depth0_anyone_can_spend", "depth-zero tree succeeds without executing the (OP_RETURN) leaf (BIP-360 v0.12.0)", d0.scriptPubKey, tx, CONSENSUS, "OK")

t = p2mr_construct([("a", CScript([OP_TRUE])), ("b", CScript([OP_RETURN]))])
a, cba = t.leaves["a"][0], t.control_block("a")
tx = mk_tx(); tx.wit.vtxinwit[0].scriptWitness.stack = [a, cba]
add("p2mr_op_true_leaf", "depth-1 OP_TRUE leaf", t.scriptPubKey, tx, CONSENSUS, "OK")
tx = mk_tx(); tx.wit.vtxinwit[0].scriptWitness.stack = [a, bytes([cba[0] & 0xfe]) + cba[1:]]
add("p2mr_control_parity", "control byte low bit 0", t.scriptPubKey, tx, CONSENSUS, "P2MR_CONTROL_PARITY")
tx = mk_tx(); tx.wit.vtxinwit[0].scriptWitness.stack = [a, cba + b"\x00"]
add("p2mr_control_size", "control block 34 bytes", t.scriptPubKey, tx, CONSENSUS, "P2MR_WRONG_CONTROL_SIZE")
tx = mk_tx(); tx.wit.vtxinwit[0].scriptWitness.stack = [cba]
add("p2mr_one_element", "witness with a single element", t.scriptPubKey, tx, CONSENSUS, "P2MR_STACK_SIZE")
tx = mk_tx(); tx.wit.vtxinwit[0].scriptWitness.stack = [a, bytes([ANNEX_TAG])]
add("p2mr_two_elements_annex", "two elements, last is an annex", t.scriptPubKey, tx, CONSENSUS, "P2MR_STACK_SIZE")
tx = mk_tx(); tx.wit.vtxinwit[0].scriptWitness.stack = [a, cba, bytes([ANNEX_TAG, 1])]
add("p2mr_annex_ok", "annex is allowed by consensus (non-standard by policy)", t.scriptPubKey, tx, CONSENSUS, "OK")
tx = mk_tx(); tx.wit.vtxinwit[0].scriptWitness.stack = [a, cba[:1] + bytes(32)]
add("p2mr_bad_path", "wrong Merkle path", t.scriptPubKey, tx, CONSENSUS, "WITNESS_PROGRAM_MISMATCH")

big = p2mr_construct([("big", CScript([b"\x01" * 521, OP_DROP, OP_TRUE])), ("b", CScript([OP_RETURN]))])
tx = mk_tx(); tx.wit.vtxinwit[0].scriptWitness.stack = [big.leaves["big"][0], big.control_block("big")]
add("p2mr_push_521_no_pq_opcode", "521-byte push in a leaf without PQ opcodes keeps the 520-byte limit", big.scriptPubKey, tx, CONSENSUS, "PUSH_SIZE")

# P2TR leaf with OP_CHECKMLSIG stays OP_SUCCESS (PQ opcodes are only defined in P2MR)
ml = pq_keygen("ML-DSA-44")
tr = taproot_construct(NUMS, [("pq", CScript([ml.pubkey, OP_CHECKMLSIG]))])
lf = tr.leaves["pq"]
tx = mk_tx(); tx.wit.vtxinwit[0].scriptWitness.stack = [b"\x00" * 2420, lf.script, bytes([0xc0 + tr.negflag]) + tr.internal_pubkey + lf.merklebranch]
add("p2tr_pq_opcode_is_op_success", "OP_CHECKMLSIG inside a P2TR leaf is still OP_SUCCESSx (zero signature accepted)", tr.scriptPubKey, tx, CONSENSUS, "OK")

# Review response R1: large elements (> 520 bytes) may not be duplicated or hashed in PQ leaves,
# so one SLH-DSA signature can no longer be re-checked from in-script copies.
slh = pq_keygen("SLH-DSA-SHA2-128s")
loop = CScript([OP_DUP, slh.pubkey, OP_CHECKSLHSIGVERIFY] * 19 + [slh.pubkey, OP_CHECKSLHSIG])
lt = p2mr_construct([("loop", loop), ("b", CScript([OP_RETURN]))])
tx = mk_tx(); utxo = CTxOut(AMOUNT, lt.scriptPubKey)
sig = slh.sign(p2mr_sighash(tx, [utxo], 0, loop, 2))
tx.wit.vtxinwit[0].scriptWitness.stack = [sig, loop, lt.control_block("loop")]
add("p2mr_slh_sig_reuse_dup_banned", "OP_DUP of a 7856-byte SLH-DSA signature in a PQ leaf fails (was: 20 checks from one copy)", lt.scriptPubKey, tx, CONSENSUS, "PQ_LARGE_ELEMENT")
loop4 = CScript([slh.pubkey, OP_CHECKSLHSIGVERIFY] * 3 + [slh.pubkey, OP_CHECKSLHSIG])
lt4 = p2mr_construct([("loop", loop4), ("b", CScript([OP_RETURN]))])
tx = mk_tx(); utxo = CTxOut(AMOUNT, lt4.scriptPubKey)
sig = slh.sign(p2mr_sighash(tx, [utxo], 0, loop4, 2))
tx.wit.vtxinwit[0].scriptWitness.stack = [sig, sig, sig, sig, loop4, lt4.control_block("loop")]
add("p2mr_slh_4_checks_ok", "4 SLH-DSA checks, each with its own copy of the signature in the witness", lt4.scriptPubKey, tx, CONSENSUS, "OK")
hl = CScript([OP_SHA256, OP_DROP, slh.pubkey, OP_CHECKSLHSIG])
ht_ = p2mr_construct([("h", hl), ("b", CScript([OP_RETURN]))])
tx = mk_tx(); utxo = CTxOut(AMOUNT, ht_.scriptPubKey)
sig = slh.sign(p2mr_sighash(tx, [utxo], 0, hl, 2))
tx.wit.vtxinwit[0].scriptWitness.stack = [sig, b"\x42" * 521, hl, ht_.control_block("h")]
add("p2mr_large_element_hash_banned", "OP_SHA256 of a 521-byte element in a PQ leaf fails", ht_.scriptPubKey, tx, CONSENSUS, "PQ_LARGE_ELEMENT")
tx = mk_tx(); tx.wit.vtxinwit[0].scriptWitness.stack = [sig, b"\x42" * 520, hl, ht_.control_block("h")]
add("p2mr_520_element_hash_ok", "OP_SHA256 of a 520-byte element is still allowed in a PQ leaf", ht_.scriptPubKey, tx, CONSENSUS, "OK")
out = dict(version=1,
           description="PROTOTYPE pq-softfork: BIP-360 P2MR + PQ signature opcode consensus vectors. "
                       "Each vector: spend input 0 of 'tx' whose prevout is (scriptPubKey, spent_amount); verify with 'flags'. "
                       "expected = OK or the script error name.",
           liboqs="0.16.0", vectors=vectors)
paths = [os.path.join(HERE, "..", "test-vectors", "p2mr_pq_vectors.json"),
         os.path.join(HERE, "..", "bitcoin", "src", "test", "data", "p2mr_pq_vectors.json")]
for p in paths:
    with open(p, "w") as f:
        json.dump(out, f, indent=1)
print(f"wrote {len(vectors)} vectors -> {paths}")
