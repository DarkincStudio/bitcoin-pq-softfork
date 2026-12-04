#!/usr/bin/env python3
"""Check this prototype's P2MR construction (test_framework/p2mr.py) against the
official BIP-360 reference test vectors (bitcoin/bips bip-0360/ref-impl/common/tests/data)."""
import json, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "bitcoin", "test", "functional"))
from test_framework.p2mr import p2mr_construct, tapleaf_hash  # noqa: E402
from test_framework.segwit_addr import encode_segwit_address  # noqa: E402

def to_tree(node):
    if isinstance(node, dict):
        return (str(node["id"]), bytes.fromhex(node["script"]), node.get("leafVersion", 0xc0))
    return [to_tree(n) for n in node]

def leaf_order(node, out):
    if isinstance(node, dict):
        out.append(str(node["id"]))
    else:
        for n in node:
            leaf_order(n, out)
    return out

ok = fail = skip = 0
for fn in ("p2mr_construction.json", "p2mr_pqc_construction.json"):
    path = os.path.join(HERE, "..", "bips-ref", "bip-0360", "ref-impl", "common", "tests", "data", fn)
    for v in json.load(open(path))["test_vectors"]:
        g = v["given"]; tree = g.get("scriptTree")
        if not tree:
            skip += 1; print(f"SKIP {fn}:{v['id']} (error vector: {v['expected'].get('error')})"); continue
        info = p2mr_construct(to_tree(tree) if isinstance(tree, list) else [to_tree(tree)])
        exp = v["expected"]; inter = v["intermediary"]
        errs = []
        if info.merkle_root.hex() != inter["merkleRoot"]: errs.append("merkleRoot")
        if bytes(info.scriptPubKey).hex() != exp["scriptPubKey"]: errs.append("scriptPubKey")
        if encode_segwit_address("bc", 2, info.merkle_root) != exp["bip350Address"]: errs.append("address")
        order = leaf_order(tree, [])
        cbs = [info.control_block(n).hex() for n in order]
        if cbs != exp["scriptPathControlBlocks"]: errs.append("controlBlocks")
        lh = [tapleaf_hash(info.leaves[n][0], info.leaves[n][1]).hex() for n in order]
        if "leafHashes" in inter and lh != inter["leafHashes"]: errs.append("leafHashes")
        if errs: fail += 1; print(f"FAIL {fn}:{v['id']} {errs}")
        else: ok += 1; print(f"PASS {fn}:{v['id']}")
print(f"\n{ok} passed, {fail} failed, {skip} skipped")
sys.exit(1 if fail else 0)
