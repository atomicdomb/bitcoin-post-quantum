#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Generate src/test/data/pq_script_vectors.json, the script validation vectors of the unit
tests for P2MR (BIP 360) and tapscript leaf version 0xc2.

Usage: contrib/devtools/gen_pq_script_vectors.py <output json>

Transactions are built and signed with the functional test framework. SHRINCS signatures come
from the reference implementation vendored in test/functional/test_framework/shrincs.py. Each
vector names the script error that validation of one input must end with. The output is
deterministic.
"""
import hashlib
import json
import os
import re
import sys

SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
sys.path.insert(0, os.path.join(SRC, "test", "functional"))
from test_framework import shrincs as S  # noqa: E402
from test_framework.key import compute_xonly_pubkey, sign_schnorr  # noqa: E402
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut  # noqa: E402
from test_framework.p2mr import ALGO_SCHNORR, ALGO_SHRINCS, LEAF_VERSION_TAPSCRIPT_PQ, p2mr_construct, p2mr_sighash, p2mr_witness, pq_pubkey  # noqa: E402
from test_framework.script import CScript, LEAF_VERSION_TAPSCRIPT, OP_1, OP_2, OP_CHECKSIG, OP_CHECKSIGADD, OP_CHECKSIGVERIFY, OP_DROP, OP_DUP, OP_EQUAL, OP_EQUALVERIFY, OP_HASH160, OP_NUMEQUAL, OP_RETURN, OP_SHA256, OP_SIZE, TaprootSignatureHash, hash160, taproot_construct  # noqa: E402

OUT = sys.argv[1]
ERR = dict(re.findall(r'case (SCRIPT_ERR_\w+):\s+return "([^"]+)";', open(os.path.join(SRC, "src/script/script_error.cpp")).read()))
OK = ERR["SCRIPT_ERR_OK"]

BASE = "P2SH,WITNESS,TAPROOT"
P2MR = BASE + ",P2MR"
PQ = P2MR + ",TAPSCRIPT_PQ"

def h(tag): return hashlib.sha256(tag.encode()).digest()

# Keys
sec = [h(f"pq_script/key/{i}") for i in range(3)]
pub = [compute_xonly_pubkey(s)[0] for s in sec]
def shrincs_key(tag, depth=60):
    res = S.shrincs_keygen((h(tag + "/1") + h(tag + "/2"))[:48], bytes([S.FXMSS_SHAPE_UNBALANCED, depth]))
    assert not isinstance(res, S.Err)
    return res
hsk, hpk = shrincs_key("pq_script/shrincs/0")
hsk2, hpk2 = shrincs_key("pq_script/shrincs/1")
_ctr = {}
def shrincs_sign(sk, msg, ctr="next"):
    """Sign statefully with a fresh counter per call, or statelessly with ctr=None."""
    if ctr == "next":
        ctr = _ctr.get(sk, 0)
        _ctr[sk] = ctr + 1
        # Past its last leaf, shrincs_sign would silently fall back to the stateless path.
        assert S.shrincs_sf_leaf_select(sk[64:66], ctr) is not None, "out of stateful leaves"
    sig = S.shrincs_sign(msg, b"", sk, ctr, None)
    assert not isinstance(sig, S.Err)
    return sig
def schnorr(i, msg, hash_type=0):
    return sign_schnorr(sec[i], msg, bytes(32)) + (bytes([hash_type]) if hash_type else b"")

SHRINCS_PK = pq_pubkey(ALGO_SHRINCS, hpk)
SHRINCS_PK2 = pq_pubkey(ALGO_SHRINCS, hpk2)
SCHNORR_PK = [pq_pubkey(ALGO_SCHNORR, p) for p in pub]

vectors = []
counter = [0]
def new_tx(spks, amounts=None):
    tx = CTransaction()
    tx.version = 2
    utxos = []
    for i, spk in enumerate(spks):
        counter[0] += 1
        tx.vin.append(CTxIn(COutPoint(int.from_bytes(h(f"pq_script/prevout/{counter[0]}"), "little"), i), b"", 0xfffffffd))
        utxos.append(CTxOut(100000 + counter[0], spk))
    tx.vout.append(CTxOut(90000, bytes.fromhex("00149b56225c85821fe9adb5abfded9ca33475130ce1")))
    tx.wit.vtxinwit = [CTxInWitness() for _ in spks]
    return tx, utxos

def emit(comment, tx, utxos, index, flags, error):
    assert error in ERR.values(), error
    vectors.append({"comment": comment, "tx": tx.serialize_with_witness().hex(), "prevouts": [u.serialize().hex() for u in utxos], "index": index, "flags": flags, "error": error})

def p2mr_case(comment, leaves, leaf_name, stack, flags=PQ, error=OK, *, annex=None, mutate=None):
    """Spend a P2MR output through one leaf. stack is a function of the sighash."""
    info = p2mr_construct(leaves)
    tx, utxos = new_tx([info.scriptPubKey])
    leaf = info.leaves[leaf_name]
    msg = p2mr_sighash(tx, utxos, 0, leaf, annex=annex)
    tx.wit.vtxinwit[0] = p2mr_witness(leaf, stack(msg, tx, utxos, leaf), annex=annex)
    if mutate:
        mutate(tx)
    emit(comment, tx, utxos, 0, flags, error)

OTHER = ("other", CScript([pub[2], OP_CHECKSIG]))                               # 0xc0 sibling leaf
def pq(name, script): return (name, CScript(script), LEAF_VERSION_TAPSCRIPT_PQ)
SHR = pq("shrincs", [SHRINCS_PK, OP_CHECKSIG])
SCH = pq("schnorr", [SCHNORR_PK[0], OP_CHECKSIG])

# ---- SHRINCS signatures in leaf version 0xc2 of a P2MR output
p2mr_case("P2MR, leaf 0xc2: stateful SHRINCS signature", [SHR, OTHER], "shrincs", lambda m, *a: [shrincs_sign(hsk, m)])
p2mr_case("P2MR, leaf 0xc2: stateless SHRINCS signature (5777-byte stack element)", [SHR, OTHER], "shrincs", lambda m, *a: [shrincs_sign(hsk, m, None)])
p2mr_case("P2MR, leaf 0xc2: stateful SHRINCS signature at depth 3 of the script tree", [[SHR, OTHER], [pq("a", [OP_1]), [pq("b", [OP_1]), pq("c", [OP_1])]]], "shrincs", lambda m, *a: [shrincs_sign(hsk, m)])
p2mr_case("P2MR, leaf 0xc2: SHRINCS signature with an annex, which the signature commits to", [SHR, OTHER], "shrincs", lambda m, *a: [shrincs_sign(hsk, m)], annex=bytes.fromhex("50aabbcc"))
def swap_annex(tx): tx.wit.vtxinwit[0].scriptWitness.stack[-1] = bytes.fromhex("50aabbcd")
p2mr_case("P2MR, leaf 0xc2: SHRINCS signature made for another annex", [SHR, OTHER], "shrincs", lambda m, *a: [shrincs_sign(hsk, m)], annex=bytes.fromhex("50aabbcc"), mutate=swap_annex, error=ERR["SCRIPT_ERR_SHRINCS_SIG"])
p2mr_case("P2MR, leaf 0xc2: SHRINCS signature over another message", [SHR, OTHER], "shrincs", lambda m, *a: [shrincs_sign(hsk, h("other message"))], error=ERR["SCRIPT_ERR_SHRINCS_SIG"])
p2mr_case("P2MR, leaf 0xc2: SHRINCS signature by another key", [SHR, OTHER], "shrincs", lambda m, *a: [shrincs_sign(hsk2, m)], error=ERR["SCRIPT_ERR_SHRINCS_SIG"])
p2mr_case("P2MR, leaf 0xc2: SHRINCS signature with a hash type byte appended", [SHR, OTHER], "shrincs", lambda m, *a: [shrincs_sign(hsk, m) + b"\x01"], error=ERR["SCRIPT_ERR_SHRINCS_SIG"])
def bump_output(tx): tx.vout[0].nValue -= 1
p2mr_case("P2MR, leaf 0xc2: output changed after SHRINCS signing", [SHR, OTHER], "shrincs", lambda m, *a: [shrincs_sign(hsk, m)], mutate=bump_output, error=ERR["SCRIPT_ERR_SHRINCS_SIG"])
p2mr_case("P2MR, leaf 0xc2: 547-byte signature for a SHRINCS key", [SHR, OTHER], "shrincs", lambda m, *a: [bytes(547)], error=ERR["SCRIPT_ERR_SHRINCS_SIG_SIZE"])
p2mr_case("P2MR, leaf 0xc2: 64-byte Schnorr signature for a SHRINCS key", [SHR, OTHER], "shrincs", lambda m, *a: [schnorr(0, m)], error=ERR["SCRIPT_ERR_SHRINCS_SIG_SIZE"])
p2mr_case("P2MR, leaf 0xc2: 5778-byte signature for a SHRINCS key", [SHR, OTHER], "shrincs", lambda m, *a: [b"\xff" + bytes(5777)], error=ERR["SCRIPT_ERR_SHRINCS_SIG_SIZE"])
p2mr_case("P2MR, leaf 0xc2: all-zero 548-byte signature for a SHRINCS key", [SHR, OTHER], "shrincs", lambda m, *a: [bytes(548)], error=ERR["SCRIPT_ERR_SHRINCS_SIG"])
p2mr_case("P2MR, leaf 0xc2: empty signature makes OP_CHECKSIG push false", [SHR, OTHER], "shrincs", lambda m, *a: [b""], error=ERR["SCRIPT_ERR_EVAL_FALSE"])
p2mr_case("P2MR, leaf 0xc2: empty signature fails OP_CHECKSIGVERIFY", [pq("v", [SHRINCS_PK, OP_CHECKSIGVERIFY, OP_1]), OTHER], "v", lambda m, *a: [b""], error=ERR["SCRIPT_ERR_CHECKSIGVERIFY"])
p2mr_case("P2MR, leaf 0xc2: SHRINCS signature with OP_CHECKSIGVERIFY", [pq("v", [SHRINCS_PK, OP_CHECKSIGVERIFY, OP_1]), OTHER], "v", lambda m, *a: [shrincs_sign(hsk, m)])

# ---- Schnorr signatures behind algorithm flag 0x02
p2mr_case("P2MR, leaf 0xc2: Schnorr signature, SIGHASH_DEFAULT", [SCH, OTHER], "schnorr", lambda m, *a: [schnorr(0, m)])
def schnorr_single(m, tx, utxos, leaf): return [schnorr(0, TaprootSignatureHash(tx, utxos, 3, 0, scriptpath=True, codeseparator_pos=0xffffffff, leaf_script=leaf.script, leaf_ver=leaf.version), 3)]
p2mr_case("P2MR, leaf 0xc2: Schnorr signature, SIGHASH_SINGLE", [SCH, OTHER], "schnorr", schnorr_single)
p2mr_case("P2MR, leaf 0xc2: Schnorr signature by another key", [SCH, OTHER], "schnorr", lambda m, *a: [schnorr(1, m)], error=ERR["SCRIPT_ERR_SCHNORR_SIG"])
p2mr_case("P2MR, leaf 0xc2: SHRINCS signature for a Schnorr key", [SCH, OTHER], "schnorr", lambda m, *a: [shrincs_sign(hsk, m)], error=ERR["SCRIPT_ERR_SCHNORR_SIG_SIZE"])
def schnorr_c0(m, tx, utxos, leaf): return [schnorr(0, TaprootSignatureHash(tx, utxos, 0, 0, scriptpath=True, codeseparator_pos=0xffffffff, leaf_script=leaf.script, leaf_ver=LEAF_VERSION_TAPSCRIPT))]
p2mr_case("P2MR, leaf 0xc2: Schnorr signature over the leaf version 0xc0 message", [SCH, OTHER], "schnorr", schnorr_c0, error=ERR["SCRIPT_ERR_SCHNORR_SIG"])
p2mr_case("P2MR, leaf 0xc2: bare 32-byte key has algorithm flag = its first byte, here reserved", [pq("bare", [bytes([0x03]) + pub[0][1:], OP_CHECKSIG]), OTHER], "bare", lambda m, *a: [schnorr(0, m)])

# ---- Algorithm flags and key sizes
p2mr_case("P2MR, leaf 0xc2: SHRINCS flag with a 32-byte key", [pq("k", [pq_pubkey(ALGO_SHRINCS, pub[0]), OP_CHECKSIG]), OTHER], "k", lambda m, *a: [schnorr(0, m)], error=ERR["SCRIPT_ERR_TAPSCRIPT_PQ_PUBKEY_SIZE"])
p2mr_case("P2MR, leaf 0xc2: SHRINCS flag with a 47-byte key and an empty signature", [pq("k", [pq_pubkey(ALGO_SHRINCS, hpk[:-1]), OP_CHECKSIG]), OTHER], "k", lambda m, *a: [b""], error=ERR["SCRIPT_ERR_TAPSCRIPT_PQ_PUBKEY_SIZE"])
p2mr_case("P2MR, leaf 0xc2: Schnorr flag with a 48-byte key", [pq("k", [pq_pubkey(ALGO_SCHNORR, hpk), OP_CHECKSIG]), OTHER], "k", lambda m, *a: [shrincs_sign(hsk, m)], error=ERR["SCRIPT_ERR_TAPSCRIPT_PQ_PUBKEY_SIZE"])
p2mr_case("P2MR, leaf 0xc2: Schnorr flag with no key", [pq("k", [bytes([ALGO_SCHNORR]), OP_CHECKSIG]), OTHER], "k", lambda m, *a: [b"\x01"], error=ERR["SCRIPT_ERR_TAPSCRIPT_PQ_PUBKEY_SIZE"])
p2mr_case("P2MR, leaf 0xc2: empty public key", [pq("k", [b"", OP_CHECKSIG]), OTHER], "k", lambda m, *a: [b"\x01"], error=ERR["SCRIPT_ERR_TAPSCRIPT_EMPTY_PUBKEY"])
for flag in (0x00, 0x03, 0xff):
    p2mr_case(f"P2MR, leaf 0xc2: reserved algorithm flag {flag:#04x} accepts any non-empty signature", [pq("k", [bytes([flag]) + hpk, OP_CHECKSIG]), OTHER], "k", lambda m, *a: [b"\x01"])
p2mr_case("P2MR, leaf 0xc2: reserved algorithm flag is discouraged by policy", [pq("k", [bytes([0x03]) + hpk, OP_CHECKSIG]), OTHER], "k", lambda m, *a: [b"\x01"], flags=PQ + ",DISCOURAGE_UPGRADABLE_PUBKEYTYPE", error=ERR["SCRIPT_ERR_DISCOURAGE_UPGRADABLE_PUBKEYTYPE"])
p2mr_case("P2MR, leaf 0xc2: reserved algorithm flag with an empty signature pushes false", [pq("k", [bytes([0x03]) + hpk, OP_CHECKSIG]), OTHER], "k", lambda m, *a: [b""], error=ERR["SCRIPT_ERR_EVAL_FALSE"])
p2mr_case("P2MR, leaf 0xc2: three signatures for reserved keys exceed the validation weight budget", [pq("k", [bytes([3]), OP_CHECKSIGVERIFY, bytes([3]), OP_CHECKSIGVERIFY, bytes([3]), OP_CHECKSIG]), OTHER], "k", lambda m, *a: [b"\x01"] * 3, error=ERR["SCRIPT_ERR_TAPSCRIPT_VALIDATION_WEIGHT"])

# ---- Combining algorithms
MIXED = pq("mixed", [SCHNORR_PK[0], OP_CHECKSIG, SHRINCS_PK, OP_CHECKSIGADD, OP_2, OP_NUMEQUAL])
p2mr_case("P2MR, leaf 0xc2: 2-of-2 of a Schnorr key and a SHRINCS key", [MIXED, OTHER], "mixed", lambda m, *a: [shrincs_sign(hsk, m), schnorr(0, m)])
p2mr_case("P2MR, leaf 0xc2: 2-of-2 with the SHRINCS signature missing", [MIXED, OTHER], "mixed", lambda m, *a: [b"", schnorr(0, m)], error=ERR["SCRIPT_ERR_EVAL_FALSE"])
p2mr_case("P2MR, leaf 0xc2: 2-of-2 with the signatures in each other's place", [MIXED, OTHER], "mixed", lambda m, *a: [schnorr(0, m), shrincs_sign(hsk, m)], error=ERR["SCRIPT_ERR_SCHNORR_SIG_SIZE"])
ONEOF = pq("oneof", [SCHNORR_PK[0], OP_CHECKSIG, SHRINCS_PK, OP_CHECKSIGADD, SHRINCS_PK2, OP_CHECKSIGADD, OP_1, OP_NUMEQUAL])
p2mr_case("P2MR, leaf 0xc2: 1-of-3, signed by the second SHRINCS key alone", [ONEOF, OTHER], "oneof", lambda m, *a: [shrincs_sign(hsk2, m), b"", b""])
p2mr_case("P2MR, leaf 0xc0 beside a 0xc2 leaf: Schnorr signature with a bare 32-byte key", [SHR, OTHER], "other", lambda m, *a: [schnorr(2, m)])

# ---- Stack element size
BIG = pq("big", [OP_SIZE, OP_DROP, OP_DROP, OP_1])
p2mr_case("P2MR, leaf 0xc2: 6000-byte witness stack element", [BIG, OTHER], "big", lambda m, *a: [bytes(6000)])
p2mr_case("P2MR, leaf 0xc2: 6001-byte witness stack element", [BIG, OTHER], "big", lambda m, *a: [bytes(6001)], error=ERR["SCRIPT_ERR_PUSH_SIZE"])
p2mr_case("P2MR, leaf 0xc2: 6000-byte element duplicated and hashed", [pq("h", [OP_DUP, OP_SHA256, OP_DROP, OP_SHA256, hashlib.sha256(bytes(6000)).digest(), OP_EQUALVERIFY, OP_1]), OTHER], "h", lambda m, *a: [bytes(6000)])
p2mr_case("P2MR, leaf 0xc2: 600-byte push inside the script", [pq("p", [bytes(600), OP_DROP, OP_1]), OTHER], "p", lambda m, *a: [])
p2mr_case("P2MR, leaf 0xc2: 6001-byte push inside the script", [pq("p", [bytes(6001), OP_DROP, OP_1]), OTHER], "p", lambda m, *a: [], error=ERR["SCRIPT_ERR_PUSH_SIZE"])
p2mr_case("P2MR, leaf 0xc0: 521-byte witness stack element", [("big", CScript([OP_DROP, OP_1])), OTHER], "big", lambda m, *a: [bytes(521)], error=ERR["SCRIPT_ERR_PUSH_SIZE"])
p2mr_case("P2MR, leaf 0xc0: 520-byte witness stack element", [("big", CScript([OP_DROP, OP_1])), OTHER], "big", lambda m, *a: [bytes(520)])

# ---- Activation: what the same spends mean without the new flags
p2mr_case("leaf 0xc2 without TAPSCRIPT_PQ is an unknown leaf version: garbage signature accepted", [SHR, OTHER], "shrincs", lambda m, *a: [b"garbage"], flags=P2MR)
p2mr_case("leaf 0xc2 without TAPSCRIPT_PQ is discouraged by policy", [SHR, OTHER], "shrincs", lambda m, *a: [shrincs_sign(hsk, m)], flags=P2MR + ",DISCOURAGE_UPGRADABLE_TAPROOT_VERSION", error=ERR["SCRIPT_ERR_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION"])
p2mr_case("witness v2 without P2MR is an unknown witness program: invalid SHRINCS signature accepted", [SHR, OTHER], "shrincs", lambda m, *a: [bytes(548)], flags=BASE + ",TAPSCRIPT_PQ")
def break_path(tx): tx.wit.vtxinwit[0].scriptWitness.stack[-1] = tx.wit.vtxinwit[0].scriptWitness.stack[-1][:-1] + b"\x00"
p2mr_case("witness v2 without P2MR: broken Merkle path accepted", [SHR, OTHER], "shrincs", lambda m, *a: [shrincs_sign(hsk, m)], flags=BASE, mutate=break_path)
p2mr_case("witness v2 without P2MR is discouraged by policy", [SHR, OTHER], "shrincs", lambda m, *a: [shrincs_sign(hsk, m)], flags=BASE + ",DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM", error=ERR["SCRIPT_ERR_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM"])
p2mr_case("P2MR: broken Merkle path", [SHR, OTHER], "shrincs", lambda m, *a: [shrincs_sign(hsk, m)], mutate=break_path, error=ERR["SCRIPT_ERR_WITNESS_PROGRAM_MISMATCH"])

# ---- Script trees of depth zero and unknown leaf versions
p2mr_case("P2MR: depth-zero tree is anyone-can-spend, its OP_RETURN script is not executed", [("only", CScript([OP_RETURN]))], "only", lambda m, *a: [])
p2mr_case("P2MR: depth-zero tree with a SHRINCS leaf needs no signature", [SHR], "shrincs", lambda m, *a: [])
p2mr_case("P2MR: unknown leaf version 0xc4 is unencumbered", [("u", CScript([OP_RETURN]), 0xc4), OTHER], "u", lambda m, *a: [])
p2mr_case("P2MR: unknown leaf version 0xc4 is discouraged by policy", [("u", CScript([OP_RETURN]), 0xc4), OTHER], "u", lambda m, *a: [], flags=PQ + ",DISCOURAGE_UPGRADABLE_TAPROOT_VERSION", error=ERR["SCRIPT_ERR_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION"])
def clear_low_bit(tx):
    cb = tx.wit.vtxinwit[0].scriptWitness.stack[-1]
    tx.wit.vtxinwit[0].scriptWitness.stack[-1] = bytes([cb[0] & 0xfe]) + cb[1:]
p2mr_case("P2MR, leaf 0xc2: control byte 0xc2, with its lowest bit clear", [SHR, OTHER], "shrincs", lambda m, *a: [shrincs_sign(hsk, m)], mutate=clear_low_bit, error=ERR["SCRIPT_ERR_P2MR_CONTROL_BYTE"])

# ---- P2SH-wrapped witness v2 is not P2MR
def p2sh_wrapped():
    info = p2mr_construct([SHR, OTHER])
    redeem = info.scriptPubKey
    tx, utxos = new_tx([CScript([OP_HASH160, hash160(redeem), OP_EQUAL])])
    tx.vin[0].scriptSig = CScript([bytes(redeem)])
    tx.wit.vtxinwit[0] = p2mr_witness(info.leaves["shrincs"], [bytes(548)])
    emit("P2SH-wrapped witness v2 program is not P2MR: invalid signature accepted", tx, utxos, 0, PQ, OK)
p2sh_wrapped()

# ---- Leaf version 0xc2 in a P2TR script tree
def p2tr_case(comment, stack, flags=PQ, error=OK):
    info = taproot_construct(pub[1], [SHR, OTHER])
    leaf = info.leaves["shrincs"]
    tx, utxos = new_tx([info.scriptPubKey])
    msg = TaprootSignatureHash(tx, utxos, 0, 0, scriptpath=True, codeseparator_pos=0xffffffff, leaf_script=leaf.script, leaf_ver=leaf.version)
    tx.wit.vtxinwit[0].scriptWitness.stack = stack(msg) + [bytes(leaf.script), bytes([leaf.version + info.negflag]) + info.internal_pubkey + leaf.merklebranch]
    emit(comment, tx, utxos, 0, flags, error)
p2tr_case("P2TR, leaf 0xc2: stateful SHRINCS signature", lambda m: [shrincs_sign(hsk, m)])
p2tr_case("P2TR, leaf 0xc2: SHRINCS signature over another message", lambda m: [shrincs_sign(hsk, h("x"))], error=ERR["SCRIPT_ERR_SHRINCS_SIG"])
p2tr_case("P2TR, leaf 0xc2 without TAPSCRIPT_PQ is an unknown leaf version", lambda m: [b"garbage"], flags=BASE)
p2tr_case("P2TR, leaf 0xc2 with P2MR alone is still an unknown leaf version", lambda m: [b"garbage"], flags=P2MR)

# ---- A SHRINCS signature is bound to its input and its leaf
def two_inputs():
    info = p2mr_construct([SHR, pq("shrincs_b", [SHRINCS_PK, OP_CHECKSIGVERIFY, OP_1])])
    tx, utxos = new_tx([info.scriptPubKey, info.scriptPubKey])
    la, lb = info.leaves["shrincs"], info.leaves["shrincs_b"]
    sig0 = shrincs_sign(hsk, p2mr_sighash(tx, utxos, 0, la))
    sig1 = shrincs_sign(hsk, p2mr_sighash(tx, utxos, 1, lb))
    tx.wit.vtxinwit = [p2mr_witness(la, [sig0]), p2mr_witness(lb, [sig1])]
    emit("two P2MR inputs with one SHRINCS key: input 0", tx, utxos, 0, PQ, OK)
    emit("two P2MR inputs with one SHRINCS key: input 1, through another leaf", tx, utxos, 1, PQ, OK)
    tx.wit.vtxinwit = [p2mr_witness(la, [sig1]), p2mr_witness(lb, [sig0])]
    emit("two P2MR inputs: signature of input 1 used for input 0", tx, utxos, 0, PQ, ERR["SCRIPT_ERR_SHRINCS_SIG"])
    tx.wit.vtxinwit = [p2mr_witness(lb, [sig0]), p2mr_witness(lb, [sig1])]
    emit("two P2MR inputs: signature for one leaf used through another leaf", tx, utxos, 0, PQ, ERR["SCRIPT_ERR_SHRINCS_SIG"])
two_inputs()

with open(OUT, "w") as fh:
    json.dump(vectors, fh, indent=0)
print(len(vectors), "vectors ->", OUT, os.path.getsize(OUT), "bytes")
