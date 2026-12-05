#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Generate src/test/data/shrincs_vectors.json, the SHRINCS verification vectors of the unit tests.

Usage: contrib/devtools/gen_shrincs_vectors.py <output json>

Signatures are produced, and every expected result is confirmed, by the Python reference
implementation of the draft SHRINCS BIP, vendored in test/functional/test_framework/shrincs.py.
The output is deterministic.
"""
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "test", "functional"))
from test_framework import shrincs as S  # noqa: E402

OUT = sys.argv[1]
vectors = []

def h(tag): return hashlib.sha256(tag.encode()).digest()

def add(comment, pubkey, msg, ctx, sig, expect):
    got = S.shrincs_verify(msg, sig, ctx, pubkey) if len(ctx) <= 255 else False
    assert got == expect, (comment, got, expect)
    vectors.append({"comment": comment, "pubkey": pubkey.hex(), "msg": msg.hex(), "ctx": ctx.hex(), "sig": sig.hex(), "valid": expect})

def keygen(tag, balanced, depth):
    seed = (h(tag + "/1") + h(tag + "/2"))[:48]
    res = S.shrincs_keygen(seed, bytes([1 if balanced else 0, depth]))
    assert not isinstance(res, S.Err)
    return res

def sign(msg, ctx, sk, ctr):
    sig = S.shrincs_sign(msg, ctx, sk, ctr, None)
    assert not isinstance(sig, S.Err)
    return sig

msg32 = h("message")

# 1. The valid-signature vectors published with the specification (test_vectors/signatures_valid.csv
#    there), recomputed from their inputs: (secret key, state counter) signing b"hello".
SPEC_UXMSS_6 = bytes.fromhex("9808b8a20a3985fe718939c9346d8965d46620508f040f53774de8070795a061759a6b5e090187b5ec68cd47e03b7339b001fdf281e15e0cdf8f43c54ebc8a96000608aaad9493ab2c607c3c3addfa746b6b")
SPEC_BXMSS_5 = bytes.fromhex("659f1db58b8e2d879fc3915ba778c93b62262cbc144bf4707d0705780ba2e2e8fd88bc133af444b91aa77bcd01bd27dda8750154f486a3e00a563d51d96729ad0105d5dab9e1d2e67006791e40f0a8e5f1a9")
spec_fingerprint = hashlib.sha256()
for i, (seckey, ctr) in enumerate([(SPEC_UXMSS_6, 0), (SPEC_UXMSS_6, 2), (SPEC_BXMSS_5, 22), (SPEC_UXMSS_6, None)]):
    spec_sig = sign(b"hello", b"", seckey, ctr)
    spec_fingerprint.update(spec_sig)
    add(f"specification vector {i + 1}", S.shrincs_pubkey_from_seckey(seckey), b"hello", b"", spec_sig, True)
# The four signatures are byte-identical to the published ones.
assert spec_fingerprint.hexdigest() == "bb1a2a99f4240f44f541cc8af4499ac0f1ff3a9bec2d5e5d68d5b086b4826118", spec_fingerprint.hexdigest()

# 2. Stateful signatures across tree shapes and depths.
sk_u, pk_u = keygen("uxmss-4", False, 4)
for ctr in range(5):
    add(f"unbalanced depth 4, counter {ctr}", pk_u, msg32, b"", sign(msg32, b"", sk_u, ctr), True)
sk_b, pk_b = keygen("bxmss-3", True, 3)
for ctr in (0, 5, 7):
    add(f"balanced depth 3, counter {ctr}", pk_b, msg32, b"", sign(msg32, b"", sk_b, ctr), True)
sk_b9, pk_b9 = keygen("bxmss-9", True, 9)
add("balanced depth 9, counter 300: two-byte leaf index", pk_b9, msg32, b"", sign(msg32, b"", sk_b9, 300), True)
sk_deep, pk_deep = keygen("uxmss-255", False, 255)
add("unbalanced depth 255, counter 0: smallest signature", pk_deep, msg32, b"", sign(msg32, b"", sk_deep, 0), True)
add("unbalanced depth 255, counter 100: leaf deeper than the index width", pk_deep, msg32, b"", sign(msg32, b"", sk_deep, 100), True)
sig_deepest = sign(msg32, b"", sk_deep, 254)
assert len(sig_deepest) == S.SHRINCS_SF_SIGNATURE_SIZE_MAX
add("unbalanced depth 255, counter 254: largest stateful signature, index 1", pk_deep, msg32, b"", sig_deepest, True)
add("unbalanced depth 255, counter 255: largest stateful signature, index 0", pk_deep, msg32, b"", sign(msg32, b"", sk_deep, 255), True)

# 3. Contexts and message lengths.
ctx = b"context"
sig_ctx = sign(msg32, ctx, sk_u, 1)
add("non-empty context", pk_u, msg32, ctx, sig_ctx, True)
add("signature checked under another context", pk_u, msg32, b"contexT", sig_ctx, False)
add("signature checked under the empty context", pk_u, msg32, b"", sig_ctx, False)
ctx255 = bytes(range(255))
add("255-byte context", pk_u, msg32, ctx255, sign(msg32, ctx255, sk_u, 2), True)
add("empty message", pk_u, b"", b"", sign(b"", b"", sk_u, 3), True)
long_msg = bytes(i % 251 for i in range(1000))
add("1000-byte message", pk_u, long_msg, b"", sign(long_msg, b"", sk_u, 0), True)
sl_ctx = sign(long_msg, ctx, sk_u, None)
add("stateless signature, context and 1000-byte message", pk_u, long_msg, ctx, sl_ctx, True)
add("stateless signature checked under the empty context", pk_u, long_msg, b"", sl_ctx, False)

# 4. Custom tree shapes: a verifier only climbs an authentication path, so any leaf position
#    with a consistent path verifies. These reach index values and depths that the two
#    standard shapes do not, including leaf indexes that use all 64 bits.
def custom(tag, leaf_depth, leaf_index, message, c=b""):
    seed = (h(tag + "/1") + h(tag + "/2"))[:48]
    sk_seed, sk_prf, pk_seed = seed[:16], seed[16:32], seed[32:48]
    sl_root = h(tag + "/sl")[:16]
    leaf_height = S.FXMSS_HEIGHT - leaf_depth
    node = S.wots_c_pubkey_gen(sk_seed, pk_seed, leaf_height, leaf_index, False, leaf_depth)
    auth = [h(f"{tag}/auth/{level}")[:16] for level in range(leaf_depth)]
    for level in range(leaf_depth):
        anc = leaf_index >> level
        parent = S.FxmssTree(leaf_height + level + 1, anc >> 1)
        node = S.H(pk_seed, parent, node + auth[level]) if anc % 2 == 0 else S.H(pk_seed, parent, auth[level] + node)
    sf_root = node
    bound = bytes([0, len(c)]) + c + sl_root + message
    R = S.PRF_msg_sf(sk_prf, pk_seed, leaf_height, leaf_index, bound)
    digest = S.H_msg_sf(R, pk_seed, sf_root, leaf_height, leaf_index, bound)
    wots = S.wots_c_sign(digest, sk_seed, pk_seed, leaf_height, leaf_index, False, leaf_depth)
    assert not isinstance(wots, S.Err)
    idx = leaf_index.to_bytes(S.ceildiv(min(leaf_depth, 64), 8))
    return pk_seed + sl_root + sf_root, bytes([leaf_height]) + R + idx + wots + b"".join(auth)

for depth, index in [(1, 0), (8, 0xa5), (9, 0x1ff), (33, 0x1_2345_6789), (63, 2**63 - 1), (64, 2**64 - 1), (64, 2**63), (65, 2**64 - 1), (70, 0x8000_0000_0000_0001), (200, 0xdead_beef_0123_4567), (255, 2**64 - 1)]:
    pk, sig = custom(f"custom-{depth}-{index}", depth, index, msg32)
    add(f"custom tree shape: leaf at depth {depth}, index {index:#x}", pk, msg32, b"", sig, True)

# 5. Invalid signatures derived from valid ones.
sig_u = sign(msg32, b"", sk_u, 2)           # leaf (1, height 252): depth 3, 1-byte index
sig_b = sign(msg32, b"", sk_b, 5)           # depth 3, index 5
sig_sl = sign(msg32, b"", sk_u, None)
assert len(sig_sl) == S.SHRINCS_SL_SIGNATURE_SIZE

def flip(b, pos, mask=1):
    b = bytearray(b)
    b[pos] ^= mask
    return bytes(b)

add("stateless signature", pk_u, msg32, b"", sig_sl, True)
add("message differs in one bit", pk_u, flip(msg32, 0), b"", sig_u, False)
add("message is one byte longer", pk_u, msg32 + b"\x00", b"", sig_u, False)
add("public seed differs", flip(pk_u, 0), msg32, b"", sig_u, False)
add("stateless root differs: stateful signatures are bound to it", flip(pk_u, 16), msg32, b"", sig_u, False)
add("stateful root differs", flip(pk_u, 47), msg32, b"", sig_u, False)
add("stateful root differs: stateless signatures are bound to it", flip(pk_u, 47), msg32, b"", sig_sl, False)
add("stateless root differs", flip(pk_u, 16), msg32, b"", sig_sl, False)
add("stateful: randomizer differs", pk_u, msg32, b"", flip(sig_u, 1), False)
add("stateful: leaf index differs", pk_b, msg32, b"", flip(sig_b, 17), False)
add("stateful: leaf index out of range for its depth", pk_b, msg32, b"", sig_b[:17] + b"\x08" + sig_b[18:], False)
add("stateful: grinding counter differs", pk_u, msg32, b"", flip(sig_u, 19), False)
add("stateful: first chain value differs", pk_u, msg32, b"", flip(sig_u, 20), False)
add("stateful: last chain value differs", pk_u, msg32, b"", flip(sig_u, 20 + 512 - 1, 0x80), False)
add("stateful: first authentication node differs", pk_u, msg32, b"", flip(sig_u, 20 + 512), False)
add("stateful: last byte differs", pk_u, msg32, b"", flip(sig_u, len(sig_u) - 1), False)
add("stateful: one byte short", pk_u, msg32, b"", sig_u[:-1], False)
add("stateful: one byte long", pk_u, msg32, b"", sig_u + b"\x00", False)
add("stateful: one authentication node short", pk_u, msg32, b"", sig_u[:-16], False)
add("stateful: one authentication node long", pk_u, msg32, b"", sig_u + bytes(16), False)
add("stateful: indicator names a shallower leaf", pk_u, msg32, b"", bytes([sig_u[0] + 1]) + sig_u[1:], False)
add("stateful: indicator names a deeper leaf", pk_u, msg32, b"", bytes([sig_u[0] - 1]) + sig_u[1:], False)
add("stateful: indicator of a stateless signature", pk_u, msg32, b"", b"\xff" + sig_u[1:], False)
add("stateful: indicator 254 with the smallest size but another key's leaf", pk_b, msg32, b"", sign(msg32, b"", sk_u, 0), False)
add("stateless: indicator of a stateful leaf", pk_u, msg32, b"", b"\xfe" + sig_sl[1:], False)
add("stateless: indicator zero", pk_u, msg32, b"", b"\x00" + sig_sl[1:], False)
add("stateless: randomizer differs", pk_u, msg32, b"", flip(sig_sl, 1), False)
add("stateless: first FORS preimage differs", pk_u, msg32, b"", flip(sig_sl, 17), False)
add("stateless: last FORS node differs", pk_u, msg32, b"", flip(sig_sl, 17 + 2240 - 1), False)
add("stateless: first hypertree chain value differs", pk_u, msg32, b"", flip(sig_sl, 17 + 2240), False)
add("stateless: last byte differs", pk_u, msg32, b"", flip(sig_sl, len(sig_sl) - 1), False)
for layer in range(5):
    add(f"stateless: authentication path of hypertree layer {layer} differs", pk_u, msg32, b"", flip(sig_sl, 17 + 2240 + layer * 704 + 560 + 5), False)
add("stateless: one byte short", pk_u, msg32, b"", sig_sl[:-1], False)
add("stateless: one byte long", pk_u, msg32, b"", sig_sl + b"\x00", False)
add("empty signature", pk_u, msg32, b"", b"", False)
add("signature is only an indicator byte", pk_u, msg32, b"", b"\xff", False)
add("signature is only a stateful indicator byte", pk_u, msg32, b"", b"\xfe", False)
add("all-zero signature of the smallest stateful size", pk_u, msg32, b"", bytes(548), False)
add("all-zero signature below the smallest stateful size", pk_u, msg32, b"", bytes(547), False)
add("signature for another key", pk_b, msg32, b"", sig_u, False)
add("public key one byte short", pk_u[:-1], msg32, b"", sig_u, False)
add("public key one byte long", pk_u + b"\x00", msg32, b"", sig_u, False)
add("empty public key", b"", msg32, b"", sig_u, False)
add("256-byte context", pk_u, msg32, bytes(256), sig_u, False)
pk, sig = custom("custom-out-of-range", 63, 2**63 - 1, msg32)
add("custom tree shape: valid at depth 63", pk, msg32, b"", sig, True)
add("custom tree shape: index bit 63 set at depth 63", pk, msg32, b"", sig[:17] + bytes([sig[17] | 0x80]) + sig[18:], False)

with open(OUT, "w") as fh:
    json.dump(vectors, fh, indent=0)
print(len(vectors), "vectors,", sum(v["valid"] for v in vectors), "valid ->", OUT, os.path.getsize(OUT), "bytes")
