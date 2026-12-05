#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Helpers for Pay-to-Merkle-Root outputs (BIP 360) and tapscript leaf version 0xc2."""

from collections import namedtuple

from .messages import CTxInWitness
from .script import (
    CScript,
    OP_2,
    TaprootLeafInfo,
    TaprootSignatureHash,
    taproot_tree_helper,
)

# Tapscript leaf version whose signature opcodes read an algorithm flag from the public key.
LEAF_VERSION_TAPSCRIPT_PQ = 0xc2

# Algorithm flags that prefix a public key in leaf version 0xc2.
ALGO_SHRINCS = 0x01
ALGO_SCHNORR = 0x02

# Largest stack element in leaf version 0xc2.
MAX_PQ_TAPSCRIPT_ELEMENT_SIZE = 6000

# A P2MRInfo object has the following fields:
# - scriptPubKey: the scriptPubKey (witness v2 CScript)
# - merkle_root: the script tree's Merkle root, which is the witness program
# - leaves: a dict of name -> TaprootLeafInfo objects for all known leaves
P2MRInfo = namedtuple("P2MRInfo", "scriptPubKey,merkle_root,leaves")


def p2mr_construct(scripts):
    """Construct a P2MR output from a tree of scripts.

    scripts has the structure that taproot_construct accepts. A tree that is a
    single leaf has depth zero, and its output is anyone-can-spend.
    """
    ret, h = taproot_tree_helper(scripts)
    assert len(h) == 32, "P2MR requires a script tree with at least one leaf"
    leaves = dict((name, TaprootLeafInfo(script, version, merklebranch, leaf)) for name, version, script, merklebranch, leaf in ret)
    return P2MRInfo(CScript([OP_2, h]), h, leaves)


def p2mr_control_block(leaf):
    """The control block that spends through leaf: the control byte, then the Merkle path."""
    return bytes([leaf.version | 1]) + leaf.merklebranch


def p2mr_sighash(tx, spent_utxos, input_index, leaf, *, hash_type=0, annex=None, codeseparator_pos=0xffffffff):
    """The signature hash for spending input_index of tx through leaf.

    P2MR signs the BIP 342 script path message, so the leaf version is committed to.
    """
    return TaprootSignatureHash(tx, spent_utxos, hash_type, input_index, scriptpath=True, leaf_script=leaf.script, codeseparator_pos=codeseparator_pos, annex=annex, leaf_ver=leaf.version)


def p2mr_witness(leaf, stack, *, annex=None):
    """Build the witness that spends through leaf with the given initial stack."""
    wit = CTxInWitness()
    wit.scriptWitness.stack = list(stack) + [bytes(leaf.script), p2mr_control_block(leaf)]
    if annex is not None:
        wit.scriptWitness.stack.append(annex)
    return wit


def pq_pubkey(algo, key):
    """A public key as leaf version 0xc2 expects it: the algorithm flag, then the key."""
    return bytes([algo]) + key
