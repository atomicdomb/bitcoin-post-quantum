#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test Pay-to-Merkle-Root outputs (BIP 360) and SHRINCS signatures in tapscript leaf version 0xc2.

Node 0 enforces the rules from genesis, which is the regtest default. Node 1 activates them
through version bits signalling, to test what the same transactions mean before activation.
The nodes are not connected: before activation they disagree about which blocks are valid.
"""

from test_framework import shrincs
from test_framework.blocktools import (
    add_witness_commitment,
    create_block,
    create_coinbase,
)
from test_framework.key import (
    compute_xonly_pubkey,
    generate_privkey,
    sign_schnorr,
)
from test_framework.messages import (
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
)
from test_framework.p2mr import (
    ALGO_SCHNORR,
    ALGO_SHRINCS,
    LEAF_VERSION_TAPSCRIPT_PQ,
    p2mr_construct,
    p2mr_sighash,
    p2mr_witness,
    pq_pubkey,
)
from test_framework.script import (
    CScript,
    OP_2,
    OP_CHECKSIG,
    OP_CHECKSIGADD,
    OP_NUMEQUAL,
    OP_RETURN,
    TaprootSignatureHash,
    taproot_construct,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
)
from test_framework.wallet import MiniWallet

# Regtest version bits periods are 144 blocks: the deployment is DEFINED in the first, STARTED in
# the second, LOCKED_IN in the third, and ACTIVE from the first block of the fourth.
ACTIVATION_HEIGHT = 432
AMOUNT = 100_000
FEE = 10_000


class ShrincsKey:
    """A SHRINCS test key that tracks its own state counter.

    The unbalanced tree of the given depth holds depth + 1 stateful leaves. The n-th
    stateful signature is 16 bytes larger than the one before it.
    """

    def __init__(self, seed, depth=40):
        keypair = shrincs.shrincs_keygen(seed, bytes([shrincs.FXMSS_SHAPE_UNBALANCED, depth]))
        assert not isinstance(keypair, shrincs.Err)
        self.seckey, self.pubkey = keypair
        self.counter = 0

    def sign(self, msg, *, stateless=False):
        """Sign msg with the next unused stateful leaf, or with the stateless component."""
        if stateless:
            state = None
        else:
            # Past its last leaf, shrincs_sign would silently fall back to the stateless path.
            assert shrincs.shrincs_sf_leaf_select(self.seckey[64:66], self.counter) is not None, "out of stateful leaves"
            state = self.counter
            self.counter += 1
        sig = shrincs.shrincs_sign(msg, b"", self.seckey, state, None)
        assert not isinstance(sig, shrincs.Err)
        return sig


class P2MRShrincsTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [
            ["-acceptnonstdtxn=0"],
            ["-acceptnonstdtxn=0", "-vbparams=pqscript:0:9999999999"],
        ]

    def setup_network(self):
        self.setup_nodes()

    def fund(self, node, wallet, script_pubkey):
        """Create a confirmed output to script_pubkey and return (outpoint, txout)."""
        res = wallet.send_to(from_node=node, scriptPubKey=script_pubkey, amount=AMOUNT)
        self.generate(wallet, 1, sync_fun=self.no_op)
        return COutPoint(int(res["txid"], 16), res["sent_vout"]), CTxOut(AMOUNT, script_pubkey)

    def spending_tx(self, outpoints):
        tx = CTransaction()
        tx.version = 2
        tx.vin = [CTxIn(outpoint) for outpoint in outpoints]
        tx.vout = [CTxOut(AMOUNT * len(outpoints) - FEE, self.sink)]
        tx.wit.vtxinwit = [CTxInWitness() for _ in outpoints]
        return tx

    def spend(self, node, wallet, info, leaf_name, make_stack):
        """Fund the P2MR output info and build a transaction spending it through one leaf.

        make_stack maps the signature hash to the initial stack of the leaf script.
        """
        outpoint, utxo = self.fund(node, wallet, info.scriptPubKey)
        tx = self.spending_tx([outpoint])
        leaf = info.leaves[leaf_name]
        tx.wit.vtxinwit[0] = p2mr_witness(leaf, make_stack(p2mr_sighash(tx, [utxo], 0, leaf)))
        return tx

    def submit_block(self, node, txs):
        """Mine a block with txs on top of node's tip and return the response of submitblock."""
        height = node.getblockcount() + 1
        block = create_block(int(node.getbestblockhash(), 16), create_coinbase(height), node.getblock(node.getbestblockhash())["time"] + 1, txlist=txs)
        add_witness_commitment(block)
        block.solve()
        return node.submitblock(block.serialize().hex())

    def assert_mempool_accepts(self, node, tx):
        res = node.testmempoolaccept([tx.serialize().hex()])[0]
        assert res["allowed"], res
        txid = node.sendrawtransaction(tx.serialize().hex())
        assert txid in node.getrawmempool()
        self.generate(node, 1, sync_fun=self.no_op)
        assert_equal(node.getrawmempool(), [])
        assert txid in node.getblock(node.getbestblockhash())["tx"]

    def assert_block_rejects(self, node, tx, reason):
        tip = node.getbestblockhash()
        res = self.submit_block(node, [tx])
        assert res is not None and reason in res, f"expected '{reason}', got {res}"
        assert_equal(node.getbestblockhash(), tip)

    def assert_block_accepts(self, node, tx):
        assert_equal(self.submit_block(node, [tx]), None)
        assert tx.txid_hex in node.getblock(node.getbestblockhash())["tx"]

    def run_test(self):
        active, inactive = self.nodes
        wallet = MiniWallet(active)
        self.generate(wallet, 120, sync_fun=self.no_op)
        self.sink = wallet.get_output_script()

        self.log.info("Generate SHRINCS and Schnorr test keys")
        hkey = ShrincsKey(bytes(range(48)))
        hkey2 = ShrincsKey(bytes(range(1, 49)))
        sec = generate_privkey()
        pub = compute_xonly_pubkey(sec)[0]

        shrincs_leaf = ("shrincs", CScript([pq_pubkey(ALGO_SHRINCS, hkey.pubkey), OP_CHECKSIG]), LEAF_VERSION_TAPSCRIPT_PQ)
        schnorr_leaf = ("schnorr", CScript([pub, OP_CHECKSIG]))
        both_leaf = ("both", CScript([pq_pubkey(ALGO_SCHNORR, pub), OP_CHECKSIG, pq_pubkey(ALGO_SHRINCS, hkey2.pubkey), OP_CHECKSIGADD, OP_2, OP_NUMEQUAL]), LEAF_VERSION_TAPSCRIPT_PQ)
        reserved_leaf = ("reserved", CScript([bytes([0x7f]) + hkey.pubkey, OP_CHECKSIG]), LEAF_VERSION_TAPSCRIPT_PQ)
        info = p2mr_construct([[shrincs_leaf, schnorr_leaf], [both_leaf, reserved_leaf]])

        self.log.info("The deployment is active from genesis by default, and signalled for when overridden")
        deployment = active.getdeploymentinfo()["deployments"]["pqscript"]
        assert_equal(deployment["type"], "bip9")
        assert_equal(deployment["active"], True)
        assert_equal(deployment["height"], 0)
        assert_equal(deployment["bip9"]["status"], "active")
        flags = active.getdeploymentinfo()["script_flags"]
        assert "P2MR" in flags and "TAPSCRIPT_PQ" in flags
        assert "pqscript" in active.getblocktemplate({"rules": ["segwit"]})["rules"]
        deployment = inactive.getdeploymentinfo()["deployments"]["pqscript"]
        assert_equal(deployment["active"], False)
        assert_equal(deployment["bip9"]["status"], "defined")
        flags = inactive.getdeploymentinfo()["script_flags"]
        assert "P2MR" not in flags and "TAPSCRIPT_PQ" not in flags

        self.log.info("A P2MR output is a witness v2 program with a bech32m address")
        decoded = active.decodescript(info.scriptPubKey.hex())
        assert_equal(decoded["type"], "witness_v2_p2mr")
        assert_equal(decoded["asm"], f"2 {info.merkle_root.hex()}")
        address = decoded["address"]
        assert address.startswith("bcrt1z")
        validated = active.validateaddress(address)
        assert validated["isvalid"]
        assert_equal(validated["scriptPubKey"], info.scriptPubKey.hex())
        assert_equal(validated["witness_version"], 2)
        assert_equal(validated["witness_program"], info.merkle_root.hex())

        self.log.info("Spend with a stateful SHRINCS signature")
        tx = self.spend(active, wallet, info, "shrincs", lambda msg: [hkey.sign(msg)])
        assert_equal(len(tx.wit.vtxinwit[0].scriptWitness.stack[0]), 548)
        self.assert_mempool_accepts(active, tx)

        self.log.info("Spend with a later, larger stateful SHRINCS signature")
        tx = self.spend(active, wallet, info, "shrincs", lambda msg: [hkey.sign(msg)])
        assert_equal(len(tx.wit.vtxinwit[0].scriptWitness.stack[0]), 564)
        self.assert_mempool_accepts(active, tx)

        self.log.info("Spend with a stateless SHRINCS signature")
        tx = self.spend(active, wallet, info, "shrincs", lambda msg: [hkey.sign(msg, stateless=True)])
        assert_equal(len(tx.wit.vtxinwit[0].scriptWitness.stack[0]), 5777)
        self.assert_mempool_accepts(active, tx)

        self.log.info("Spend through the Schnorr leaf of the same tree")
        tx = self.spend(active, wallet, info, "schnorr", lambda msg: [sign_schnorr(sec, msg)])
        self.assert_mempool_accepts(active, tx)

        self.log.info("Spend a 2-of-2 of a Schnorr key and a SHRINCS key")
        tx = self.spend(active, wallet, info, "both", lambda msg: [hkey2.sign(msg), sign_schnorr(sec, msg)])
        self.assert_mempool_accepts(active, tx)

        self.log.info("Spend two P2MR inputs in one transaction")
        (outpoint_a, utxo_a), (outpoint_b, utxo_b) = self.fund(active, wallet, info.scriptPubKey), self.fund(active, wallet, info.scriptPubKey)
        tx = self.spending_tx([outpoint_a, outpoint_b])
        leaf = info.leaves["shrincs"]
        for i in range(2):
            tx.wit.vtxinwit[i] = p2mr_witness(leaf, [hkey.sign(p2mr_sighash(tx, [utxo_a, utxo_b], i, leaf))])
        self.assert_mempool_accepts(active, tx)

        self.log.info("An invalid SHRINCS signature is rejected from the mempool and from blocks")
        tx = self.spend(active, wallet, info, "shrincs", lambda msg: [hkey.sign(bytes(32))])
        assert_raises_rpc_error(-26, "Invalid SHRINCS signature", active.sendrawtransaction, tx.serialize().hex())
        self.assert_block_rejects(active, tx, "block-script-verify-flag-failed (Invalid SHRINCS signature)")

        self.log.info("A SHRINCS signature does not survive a change to the transaction")
        tx = self.spend(active, wallet, info, "shrincs", lambda msg: [hkey.sign(msg)])
        tx.vout[0].nValue -= 1
        assert_raises_rpc_error(-26, "Invalid SHRINCS signature", active.sendrawtransaction, tx.serialize().hex())
        self.assert_block_rejects(active, tx, "block-script-verify-flag-failed (Invalid SHRINCS signature)")

        self.log.info("A missing signature is rejected")
        tx = self.spend(active, wallet, info, "both", lambda msg: [b"", sign_schnorr(sec, msg)])
        assert_raises_rpc_error(-26, "Script evaluated without error but finished with a false/empty top stack element", active.sendrawtransaction, tx.serialize().hex())
        self.assert_block_rejects(active, tx, "block-script-verify-flag-failed")

        self.log.info("A reserved algorithm flag is valid in a block, but not relayed")
        tx = self.spend(active, wallet, info, "reserved", lambda msg: [b"\x01"])
        assert_raises_rpc_error(-26, "Public key version reserved for soft-fork upgrades", active.sendrawtransaction, tx.serialize().hex())
        self.assert_block_accepts(active, tx)

        self.log.info("A script tree of depth zero is anyone-can-spend: valid in a block, but not relayed")
        single = p2mr_construct([shrincs_leaf])
        assert_equal(single.merkle_root, single.leaves["shrincs"].leaf_hash)
        tx = self.spend(active, wallet, single, "shrincs", lambda msg: [])
        assert_equal(tx.wit.vtxinwit[0].scriptWitness.stack[-1], bytes([LEAF_VERSION_TAPSCRIPT_PQ | 1]))
        assert_raises_rpc_error(-26, "bad-witness-nonstandard", active.sendrawtransaction, tx.serialize().hex())
        self.assert_block_accepts(active, tx)

        self.log.info("An annex is valid in a block, but not relayed")
        outpoint, utxo = self.fund(active, wallet, info.scriptPubKey)
        tx = self.spending_tx([outpoint])
        annex = bytes([0x50]) + b"annex"
        tx.wit.vtxinwit[0] = p2mr_witness(leaf, [hkey.sign(p2mr_sighash(tx, [utxo], 0, leaf, annex=annex))], annex=annex)
        assert_raises_rpc_error(-26, "bad-witness-nonstandard", active.sendrawtransaction, tx.serialize().hex())
        self.assert_block_accepts(active, tx)

        self.log.info("Leaf version 0xc2 verifies SHRINCS signatures in a P2TR script tree as well")
        tap = taproot_construct(pub, [shrincs_leaf, schnorr_leaf])
        tapleaf = tap.leaves["shrincs"]
        control = bytes([tapleaf.version + tap.negflag]) + tap.internal_pubkey + tapleaf.merklebranch
        outpoint, utxo = self.fund(active, wallet, tap.scriptPubKey)
        tx = self.spending_tx([outpoint])
        msg = TaprootSignatureHash(tx, [utxo], 0, 0, scriptpath=True, leaf_script=tapleaf.script, leaf_ver=tapleaf.version, codeseparator_pos=0xffffffff)
        tx.wit.vtxinwit[0].scriptWitness.stack = [bytes(548), bytes(tapleaf.script), control]
        assert_raises_rpc_error(-26, "Invalid SHRINCS signature", active.sendrawtransaction, tx.serialize().hex())
        tx.wit.vtxinwit[0].scriptWitness.stack[0] = hkey.sign(msg)
        self.assert_mempool_accepts(active, tx)

        self.log.info("Unspendable leaf scripts stay unspendable")
        dead = p2mr_construct([("dead", CScript([OP_RETURN]), LEAF_VERSION_TAPSCRIPT_PQ), schnorr_leaf])
        tx = self.spend(active, wallet, dead, "dead", lambda msg: [])
        self.assert_block_rejects(active, tx, "block-script-verify-flag-failed (OP_RETURN was encountered)")

        self.test_activation(inactive, info, hkey)

    def test_activation(self, node, info, hkey):
        wallet = MiniWallet(node)
        self.generate(wallet, 110, sync_fun=self.no_op)
        self.sink = wallet.get_output_script()
        leaf = info.leaves["shrincs"]

        def funded_spend(sig_for):
            outpoint, utxo = self.fund(node, wallet, info.scriptPubKey)
            tx = self.spending_tx([outpoint])
            tx.wit.vtxinwit[0] = p2mr_witness(leaf, [sig_for(p2mr_sighash(tx, [utxo], 0, leaf))])
            return tx

        self.log.info("Before activation, a P2MR spend is a spend of an unknown witness program")
        valid = funded_spend(hkey.sign)
        invalid_early = funded_spend(lambda msg: bytes(548))
        invalid_late = funded_spend(lambda msg: bytes(548))
        assert node.getblockcount() < ACTIVATION_HEIGHT - 3
        # Not relayed, whether or not its signature is valid.
        for tx in (valid, invalid_early):
            assert_raises_rpc_error(-26, "Witness version reserved for soft-fork upgrades", node.sendrawtransaction, tx.serialize().hex())
        # Valid in a block, whether or not its signature is valid.
        self.assert_block_accepts(node, invalid_early)

        self.log.info("The last block before activation still accepts an invalid signature, the first after does not")
        self.generate(node, ACTIVATION_HEIGHT - 2 - node.getblockcount(), sync_fun=self.no_op)
        assert_equal(node.getblockcount(), ACTIVATION_HEIGHT - 2)
        deployment = node.getdeploymentinfo()["deployments"]["pqscript"]
        assert not deployment["active"]
        assert_equal(deployment["bip9"]["status"], "locked_in")
        assert_equal(deployment["bip9"]["bit"], 3)
        assert "pqscript" not in node.getblocktemplate({"rules": ["segwit"]})["rules"]
        # The next block is not yet under the new rules, so the mempool still refuses the spend.
        assert_raises_rpc_error(-26, "Witness version reserved for soft-fork upgrades", node.sendrawtransaction, valid.serialize().hex())
        boundary = funded_spend(lambda msg: bytes(548))
        assert_equal(node.getblockcount(), ACTIVATION_HEIGHT - 1)
        # getdeploymentinfo reports a deployment as active when the next block is under its rules.
        assert node.getdeploymentinfo()["deployments"]["pqscript"]["active"]
        self.assert_block_rejects(node, boundary, "block-script-verify-flag-failed (Invalid SHRINCS signature)")
        self.assert_block_rejects(node, invalid_late, "block-script-verify-flag-failed (Invalid SHRINCS signature)")

        self.log.info("From activation on, the valid spend is relayed and mined")
        assert_raises_rpc_error(-26, "Invalid SHRINCS signature", node.sendrawtransaction, invalid_late.serialize().hex())
        self.assert_mempool_accepts(node, valid)
        assert_equal(node.getblockcount(), ACTIVATION_HEIGHT)
        deployment = node.getdeploymentinfo()["deployments"]["pqscript"]
        assert_equal(deployment["bip9"]["status"], "active")
        assert_equal(deployment["bip9"]["since"], ACTIVATION_HEIGHT)
        assert_equal(deployment["height"], ACTIVATION_HEIGHT)
        flags = node.getdeploymentinfo()["script_flags"]
        assert "P2MR" in flags and "TAPSCRIPT_PQ" in flags


if __name__ == '__main__':
    P2MRShrincsTest(__file__).main()
