// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <test/data/bip360_p2mr_construction.json.h>
#include <test/data/bip360_p2mr_spending.json.h>
#include <test/data/pq_script_vectors.json.h>

#include <addresstype.h>
#include <chainparams.h>
#include <common/args.h>
#include <consensus/params.h>
#include <key_io.h>
#include <policy/policy.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <script/sigcache.h>
#include <script/solver.h>
#include <streams.h>
#include <test/util/json.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <util/chaintype.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <univalue.h>

#include <map>
#include <string>
#include <utility>
#include <vector>

script_verify_flags ParseScriptFlags(std::string strFlags);

BOOST_FIXTURE_TEST_SUITE(p2mr_tests, BasicTestingSetup)

namespace {

const script_verify_flags BASE_FLAGS{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_TAPROOT};
const script_verify_flags PQ_FLAGS{BASE_FLAGS | SCRIPT_VERIFY_P2MR | SCRIPT_VERIFY_TAPSCRIPT_PQ};

CTransaction TxFromHex(const std::string& hex)
{
    CMutableTransaction mtx;
    SpanReader{ParseHex(hex)} >> TX_WITH_WITNESS(mtx);
    return CTransaction{mtx};
}

CScript ScriptFromHex(const std::string& hex)
{
    const std::vector<unsigned char> bytes{ParseHex(hex)};
    return CScript{bytes.begin(), bytes.end()};
}

CTxOut TxOutFromHex(const std::string& hex)
{
    CTxOut txout;
    SpanReader{ParseHex(hex)} >> txout;
    return txout;
}

/** Validate one input of tx, with and without the signature cache, which must agree. */
ScriptError VerifyInput(const CTransaction& tx, const std::vector<CTxOut>& prevouts, size_t index, script_verify_flags flags)
{
    BOOST_REQUIRE_EQUAL(prevouts.size(), tx.vin.size());
    BOOST_REQUIRE_LT(index, tx.vin.size());
    PrecomputedTransactionData txdata;
    txdata.Init(tx, std::vector<CTxOut>{prevouts});

    ScriptError err;
    const TransactionSignatureChecker checker{&tx, static_cast<unsigned int>(index), prevouts[index].nValue, txdata, MissingDataBehavior::ASSERT_FAIL};
    const bool ok{VerifyScript(tx.vin[index].scriptSig, prevouts[index].scriptPubKey, &tx.vin[index].scriptWitness, flags, checker, &err)};
    BOOST_CHECK_EQUAL(ok, err == SCRIPT_ERR_OK);

    // Twice through a caching checker: the first run fills the cache, the second reads it.
    SignatureCache cache{DEFAULT_SIGNATURE_CACHE_BYTES};
    for (int i = 0; i < 2; ++i) {
        ScriptError cached_err;
        const CachingTransactionSignatureChecker cached{&tx, static_cast<unsigned int>(index), prevouts[index].nValue, /*storeIn=*/true, cache, txdata};
        VerifyScript(tx.vin[index].scriptSig, prevouts[index].scriptPubKey, &tx.vin[index].scriptWitness, flags, cached, &cached_err);
        BOOST_CHECK_EQUAL(ScriptErrorString(cached_err), ScriptErrorString(err));
    }
    return err;
}

struct TreeLeaf {
    int id;
    uint8_t version;
    uint256 hash;
    std::vector<unsigned char> path; //!< Merkle path, from the leaf towards the root
};

/** Hash a script tree as given in the BIP 360 vectors: a leaf object, or a two-element array. */
uint256 HashTree(const UniValue& node, std::vector<TreeLeaf>& leaves)
{
    if (node.isObject()) {
        const uint8_t version{static_cast<uint8_t>(node["leafVersion"].getInt<int>())};
        const uint256 hash{ComputeTapleafHash(version, ParseHex(node["script"].get_str()))};
        leaves.push_back({node["id"].getInt<int>(), version, hash, {}});
        return hash;
    }
    BOOST_REQUIRE(node.isArray() && node.size() == 2);
    std::vector<TreeLeaf> left, right;
    const uint256 left_hash{HashTree(node[0], left)};
    const uint256 right_hash{HashTree(node[1], right)};
    for (TreeLeaf& leaf : left) leaf.path.insert(leaf.path.end(), right_hash.begin(), right_hash.end());
    for (TreeLeaf& leaf : right) leaf.path.insert(leaf.path.end(), left_hash.begin(), left_hash.end());
    leaves.insert(leaves.end(), left.begin(), left.end());
    leaves.insert(leaves.end(), right.begin(), right.end());
    return ComputeTapbranchHash(left_hash, right_hash);
}

} // namespace

BOOST_AUTO_TEST_CASE(bip360_construction_vectors)
{
    UniValue root;
    BOOST_REQUIRE(root.read(json_tests::bip360_p2mr_construction));
    size_t constructed{0};
    for (const UniValue& test : root["test_vectors"].getValues()) {
        const UniValue& expected{test["expected"]};
        // Vectors that expect an error describe misuse of a construction API, which does not exist here.
        if (expected.exists("error")) continue;
        const std::string id{test["id"].get_str()};

        std::vector<TreeLeaf> leaves;
        const uint256 merkle_root{HashTree(test["given"]["scriptTree"], leaves)};
        BOOST_CHECK_EQUAL(HexStr(merkle_root), test["intermediary"]["merkleRoot"].get_str());

        const CScript script_pubkey{CScript{} << OP_2 << ToByteVector(merkle_root)};
        BOOST_CHECK_EQUAL(HexStr(script_pubkey), expected["scriptPubKey"].get_str());

        std::vector<std::vector<unsigned char>> solutions;
        BOOST_CHECK(Solver(script_pubkey, solutions) == TxoutType::WITNESS_V2_P2MR);
        BOOST_REQUIRE_EQUAL(solutions.size(), 1U);
        BOOST_CHECK(solutions[0] == ToByteVector(merkle_root));

        // The address is the bech32m encoding of witness version 2, and decodes to the same script.
        CTxDestination dest;
        BOOST_CHECK(ExtractDestination(script_pubkey, dest));
        BOOST_CHECK(IsValidDestination(dest));
        BOOST_CHECK_EQUAL(EncodeDestination(dest), expected["bip350Address"].get_str());
        BOOST_CHECK(GetScriptForDestination(DecodeDestination(expected["bip350Address"].get_str())) == script_pubkey);

        const UniValue& leaf_hashes{test["intermediary"]["leafHashes"]};
        const UniValue& control_blocks{expected["scriptPathControlBlocks"]};
        BOOST_REQUIRE_EQUAL(leaves.size(), leaf_hashes.size());
        BOOST_REQUIRE_EQUAL(leaves.size(), control_blocks.size());
        for (size_t i = 0; i < leaves.size(); ++i) {
            BOOST_CHECK_MESSAGE(leaves[i].id == static_cast<int>(i), id);
            BOOST_CHECK_EQUAL(HexStr(leaves[i].hash), leaf_hashes[i].get_str());
            std::vector<unsigned char> control{static_cast<unsigned char>(leaves[i].version | 1)};
            control.insert(control.end(), leaves[i].path.begin(), leaves[i].path.end());
            BOOST_CHECK_EQUAL(HexStr(control), control_blocks[i].get_str());
            BOOST_CHECK(ComputeP2MRMerkleRoot(control, leaves[i].hash) == merkle_root);
        }
        ++constructed;
    }
    BOOST_CHECK_GE(constructed, 7U);
}

BOOST_AUTO_TEST_CASE(bip360_spending_vectors)
{
    UniValue root;
    BOOST_REQUIRE(root.read(json_tests::bip360_p2mr_spending));

    size_t inputs{0};
    for (const UniValue& group : root["scriptPathSpending"].getValues()) {
        const CTransaction tx{TxFromHex(group["auxiliary"]["fullySignedTx"].get_str())};
        std::vector<CTxOut> prevouts;
        for (const UniValue& utxo : group["given"]["utxosSpent"].getValues()) {
            prevouts.emplace_back(utxo["amountSats"].getInt<CAmount>(), ScriptFromHex(utxo["scriptPubKey"].get_str()));
        }
        for (const UniValue& input : group["inputSpending"].getValues()) {
            const size_t index{input["given"]["txinIndex"].getInt<size_t>()};
            const std::string comment{input["comment"].get_str()};

            // The witness is the one the vector expects.
            const UniValue& witness{input["expected"]["witness"]};
            BOOST_REQUIRE_EQUAL(tx.vin[index].scriptWitness.stack.size(), witness.size());
            for (size_t i = 0; i < witness.size(); ++i) {
                BOOST_CHECK_EQUAL(HexStr(tx.vin[index].scriptWitness.stack[i]), witness[i].get_str());
            }

            BOOST_CHECK_MESSAGE(VerifyInput(tx, prevouts, index, PQ_FLAGS) == SCRIPT_ERR_OK, comment);
            BOOST_CHECK_MESSAGE(VerifyInput(tx, prevouts, index, BASE_FLAGS | SCRIPT_VERIFY_P2MR) == SCRIPT_ERR_OK, comment);
            // P2MR is a soft fork: what it accepts was valid before.
            BOOST_CHECK_MESSAGE(VerifyInput(tx, prevouts, index, BASE_FLAGS) == SCRIPT_ERR_OK, comment);
            ++inputs;
        }
    }
    BOOST_CHECK_GE(inputs, 12U);

    const std::map<std::string, ScriptError> errors{
        {"invalid signature", SCRIPT_ERR_SCHNORR_SIG},
        {"witness program mismatch", SCRIPT_ERR_WITNESS_PROGRAM_MISMATCH},
        {"invalid control byte", SCRIPT_ERR_P2MR_CONTROL_BYTE},
        {"fewer than two witness elements", SCRIPT_ERR_P2MR_WITNESS_SIZE},
        {"annex with fewer than two remaining witness elements", SCRIPT_ERR_P2MR_WITNESS_SIZE},
        {"invalid control block size", SCRIPT_ERR_P2MR_WRONG_CONTROL_SIZE},
        {"empty witness", SCRIPT_ERR_WITNESS_PROGRAM_WITNESS_EMPTY},
        {"invalid hash type", SCRIPT_ERR_SCHNORR_SIG_HASHTYPE},
    };
    size_t invalid{0};
    for (const UniValue& test : root["invalidSpending"].getValues()) {
        const std::string id{test["id"].get_str()};
        const CTransaction tx{TxFromHex(test["given"]["rawTx"].get_str())};
        const UniValue& utxo{test["given"]["utxoSpent"]};
        const std::vector<CTxOut> prevouts{CTxOut{utxo["amountSats"].getInt<CAmount>(), ScriptFromHex(utxo["scriptPubKey"].get_str())}};

        const auto expected{errors.find(test["expected"]["error"].get_str())};
        BOOST_REQUIRE_MESSAGE(expected != errors.end(), id << ": unknown expected error " << test["expected"]["error"].get_str());
        const ScriptError err{VerifyInput(tx, prevouts, 0, PQ_FLAGS)};
        BOOST_CHECK_MESSAGE(err == expected->second, id << ": got " << ScriptErrorString(err) << ", expected " << ScriptErrorString(expected->second));
        ++invalid;
    }
    BOOST_CHECK_GE(invalid, 10U);
}

// Spends of P2MR outputs and of tapscript leaf version 0xc2, signed with SHRINCS and Schnorr keys.
BOOST_AUTO_TEST_CASE(pq_script_vectors)
{
    const UniValue tests{read_json(json_tests::pq_script_vectors)};
    size_t valid{0}, invalid{0};
    for (const UniValue& test : tests.getValues()) {
        const std::string comment{test["comment"].get_str()};
        const CTransaction tx{TxFromHex(test["tx"].get_str())};
        std::vector<CTxOut> prevouts;
        for (const UniValue& prevout : test["prevouts"].getValues()) prevouts.push_back(TxOutFromHex(prevout.get_str()));
        const size_t index{test["index"].getInt<size_t>()};
        const script_verify_flags flags{ParseScriptFlags(test["flags"].get_str())};

        const ScriptError err{VerifyInput(tx, prevouts, index, flags)};
        BOOST_CHECK_MESSAGE(ScriptErrorString(err) == test["error"].get_str(), comment << ": got \"" << ScriptErrorString(err) << "\", expected \"" << test["error"].get_str() << "\"");

        if (err == SCRIPT_ERR_OK) {
            ++valid;
            // Both rule sets are soft forks: a spend they accept is also valid without them,
            // unless a flag that only discourages upgradable features objects.
            const script_verify_flags consensus_flags{flags & PQ_FLAGS};
            for (const script_verify_flags removed : {script_verify_flags{SCRIPT_VERIFY_TAPSCRIPT_PQ}, script_verify_flags{SCRIPT_VERIFY_P2MR}, SCRIPT_VERIFY_P2MR | SCRIPT_VERIFY_TAPSCRIPT_PQ}) {
                BOOST_CHECK_MESSAGE(VerifyInput(tx, prevouts, index, consensus_flags & ~removed) == SCRIPT_ERR_OK, comment << ": invalid without the new rules");
            }
        } else {
            ++invalid;
        }
    }
    BOOST_CHECK_GE(valid, 25U);
    BOOST_CHECK_GE(invalid, 25U);
}

// The flags that turn the new rules on are consensus flags of a deployment that is only
// active on regtest: they must not leak into the fixed policy or mandatory sets.
BOOST_AUTO_TEST_CASE(pq_flags_are_not_static_policy)
{
    BOOST_CHECK((STANDARD_SCRIPT_VERIFY_FLAGS & (SCRIPT_VERIFY_P2MR | SCRIPT_VERIFY_TAPSCRIPT_PQ)) == SCRIPT_VERIFY_NONE);
    BOOST_CHECK((MANDATORY_SCRIPT_VERIFY_FLAGS & (SCRIPT_VERIFY_P2MR | SCRIPT_VERIFY_TAPSCRIPT_PQ)) == SCRIPT_VERIFY_NONE);
    // Without them, the standard flags refuse witness v2 programs and leaf version 0xc2.
    BOOST_CHECK((STANDARD_SCRIPT_VERIFY_FLAGS & SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM) != SCRIPT_VERIFY_NONE);
    BOOST_CHECK((STANDARD_SCRIPT_VERIFY_FLAGS & SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION) != SCRIPT_VERIFY_NONE);
}

// The deployment is defined on every chain, so that the code can ship before activation
// parameters exist. Until they do, it must be unable to activate anywhere but regtest.
BOOST_AUTO_TEST_CASE(pqscript_deployment_params)
{
    for (const ChainType chain : {ChainType::MAIN, ChainType::TESTNET, ChainType::TESTNET4, ChainType::SIGNET, ChainType::REGTEST}) {
        const auto params{CreateChainParams(*m_node.args, chain)};
        const Consensus::Params& consensus{params->GetConsensus()};
        const Consensus::BIP9Deployment& dep{consensus.vDeployments[Consensus::DEPLOYMENT_PQSCRIPT]};
        const std::string name{ChainTypeToString(chain)};

        if (chain == ChainType::REGTEST) {
            BOOST_CHECK_MESSAGE(dep.nStartTime == Consensus::BIP9Deployment::ALWAYS_ACTIVE, name);
        } else {
            BOOST_CHECK_MESSAGE(dep.nStartTime == Consensus::BIP9Deployment::NEVER_ACTIVE, name);
        }
        // The signalling parameters are usable as they stand once a start time is set.
        BOOST_CHECK_MESSAGE(dep.bit >= 0 && dep.bit < 29, name);
        BOOST_CHECK_MESSAGE(dep.bit != consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].bit, name);
        BOOST_CHECK_MESSAGE(dep.bit != consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].bit, name);
        BOOST_CHECK_MESSAGE(dep.period > 0 && dep.threshold > dep.period / 2 && dep.threshold <= dep.period, name);
    }
}

BOOST_AUTO_TEST_SUITE_END()
