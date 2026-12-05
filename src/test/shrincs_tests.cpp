// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <test/data/shrincs_vectors.json.h>

#include <crypto/shrincs.h>
#include <test/util/json.h>
#include <test/util/setup_common.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <univalue.h>

#include <algorithm>
#include <cstddef>
#include <span>
#include <string>
#include <vector>

BOOST_FIXTURE_TEST_SUITE(shrincs_tests, BasicTestingSetup)

namespace {
struct Vector {
    std::string comment;
    std::vector<unsigned char> pubkey, msg, ctx, sig;
    bool valid;
};

std::vector<Vector> LoadVectors()
{
    std::vector<Vector> ret;
    const UniValue tests{read_json(json_tests::shrincs_vectors)};
    for (const UniValue& test : tests.getValues()) {
        ret.push_back({
            test["comment"].get_str(),
            ParseHex(test["pubkey"].get_str()),
            ParseHex(test["msg"].get_str()),
            ParseHex(test["ctx"].get_str()),
            ParseHex(test["sig"].get_str()),
            test["valid"].get_bool(),
        });
    }
    return ret;
}
} // namespace

// Every vector was produced by the Python reference implementation of the
// specification, which also confirmed the expected result.
BOOST_AUTO_TEST_CASE(reference_vectors)
{
    const std::vector<Vector> vectors{LoadVectors()};
    BOOST_CHECK_GE(vectors.size(), 80U);
    size_t valid{0};
    for (const Vector& v : vectors) {
        BOOST_CHECK_MESSAGE(shrincs::Verify(v.msg, v.sig, v.ctx, v.pubkey) == v.valid, v.comment);
        valid += v.valid;
    }
    // Guard against a data file in which nothing verifies.
    BOOST_CHECK_GE(valid, 30U);
}

// Changing any single part of a valid signature, or its length, must invalidate it.
BOOST_AUTO_TEST_CASE(mutated_signatures)
{
    size_t stateful{0}, stateless{0};
    for (const Vector& v : LoadVectors()) {
        if (!v.valid) continue;
        (v.sig[0] == 0xff ? stateless : stateful) += 1;

        // Flip one bit in a spread of positions that always includes the first and last byte.
        std::vector<size_t> positions{v.sig.size() - 1};
        for (size_t pos = 0; pos < v.sig.size(); pos += 61) positions.push_back(pos);
        for (const size_t pos : positions) {
            std::vector<unsigned char> sig{v.sig};
            sig[pos] ^= 1 << (pos % 8);
            BOOST_CHECK_MESSAGE(!shrincs::Verify(v.msg, sig, v.ctx, v.pubkey), v.comment << ": accepted with byte " << pos << " changed");
        }
        for (size_t pos = 0; pos < v.pubkey.size(); ++pos) {
            std::vector<unsigned char> pubkey{v.pubkey};
            pubkey[pos] ^= 0x80;
            BOOST_CHECK_MESSAGE(!shrincs::Verify(v.msg, v.sig, v.ctx, pubkey), v.comment << ": accepted with public key byte " << pos << " changed");
        }

        // Every prefix length that is a size boundary, and one byte either side of the full length.
        for (const size_t len : {size_t{0}, size_t{1}, size_t{17}, shrincs::STATEFUL_SIGNATURE_SIZE_MIN - 1, shrincs::STATEFUL_SIGNATURE_SIZE_MIN, v.sig.size() - 16, v.sig.size() - 1}) {
            if (len >= v.sig.size()) continue;
            BOOST_CHECK_MESSAGE(!shrincs::Verify(v.msg, std::span{v.sig}.first(len), v.ctx, v.pubkey), v.comment << ": accepted when truncated to " << len << " bytes");
        }
        std::vector<unsigned char> longer{v.sig};
        longer.push_back(0);
        BOOST_CHECK_MESSAGE(!shrincs::Verify(v.msg, longer, v.ctx, v.pubkey), v.comment << ": accepted with a byte appended");

        std::vector<unsigned char> msg{v.msg};
        msg.push_back(0);
        BOOST_CHECK_MESSAGE(!shrincs::Verify(msg, v.sig, v.ctx, v.pubkey), v.comment << ": accepted for a longer message");
        std::vector<unsigned char> ctx{v.ctx};
        if (ctx.size() < shrincs::CONTEXT_SIZE_MAX) {
            ctx.push_back(0);
            BOOST_CHECK_MESSAGE(!shrincs::Verify(v.msg, v.sig, ctx, v.pubkey), v.comment << ": accepted for a longer context");
        }
    }
    BOOST_CHECK_GE(stateful, 20U);
    BOOST_CHECK_GE(stateless, 3U);
}

BOOST_AUTO_TEST_CASE(signature_sizes)
{
    BOOST_CHECK_EQUAL(shrincs::PUBKEY_SIZE, 48U);
    BOOST_CHECK_EQUAL(shrincs::STATEFUL_SIGNATURE_SIZE_MIN, 548U);
    BOOST_CHECK_EQUAL(shrincs::STATEFUL_SIGNATURE_SIZE_MAX, 4619U);
    BOOST_CHECK_EQUAL(shrincs::STATELESS_SIGNATURE_SIZE, 5777U);

    size_t smallest{shrincs::SIGNATURE_SIZE_MAX}, largest_stateful{0};
    for (const Vector& v : LoadVectors()) {
        if (!v.valid) continue;
        BOOST_CHECK_GE(v.sig.size(), shrincs::STATEFUL_SIGNATURE_SIZE_MIN);
        BOOST_CHECK_LE(v.sig.size(), shrincs::SIGNATURE_SIZE_MAX);
        if (v.sig[0] == 0xff) {
            BOOST_CHECK_EQUAL(v.sig.size(), shrincs::STATELESS_SIGNATURE_SIZE);
        } else {
            BOOST_CHECK_LE(v.sig.size(), shrincs::STATEFUL_SIGNATURE_SIZE_MAX);
            smallest = std::min(smallest, v.sig.size());
            largest_stateful = std::max(largest_stateful, v.sig.size());
        }
    }
    // The vectors reach both ends of the stateful size range.
    BOOST_CHECK_EQUAL(smallest, shrincs::STATEFUL_SIGNATURE_SIZE_MIN);
    BOOST_CHECK_EQUAL(largest_stateful, shrincs::STATEFUL_SIGNATURE_SIZE_MAX);
}

BOOST_AUTO_TEST_SUITE_END()
