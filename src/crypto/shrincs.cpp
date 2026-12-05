// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/shrincs.h>

#include <crypto/common.h>
#include <crypto/sha256.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>

namespace shrincs {
namespace {

using ByteSpan = std::span<const unsigned char>;

/** Size of every hash, seed and tree node. */
constexpr size_t N{16};
using Node = std::array<unsigned char, N>;

// Parameters (see "Parameters" in the specification).
constexpr unsigned WOTS_C_CHAIN_BITS{4};
constexpr unsigned WOTS_TW_CHAIN_BITS{4};
constexpr unsigned SPHX_LAYER_COUNT{5};
constexpr unsigned SPHX_XMSS_HEIGHT{9};
constexpr unsigned SPHX_FORS_HEIGHT{13};
constexpr unsigned SPHX_FORS_COUNT{10};
constexpr unsigned FXMSS_HEIGHT{255};
constexpr unsigned FXMSS_INDEX_BITS{64};

// Derived constants.
constexpr unsigned WOTS_CHAIN_MAX{(1U << WOTS_TW_CHAIN_BITS) - 1};
constexpr unsigned WOTS_TW_CHAIN_COUNT1{32};
constexpr unsigned WOTS_TW_CHECKSUM_MAX{WOTS_TW_CHAIN_COUNT1 * WOTS_CHAIN_MAX};
constexpr unsigned WOTS_TW_CHAIN_COUNT2{3};
constexpr unsigned WOTS_TW_CHAIN_COUNT{WOTS_TW_CHAIN_COUNT1 + WOTS_TW_CHAIN_COUNT2};
constexpr size_t WOTS_TW_CHAINS_SIZE{WOTS_TW_CHAIN_COUNT * N};
constexpr unsigned WOTS_C_CHAIN_COUNT{32};
constexpr size_t WOTS_C_CHAINS_SIZE{WOTS_C_CHAIN_COUNT * N};
constexpr unsigned WOTS_C_CONSTANT_SUM{240};
constexpr size_t SPHX_XMSS_SIGNATURE_SIZE{WOTS_TW_CHAINS_SIZE + N * SPHX_XMSS_HEIGHT};
constexpr size_t HYPERTREE_SIGNATURE_SIZE{SPHX_LAYER_COUNT * SPHX_XMSS_SIGNATURE_SIZE};
constexpr size_t FORS_DIGEST_SIZE{17};
constexpr size_t FORS_SIGNATURE_SIZE{N * SPHX_FORS_COUNT * (SPHX_FORS_HEIGHT + 1)};
constexpr unsigned SPHX_TREE_INDEX_BITS{SPHX_XMSS_HEIGHT * (SPHX_LAYER_COUNT - 1)};
constexpr size_t SPHX_DIGEST_TREE_INDEX_SIZE{5};
constexpr size_t SPHX_DIGEST_LEAF_INDEX_SIZE{2};
constexpr size_t SPHX_SIGNATURE_SIZE{N + FORS_SIGNATURE_SIZE + HYPERTREE_SIGNATURE_SIZE};
constexpr size_t FXMSS_SIGNATURE_BASE_SIZE{2 + WOTS_C_CHAINS_SIZE};

static_assert(WOTS_C_CHAIN_BITS == 4 && WOTS_TW_CHAIN_BITS == 4, "index extraction below assumes nibbles");
static_assert(WOTS_TW_CHAIN_COUNT1 * WOTS_TW_CHAIN_BITS == 8 * N);
static_assert(WOTS_C_CHAIN_COUNT * WOTS_C_CHAIN_BITS == 8 * N);
static_assert((1U << (WOTS_TW_CHAIN_BITS * WOTS_TW_CHAIN_COUNT2)) > WOTS_TW_CHECKSUM_MAX);
static_assert(FORS_DIGEST_SIZE == (SPHX_FORS_COUNT * SPHX_FORS_HEIGHT + 7) / 8);
static_assert(SPHX_DIGEST_TREE_INDEX_SIZE == (SPHX_TREE_INDEX_BITS + 7) / 8);
static_assert(SPHX_DIGEST_LEAF_INDEX_SIZE == (SPHX_XMSS_HEIGHT + 7) / 8);
static_assert(FORS_DIGEST_SIZE + SPHX_DIGEST_TREE_INDEX_SIZE + SPHX_DIGEST_LEAF_INDEX_SIZE <= CSHA256::OUTPUT_SIZE);
static_assert(1 + SPHX_SIGNATURE_SIZE == STATELESS_SIGNATURE_SIZE);
static_assert(1 + N + 1 + FXMSS_SIGNATURE_BASE_SIZE + N == STATEFUL_SIGNATURE_SIZE_MIN);
static_assert(1 + N + 8 + FXMSS_SIGNATURE_BASE_SIZE + N * FXMSS_HEIGHT == STATEFUL_SIGNATURE_SIZE_MAX);
static_assert(STATEFUL_SIGNATURE_SIZE_MAX < STATELESS_SIGNATURE_SIZE);

/** Size of a SHA256 input block. */
constexpr size_t SHA256_BLOCK_SIZE{64};

/** ADRS type flags. Only those a verifier needs are listed. */
enum AddressType : uint8_t {
    SL_WOTS_TW_HASH = 0,
    SL_WOTS_TW_PK = 1,
    SL_XMSS_TREE = 2,
    SL_FORS_TREE = 3,
    SL_FORS_ROOTS = 4,
    SF_WOTS_C_HASH = 16,
    SF_WOTS_C_PK = 17,
    SF_FXMSS_TREE = 18,
    SF_WOTS_C_GRIND = 22,
};

constexpr size_t ADRS_SIZE{22};
/** Number of leading ADRS bytes that H_grind hashes. */
constexpr size_t ADRS_GRIND_SIZE{10};

/** A serialized 22-byte tweak: height || index || type || word1 || word2 || word3. */
struct Address {
    std::array<unsigned char, ADRS_SIZE> bytes;

    Address(uint8_t height, uint64_t index, AddressType type, uint32_t word1 = 0, uint32_t word2 = 0, uint32_t word3 = 0) noexcept
    {
        bytes[0] = height;
        WriteBE64(bytes.data() + 1, index);
        bytes[9] = type;
        WriteBE32(bytes.data() + 10, word1);
        WriteBE32(bytes.data() + 14, word2);
        WriteBE32(bytes.data() + 18, word3);
    }
};

/** Evaluates the tweakable hash functions for one public seed.
 *
 * Every tweakable hash starts with the 64-byte block pk_seed || zeros(48), so
 * the SHA256 state after that block is computed once and reused.
 */
class TweakHasher
{
    CSHA256 m_seeded;

    Node Finish(CSHA256& hasher) const noexcept
    {
        unsigned char full[CSHA256::OUTPUT_SIZE];
        hasher.Finalize(full);
        Node out;
        std::copy_n(full, N, out.begin());
        return out;
    }

public:
    explicit TweakHasher(ByteSpan pk_seed) noexcept
    {
        static constexpr unsigned char PADDING[SHA256_BLOCK_SIZE - N]{};
        m_seeded.Write(pk_seed.data(), pk_seed.size()).Write(PADDING, sizeof(PADDING));
    }

    /** The functions F, H, T_sl, T_sf and T_k, which differ only in input length. */
    Node Hash(const Address& adrs, ByteSpan input) const noexcept
    {
        CSHA256 hasher{m_seeded};
        hasher.Write(adrs.bytes.data(), adrs.bytes.size()).Write(input.data(), input.size());
        return Finish(hasher);
    }

    /** The function H on two child nodes. */
    Node Hash(const Address& adrs, const Node& left, const Node& right) const noexcept
    {
        CSHA256 hasher{m_seeded};
        hasher.Write(adrs.bytes.data(), adrs.bytes.size()).Write(left.data(), N).Write(right.data(), N);
        return Finish(hasher);
    }

    /** The function H_grind. */
    Node Grind(const Address& adrs, ByteSpan digest, uint16_t counter) const noexcept
    {
        static constexpr unsigned char PADDING[8]{};
        unsigned char counter_be[2];
        WriteBE16(counter_be, counter);
        CSHA256 hasher{m_seeded};
        hasher.Write(adrs.bytes.data(), ADRS_GRIND_SIZE)
              .Write(digest.data(), digest.size())
              .Write(PADDING, sizeof(PADDING))
              .Write(counter_be, sizeof(counter_be));
        return Finish(hasher);
    }
};

Node ToNode(ByteSpan data) noexcept
{
    Node out;
    std::copy_n(data.begin(), N, out.begin());
    return out;
}

/** Combine a node with its sibling, ordered by whether the node is a right child. */
Node MerkleParent(const TweakHasher& hasher, const Address& parent, const Node& node, ByteSpan sibling, bool node_is_right) noexcept
{
    const Node sib{ToNode(sibling)};
    return node_is_right ? hasher.Hash(parent, sib, node) : hasher.Hash(parent, node, sib);
}

/** Split a 16-byte string into 32 big-endian nibbles. */
void Nibbles(const Node& input, unsigned char* out) noexcept
{
    for (size_t i = 0; i < N; ++i) {
        out[2 * i] = input[i] >> 4;
        out[2 * i + 1] = input[i] & 0x0f;
    }
}

/** wots_tw_pubkey_from_sig */
Node WotsTwPubkeyFromSig(const TweakHasher& hasher, ByteSpan sig, const Node& message, uint8_t layer, uint64_t tree_address, uint32_t keypair_index) noexcept
{
    // wots_tw_message_to_indexes
    std::array<unsigned char, WOTS_TW_CHAIN_COUNT> indexes;
    Nibbles(message, indexes.data());
    unsigned checksum{WOTS_TW_CHECKSUM_MAX};
    for (unsigned i = 0; i < WOTS_TW_CHAIN_COUNT1; ++i) checksum -= indexes[i];
    for (unsigned i = 0; i < WOTS_TW_CHAIN_COUNT2; ++i) {
        indexes[WOTS_TW_CHAIN_COUNT - 1 - i] = (checksum >> (WOTS_TW_CHAIN_BITS * i)) & WOTS_CHAIN_MAX;
    }

    std::array<unsigned char, WOTS_TW_CHAINS_SIZE> tips;
    for (unsigned i = 0; i < WOTS_TW_CHAIN_COUNT; ++i) {
        Node node{ToNode(sig.subspan(i * N, N))};
        for (unsigned j = indexes[i]; j < WOTS_CHAIN_MAX; ++j) {
            node = hasher.Hash(Address{layer, tree_address, SL_WOTS_TW_HASH, keypair_index, i, j}, node);
        }
        std::copy(node.begin(), node.end(), tips.begin() + i * N);
    }
    return hasher.Hash(Address{layer, tree_address, SL_WOTS_TW_PK, keypair_index}, tips);
}

/** xmss_pubkey_from_sig */
Node XmssPubkeyFromSig(const TweakHasher& hasher, uint32_t keypair_index, ByteSpan sig, const Node& message, uint8_t layer, uint64_t tree_address) noexcept
{
    const ByteSpan auth{sig.subspan(WOTS_TW_CHAINS_SIZE)};
    Node node{WotsTwPubkeyFromSig(hasher, sig.first(WOTS_TW_CHAINS_SIZE), message, layer, tree_address, keypair_index)};
    for (unsigned k = 0; k < SPHX_XMSS_HEIGHT; ++k) {
        const Address parent{layer, tree_address, SL_XMSS_TREE, 0, k + 1, keypair_index >> (k + 1)};
        node = MerkleParent(hasher, parent, node, auth.subspan(k * N, N), (keypair_index >> k) & 1);
    }
    return node;
}

/** fors_pubkey_from_sig */
Node ForsPubkeyFromSig(const TweakHasher& hasher, ByteSpan sig, ByteSpan digest, uint64_t tree_address, uint32_t keypair_index) noexcept
{
    // base_2b(digest, SPHX_FORS_HEIGHT, SPHX_FORS_COUNT)
    std::array<uint32_t, SPHX_FORS_COUNT> index_set;
    {
        size_t pos{0};
        unsigned bits{0};
        uint32_t total{0};
        for (unsigned i = 0; i < SPHX_FORS_COUNT; ++i) {
            while (bits < SPHX_FORS_HEIGHT) {
                total = (total << 8) | digest[pos++];
                bits += 8;
            }
            bits -= SPHX_FORS_HEIGHT;
            index_set[i] = total >> bits;
            total &= (uint32_t{1} << bits) - 1;
        }
    }

    std::array<unsigned char, SPHX_FORS_COUNT * N> roots;
    for (unsigned i = 0; i < SPHX_FORS_COUNT; ++i) {
        const ByteSpan tree_sig{sig.subspan(i * N * (SPHX_FORS_HEIGHT + 1), N * (SPHX_FORS_HEIGHT + 1))};
        // FORS nodes are indexed across the whole forest.
        const uint32_t tree_index{(i << SPHX_FORS_HEIGHT) + index_set[i]};

        Node node{hasher.Hash(Address{0, tree_address, SL_FORS_TREE, keypair_index, 0, tree_index}, tree_sig.first(N))};
        for (unsigned j = 0; j < SPHX_FORS_HEIGHT; ++j) {
            const Address parent{0, tree_address, SL_FORS_TREE, keypair_index, j + 1, tree_index >> (j + 1)};
            node = MerkleParent(hasher, parent, node, tree_sig.subspan(N * (j + 1), N), (tree_index >> j) & 1);
        }
        std::copy(node.begin(), node.end(), roots.begin() + i * N);
    }
    return hasher.Hash(Address{0, tree_address, SL_FORS_ROOTS, keypair_index}, roots);
}

/** Feed the message prefix 0x00 || len(ctx) || ctx that binds a signature to its context. */
void WriteContext(CSHA256& hasher, ByteSpan ctx) noexcept
{
    const unsigned char header[2]{0, static_cast<unsigned char>(ctx.size())};
    hasher.Write(header, sizeof(header)).Write(ctx.data(), ctx.size());
}

/** Stateless path: slh_dsa_verify on sf_root || msg. sig excludes the indicator byte. */
bool VerifyStateless(ByteSpan msg, ByteSpan sig, ByteSpan ctx, ByteSpan pk_seed, ByteSpan sl_root, ByteSpan sf_root) noexcept
{
    if (sig.size() != SPHX_SIGNATURE_SIZE) return false;

    const ByteSpan randomizer{sig.first(N)};
    const ByteSpan fors_sig{sig.subspan(N, FORS_SIGNATURE_SIZE)};
    const ByteSpan hypertree_sig{sig.subspan(N + FORS_SIGNATURE_SIZE)};

    // H_msg_sl. Note that pk_seed is not padded here.
    unsigned char digest[CSHA256::OUTPUT_SIZE];
    {
        CSHA256 inner;
        inner.Write(randomizer.data(), N).Write(pk_seed.data(), N).Write(sl_root.data(), N);
        WriteContext(inner, ctx);
        inner.Write(sf_root.data(), N).Write(msg.data(), msg.size());
        unsigned char inner_hash[CSHA256::OUTPUT_SIZE];
        inner.Finalize(inner_hash);

        static constexpr unsigned char PADDING[4]{};
        CSHA256 outer;
        outer.Write(randomizer.data(), N).Write(pk_seed.data(), N).Write(inner_hash, sizeof(inner_hash)).Write(PADDING, sizeof(PADDING));
        outer.Finalize(digest);
    }

    // slh_dsa_digest_message
    uint64_t tree_index{0};
    for (size_t i = 0; i < SPHX_DIGEST_TREE_INDEX_SIZE; ++i) {
        tree_index = (tree_index << 8) | digest[FORS_DIGEST_SIZE + i];
    }
    tree_index &= (uint64_t{1} << SPHX_TREE_INDEX_BITS) - 1;
    uint32_t leaf_index{ReadBE16(digest + FORS_DIGEST_SIZE + SPHX_DIGEST_TREE_INDEX_SIZE)};
    leaf_index &= (uint32_t{1} << SPHX_XMSS_HEIGHT) - 1;

    const TweakHasher hasher{pk_seed};
    Node node{ForsPubkeyFromSig(hasher, fors_sig, ByteSpan{digest}.first(FORS_DIGEST_SIZE), tree_index, leaf_index)};

    // hypertree_verify
    for (unsigned layer = 0; layer < SPHX_LAYER_COUNT; ++layer) {
        const ByteSpan layer_sig{hypertree_sig.subspan(layer * SPHX_XMSS_SIGNATURE_SIZE, SPHX_XMSS_SIGNATURE_SIZE)};
        node = XmssPubkeyFromSig(hasher, leaf_index, layer_sig, node, layer, tree_index);
        leaf_index = tree_index & ((uint32_t{1} << SPHX_XMSS_HEIGHT) - 1);
        tree_index >>= SPHX_XMSS_HEIGHT;
    }

    return std::equal(node.begin(), node.end(), sl_root.begin());
}

/** Stateful path. sig includes the indicator byte, which is the height of the signing leaf. */
bool VerifyStateful(ByteSpan msg, ByteSpan sig, ByteSpan ctx, ByteSpan pk_seed, ByteSpan sl_root, ByteSpan sf_root) noexcept
{
    if (sig.size() < STATEFUL_SIGNATURE_SIZE_MIN || sig.size() > STATEFUL_SIGNATURE_SIZE_MAX) return false;

    const uint8_t leaf_height{sig[0]};
    const unsigned leaf_depth{FXMSS_HEIGHT - leaf_height};
    const ByteSpan randomizer{sig.subspan(1, N)};

    // The leaf index is encoded in as many bytes as an index at this depth can need.
    const size_t leaf_index_size{(std::min(leaf_depth, FXMSS_INDEX_BITS) + 7) / 8};
    uint64_t leaf_index{0};
    for (size_t i = 0; i < leaf_index_size; ++i) {
        leaf_index = (leaf_index << 8) | sig[1 + N + i];
    }
    // At the index width or deeper every encodable index is in range.
    if (leaf_depth < FXMSS_INDEX_BITS && (leaf_index >> leaf_depth) != 0) return false;

    // What remains must be a WOTS+C signature followed by leaf_depth Merkle nodes.
    const ByteSpan fxmss_sig{sig.subspan(1 + N + leaf_index_size)};
    if (fxmss_sig.size() != FXMSS_SIGNATURE_BASE_SIZE + size_t{leaf_depth} * N) return false;

    // H_msg_sf. Note that pk_seed is not padded here.
    unsigned char leaf[9];
    leaf[0] = leaf_height;
    WriteBE64(leaf + 1, leaf_index);
    unsigned char digest[CSHA256::OUTPUT_SIZE];
    {
        CSHA256 inner;
        inner.Write(randomizer.data(), N).Write(pk_seed.data(), N).Write(sf_root.data(), N).Write(leaf, sizeof(leaf));
        WriteContext(inner, ctx);
        inner.Write(sl_root.data(), N).Write(msg.data(), msg.size());
        unsigned char inner_hash[CSHA256::OUTPUT_SIZE];
        inner.Finalize(inner_hash);

        CSHA256 outer;
        outer.Write(randomizer.data(), N).Write(pk_seed.data(), N).Write(inner_hash, sizeof(inner_hash)).Write(leaf, sizeof(leaf));
        outer.Finalize(digest);
    }

    const TweakHasher hasher{pk_seed};

    // wots_c_pubkey_from_sig: the grinding counter must map the digest to a constant-sum index set.
    const uint16_t counter{ReadBE16(fxmss_sig.data())};
    std::array<unsigned char, WOTS_C_CHAIN_COUNT> indexes;
    Nibbles(hasher.Grind(Address{leaf_height, leaf_index, SF_WOTS_C_GRIND}, digest, counter), indexes.data());
    unsigned sum{0};
    for (const unsigned char index : indexes) sum += index;
    if (sum != WOTS_C_CONSTANT_SUM) return false;

    std::array<unsigned char, WOTS_C_CHAINS_SIZE> tips;
    for (unsigned i = 0; i < WOTS_C_CHAIN_COUNT; ++i) {
        Node node{ToNode(fxmss_sig.subspan(2 + i * N, N))};
        for (unsigned j = indexes[i]; j < WOTS_CHAIN_MAX; ++j) {
            node = hasher.Hash(Address{leaf_height, leaf_index, SF_WOTS_C_HASH, 0, i, j}, node);
        }
        std::copy(node.begin(), node.end(), tips.begin() + i * N);
    }
    Node node{hasher.Hash(Address{leaf_height, leaf_index, SF_WOTS_C_PK}, tips)};

    // fxmss_pubkey_from_sig: climb the authentication path to the root.
    const ByteSpan auth{fxmss_sig.subspan(FXMSS_SIGNATURE_BASE_SIZE)};
    for (unsigned level = 0; level < leaf_depth; ++level) {
        // Shifting a 64-bit value by 64 or more is undefined, and the result is zero.
        const uint64_t ancestor_index{level < FXMSS_INDEX_BITS ? leaf_index >> level : 0};
        const Address parent{static_cast<uint8_t>(leaf_height + level + 1), ancestor_index >> 1, SF_FXMSS_TREE};
        node = MerkleParent(hasher, parent, node, auth.subspan(size_t{level} * N, N), ancestor_index & 1);
    }

    return std::equal(node.begin(), node.end(), sf_root.begin());
}

} // namespace

bool Verify(ByteSpan msg, ByteSpan sig, ByteSpan ctx, ByteSpan pubkey) noexcept
{
    if (pubkey.size() != PUBKEY_SIZE) return false;
    if (ctx.size() > CONTEXT_SIZE_MAX) return false;
    if (sig.empty()) return false;

    const ByteSpan pk_seed{pubkey.first(N)};
    const ByteSpan sl_root{pubkey.subspan(N, N)};
    const ByteSpan sf_root{pubkey.subspan(2 * N, N)};

    // The indicator byte selects the path: FXMSS_HEIGHT means stateless, anything
    // smaller is the height of a stateful WOTS+C leaf.
    if (sig[0] == FXMSS_HEIGHT) {
        return VerifyStateless(msg, sig.subspan(1), ctx, pk_seed, sl_root, sf_root);
    }
    return VerifyStateful(msg, sig, ctx, pk_seed, sl_root, sf_root);
}

} // namespace shrincs
