// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CRYPTO_SHRINCS_H
#define BITCOIN_CRYPTO_SHRINCS_H

#include <cstddef>
#include <span>

/** Verification of SHRINCS signatures.
 *
 * SHRINCS is a hash-based (post-quantum) signature scheme whose security rests
 * only on properties of truncated SHA256. A key pair combines a stateful
 * component (WOTS+C leaves in a "flexible" XMSS tree) with a stateless
 * SPHINCS+-style fallback. Either kind of signature verifies against the same
 * 48-byte public key; the first byte of the signature selects the path.
 *
 * This implements the verifier of the draft "SHRINCS" BIP
 * (https://github.com/SHRINCS/shrincs-bip, commit f6f5c547). The specification
 * is a draft and may change in ways that are not backward compatible.
 *
 * Only verification is implemented. Signing requires careful state management
 * and does not belong in consensus code.
 */
namespace shrincs {

/** Size of a serialized public key: pk_seed || sl_root || sf_root. */
inline constexpr size_t PUBKEY_SIZE{48};
/** Size of a stateless signature, including the indicator byte. */
inline constexpr size_t STATELESS_SIGNATURE_SIZE{5777};
/** Smallest possible stateful signature (leaf at depth 1). */
inline constexpr size_t STATEFUL_SIGNATURE_SIZE_MIN{548};
/** Largest possible stateful signature (leaf at depth 255). */
inline constexpr size_t STATEFUL_SIGNATURE_SIZE_MAX{4619};
/** Largest signature of either kind. */
inline constexpr size_t SIGNATURE_SIZE_MAX{STATELESS_SIGNATURE_SIZE};
/** Largest permitted context string. */
inline constexpr size_t CONTEXT_SIZE_MAX{255};

/** Verify a SHRINCS signature.
 *
 * @param[in] msg     The message that was signed.
 * @param[in] sig     The candidate signature, of any length.
 * @param[in] ctx     The context string the signer used (at most CONTEXT_SIZE_MAX bytes).
 * @param[in] pubkey  The public key, which must be PUBKEY_SIZE bytes.
 * @return true if and only if sig is a valid stateful or stateless signature
 *         on msg under pubkey and ctx. Malformed inputs yield false.
 */
[[nodiscard]] bool Verify(std::span<const unsigned char> msg,
                          std::span<const unsigned char> sig,
                          std::span<const unsigned char> ctx,
                          std::span<const unsigned char> pubkey) noexcept;

} // namespace shrincs

#endif // BITCOIN_CRYPTO_SHRINCS_H
