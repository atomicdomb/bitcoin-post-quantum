# Post-quantum script support (experimental, dormant outside regtest)

This branch adds hash-based signature verification to script validation, as a
soft fork. It is a prototype of three draft specifications. The rules are defined
as a version bits deployment on every chain, and **active on regtest only**: on
mainnet, testnet3, testnet4 and signet the deployment has no activation
parameters and can never start. There, witness version 2 outputs and tapscript
leaf version `0xc2` keep their current meaning (anyone-can-spend by consensus,
refused by relay policy).

| Piece | Specification | Version implemented |
|-|-|-|
| Pay-to-Merkle-Root output (witness v2) | [BIP 360](https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki) | 0.12.1, bips commit `c597d68` |
| SHRINCS signature verification | [SHRINCS draft BIP](https://github.com/SHRINCS/shrincs-bip/blob/main/SHRINCS.md) | shrincs-bip commit `f6f5c547` |
| Tapscript leaf version `0xc2` | [draft in the same repository](https://github.com/SHRINCS/shrincs-bip/blob/main/leaf-version-0xC2.mediawiki) | 0.0.1, same commit |

All three are drafts. The SHRINCS repository states that its cryptography is
"highly experimental and subject to change" and that security proofs are future
work. Nothing here should be deployed outside of test networks.

## What the rules are

### P2MR (`SCRIPT_VERIFY_P2MR`)

`OP_2 <32-byte Merkle root>` is a script tree without an internal key. A spend
provides `[stack...] <script> <control block> [annex]`, where the control block
is the control byte followed by `0..128` 32-byte Merkle path nodes. The lowest
bit of the control byte must be 1. The signature message is that of BIP 342.

A control block with no path nodes spends a tree of depth zero. BIP 360 since
0.12.0 does **not execute** the leaf script in that case: an output whose tree is
a single leaf is anyone-can-spend once its script is known. The implementation
follows the BIP, and relay policy refuses such spends. Anything that constructs
P2MR outputs must use at least two leaves.

### Leaf version `0xc2` (`SCRIPT_VERIFY_TAPSCRIPT_PQ`)

Leaf version `0xc2` is BIP 342 tapscript with two changes. It applies in P2MR
and in P2TR script trees.

1. `OP_CHECKSIG`, `OP_CHECKSIGVERIFY` and `OP_CHECKSIGADD` read an algorithm
   flag from the first byte of the public key:
   * `0x01`: SHRINCS, followed by a 48-byte public key.
   * `0x02`: BIP 340 Schnorr, followed by a 32-byte public key.
   * any other value: reserved; a non-empty signature is accepted
     (refused by relay policy).
2. Stack elements may be up to 6000 bytes instead of 520, so that a SHRINCS
   signature (548 to 5777 bytes) fits in one element.

### Activation

A version bits (BIP 9) deployment named `pqscript` turns on both flags.

| Chain | Start time | Threshold / period |
|-|-|-|
| mainnet, signet | `NEVER_ACTIVE` | 1815 / 2016 (90%) |
| testnet3, testnet4 | `NEVER_ACTIVE` | 1512 / 2016 (75%) |
| regtest | `ALWAYS_ACTIVE` | 108 / 144 |

The signalling bit is 3 on every chain. The bit, thresholds and periods are
provisional: they mirror the Taproot deployment of each chain so that the code
path is complete, and they are for the activation proposal to set along with a
start time, a timeout and a minimum activation height. Activating a chain is
then a change to `src/kernel/chainparams.cpp` and nothing else.

While the start time is `NEVER_ACTIVE`, `getdeploymentinfo` does not list the
deployment, blocks do not signal for it, and neither script flag is ever set.
On regtest, `-vbparams=pqscript:<start>:<end>[:<min_activation_height>]` replaces
the parameters, which lets the signalling path be tested.

The mempool validates with the new flags only when the next block is under the
new rules. Before that, spends of witness version 2 outputs and of leaf version
`0xc2` stay non-standard, so a node running this code ahead of activation does
not relay transactions that the rest of the network would treat as
anyone-can-spend.

There is no option to activate the rules on a custom signet. Adding one would
give a public test network without touching the default signet.

## Where the drafts are silent

The leaf version draft has empty sections for the sigop budget and for execution
details, and does not say how a SHRINCS signature commits to a transaction. This
implementation makes the following choices. Each is a consensus rule here and
each needs a decision by the specification before anything is finalized.

| Question | Choice made here |
|-|-|
| Message a SHRINCS signature signs | The 32-byte BIP 342 signature hash with `SIGHASH_DEFAULT`, `key_version` 0. The leaf version is part of the tapleaf hash, so messages differ from those of a `0xc0` leaf. |
| SHRINCS context string | Empty. |
| Hash types for SHRINCS | None. A SHRINCS signature has no hash type byte; other sighash modes are only available to Schnorr keys. |
| Key of the wrong size for flag `0x01` or `0x02` | The script fails, also for an empty signature. |
| Sigop budget | Unchanged from BIP 342: every non-empty signature costs 50 units of validation weight, whatever its algorithm. |
| Standardness of `0xc2` stack elements | At most 5777 bytes each. |

On the sigop budget: the SHRINCS draft puts verification at up to 509 SHA256
compressions for a stateful and 2792 for a stateless signature, against roughly
127 compression-equivalents for a Schnorr verification. A flat cost of 50 lets
the bytes of a SHRINCS signature also pay for Schnorr checks in the same script,
so the worst-case verification work per witness byte is about a fifth higher
than in `0xc0` tapscript. A cost proportional to the work (about 200 and 1100
units) would remove that.

## Known gaps

* **Large stack elements are not yet mitigated.** The leaf version draft raises
  the element size to 6000 bytes on the condition that implementations cache
  hashes of stack elements and share duplicated elements instead of copying
  them. Neither is implemented. A `0xc2` script can therefore duplicate and
  hash 6000-byte elements at ordinary cost, which is a validation-cost attack
  that `0xc0` tapscript does not have. This must be closed before the rules
  are enabled anywhere that adversaries can reach, which includes any public
  test network.
* **No wallet support.** There is no key generation, signing, descriptor, PSBT
  field or state management for SHRINCS, and `SignStep` refuses P2MR. Stateful
  hash-based signing is unsafe without rollback-resistant state: signing twice
  with the same state counter leaks the key.
* **P2MR has no destination type of its own.** Its address is handled as a
  generic witness program (`bcrt1z...`), which round-trips correctly.
* The signature cache stores SHRINCS verifications. The script execution cache
  needs no change.

## Code map

* `src/crypto/shrincs.{h,cpp}`: the verifier. No signing code.
* `src/script/interpreter.cpp`: `VerifyWitnessProgram` (P2MR), `ExecuteTapleaf`,
  `EvalChecksigTapscript` (algorithm flags), `CheckShrincsSignature`.
* `src/policy/policy.cpp`: `IsWitnessStandard`.
* `src/validation.cpp`: `GetBlockScriptFlags`, `MemPoolAccept::PolicyScriptChecks`.
* `src/consensus/params.h`, `src/deploymentinfo.cpp`, `src/kernel/chainparams.cpp`:
  the deployment and its per-chain parameters.

## Tests

* `shrincs_tests`: 86 vectors, among them the four published with the
  specification, all produced and confirmed by its Python reference
  implementation; plus mutation tests.
* `p2mr_tests`: the construction and spending vectors of BIP 360, and 65 signed
  transactions that exercise leaf version `0xc2`.
* `p2mr_tests/pqscript_deployment_params`: the deployment cannot start on any
  chain but regtest.
* `test/functional/feature_p2mr_shrincs.py`: mempool and block acceptance, relay
  policy, and behavior before, during and after version bits activation.

`test/functional/test_framework/shrincs.py` is the unmodified reference
implementation; it signs for the tests. The vector files are regenerated with
`contrib/devtools/gen_shrincs_vectors.py` and `contrib/devtools/gen_pq_script_vectors.py`.
