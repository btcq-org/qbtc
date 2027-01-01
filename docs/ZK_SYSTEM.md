# ZK Proof System Technical Specification

**Version**: 3.0  
**Last Updated**: November 2026
**Status**: Ready for Security Audit

---

## Table of Contents

1. [Executive Summary](#1-executive-summary)
2. [System Architecture](#2-system-architecture)
3. [Cryptographic Primitives](#3-cryptographic-primitives)
4. [Circuit Design](#4-circuit-design)
5. [Message Format and Binding](#5-message-format-and-binding)
6. [Trusted Setup](#6-trusted-setup)
7. [Proof Generation](#7-proof-generation)
8. [Proof Verification](#8-proof-verification)
9. [Security Analysis](#9-security-analysis)
10. [Implementation Details](#10-implementation-details)
11. [File Reference](#11-file-reference)
12. [Supported Bitcoin Script Types](#12-supported-bitcoin-script-types)

---

## 1. Executive Summary

### 1.1 Purpose

The qbtc ZK proof system enables users to claim Bitcoin UTXOs on the qbtc chain by proving ownership of a Bitcoin address **without revealing**:

- The private key
- The public key
- The ECDSA signature

This is achieved through PLONK zero-knowledge proofs that demonstrate knowledge of a valid signature for a specific message, where the public key corresponds to the claimed Bitcoin address.

The signed message is an ordinary BIP-137 "Bitcoin Signed Message", so any wallet with a "Sign message" feature (Electrum, Sparrow, Ledger, Trezor, Bitcoin Core for legacy addresses) can produce the signature. TSS/MPC signers work too: they sign the same 32-byte digest.

### 1.2 Supported Bitcoin Address Types

| Address Type           | Prefix            | Circuit | Status           |
| ---------------------- | ----------------- | ------- | ---------------- |
| **P2PKH**              | `1...`            | ECDSA   | ✅ Supported     |
| **P2WPKH**             | `bc1q...` (short) | ECDSA   | ✅ Supported     |
| All other script types | -                 | -       | ❌ Not Supported |

### 1.3 Design Goals

| Goal                         | Implementation                                          |
| ---------------------------- | ------------------------------------------------------- |
| **Wallet Compatibility**     | Signature is a BIP-137 signed message; works with wallets and TSS/MPC |
| **Privacy**                  | Signature and public key are private circuit inputs     |
| **Front-running Protection** | Proof bound to destination address                      |
| **Replay Protection**        | Chain ID, address and version string in signed message  |
| **Double-spend Prevention**  | UTXO marked as claimed after successful verification    |

### 1.4 Key Parameters

| Parameter         | Value                                          |
| ----------------- | ---------------------------------------------- |
| Proof System      | PLONK with KZG commitments                     |
| Pairing Curve     | BN254 (alt_bn128)                              |
| Signature Curve   | secp256k1 (ECDSA)                              |
| Hash Functions    | SHA-256, RIPEMD-160                            |
| Trusted Setup     | Hermez/Polygon Powers of Tau (2²¹)             |
| Proof Size        | 584 bytes                                      |
| Verification Time | ~2-5 ms                                        |

---

## 2. System Architecture

### 2.1 High-Level Flow

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                              USER DOMAIN                                     │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                             │
│  ┌─────────────┐    1. Sign Message    ┌──────────────┐                    │
│  │ Bitcoin     │ ──────────────────────▶│  zkprover   │                    │
│  │ wallet or   │◀────────────────────── │  CLI Tool   │                    │
│  │ TSS signer  │   (BIP-137 signature)  │             │                    │
│  └─────────────┘                        └──────┬──────┘                    │
│        │                                       │                            │
│        │ Never leaves                          │ 2. Generate ZK Proof      │
│        │ user's system                         │    (hides sig + pubkey)   │
│        ▼                                       ▼                            │
│   [Private Key]                         [PLONK Proof]                      │
│                                                │                            │
└────────────────────────────────────────────────┼────────────────────────────┘
                                                 │
                                                 │ 3. Submit MsgClaimWithProof
                                                 ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                              CHAIN DOMAIN                                    │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                             │
│  ┌──────────────┐    4. Verify Proof    ┌──────────────┐                   │
│  │  Keeper      │ ─────────────────────▶│  Verifier    │                   │
│  │  Handler     │◀───────────────────── │  (Global VK) │                   │
│  │              │      valid/invalid    │              │                   │
│  └──────┬───────┘                       └──────────────┘                   │
│         │                                                                   │
│         │ 5. If valid: mint tokens to claimer                              │
│         ▼                                                                   │
│  ┌──────────────┐                                                          │
│  │  Bank Module │  Mark UTXO.EntitledAmount = 0                            │
│  └──────────────┘                                                          │
│                                                                             │
└─────────────────────────────────────────────────────────────────────────────┘
```

### 2.2 Data Flow

1. **Message Construction**: `zkprover message` prints the claim text `qbtc-claim-v1|<chain-id>|<bitcoin address>|<destination qbtc address>[|<referrer qbtc address>]` (see Section 5)

2. **Signature**: The user signs that text in their Bitcoin wallet ("Sign message", BIP-137), or a TSS/MPC signer signs its 32-byte BIP-137 digest with ECDSA on secp256k1

3. **Proof Generation**: zkprover recovers the public key from the signature and creates a PLONK proof with private inputs (signature, public key) and only two public inputs: `MessageHash` (the BIP-137 digest) and `PubKeyHashSHA256` (SHA256 of the SEC-compressed pubkey). The chain ID, Bitcoin address and destination are *not* circuit public inputs — they bind to the proof via `MessageHash`, which the verifier re-derives.

4. **On-chain Verification**: Handler rebuilds the claim text from the chain ID, the UTXO's stored Bitcoin address, the destination (receiver or claimer) and the optional referrer, computes its BIP-137 digest as `MessageHash`, natively checks `RIPEMD160(PubKeyHashSHA256) == Hash160(address)`, and verifies the PLONK proof against the two public inputs.

5. **Claim Execution**: Tokens minted to claimer, UTXO marked as claimed, and the referrer (if any) paid from the referral pool (see Section 5.5)

---

## 3. Cryptographic Primitives

### 3.1 Elliptic Curves

#### secp256k1 (Bitcoin/ECDSA)

- **Base Field (Fp)**: p = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
- **Scalar Field (Fr)**: n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
- **Generator**: Standard secp256k1 generator point G
- **Cofactor**: 1

#### BN254 (Proof System)

- Used for PLONK pairings
- ~128-bit security level
- Efficient for on-chain verification

### 3.2 Hash Functions

#### SHA-256

- **In-circuit**: gnark's `std/hash/sha2` gadget
- **Used for**: Message hash computation, address hash binding

#### RIPEMD-160

- **Native (verifier-side)**: `golang.org/x/crypto/ripemd160`, applied to the circuit's `PubKeyHashSHA256` public input
- **Used for**: Closing the Hash160 binding — verifier asserts `RIPEMD160(PubKeyHashSHA256) == AddressHash`
- **Not in-circuit**: the in-circuit RIPEMD-160 gadget was removed; running it natively costs microseconds and cut ~320K constraints from the SNARK

### 3.3 ECDSA Signature Scheme

The circuit verifies standard ECDSA signatures:

Given:

- Message hash `z` ∈ Fr
- Signature `(r, s)` where r, s ∈ Fr
- Public key `P` ∈ E(Fp)

Verification computes:

```
u₁ = z · s⁻¹ mod n
u₂ = r · s⁻¹ mod n
R' = u₁·G + u₂·P
```

Signature is valid iff `R'.x mod n = r`

**Implementation**: Uses gnark's `std/signature/ecdsa` gadget with emulated arithmetic for secp256k1 over BN254.

---

## 4. Circuit Design

The ZK system uses a single circuit, `BTCPubKeyOwnershipCircuit`, covering P2PKH and P2WPKH addresses via ECDSA + Hash160.

### 4.1 Circuit Overview

| Circuit                      | File                   | Script Types  | Signature |
| ---------------------------- | ---------------------- | ------------- | --------- |
| `BTCPubKeyOwnershipCircuit` | `circuit.go`           | P2PKH, P2WPKH | ECDSA     |

### 4.2 ECDSA Circuit (P2PKH/P2WPKH)

**File**: `x/qbtc/zk/circuit.go`

**Private Inputs** (hidden in proof):
| Field | Type | Description |
|-------|------|-------------|
| `SignatureR` | Secp256k1Fr | ECDSA r scalar (x-coord of k·G mod n) |
| `SignatureS` | Secp256k1Fr | ECDSA s scalar |
| `PublicKeyX` | Secp256k1Fp | Public key X coordinate |
| `PublicKeyY` | Secp256k1Fp | Public key Y coordinate |

**Public Inputs** (visible to verifier):
| Field | Size | Description |
|-------|------|-------------|
| `MessageHash` | 32 bytes | BIP-137 digest (double SHA-256) of the claim text, see Section 5.2 |
| `PubKeyHashSHA256` | 32 bytes | SHA256 of the 33-byte SEC-compressed pubkey |

The chain ID, the Bitcoin address and the destination qbtc address are *not* circuit public inputs. The verifier takes them from chain state and the message, and binds them natively:

- `MessageHash == BIP137Digest("qbtc-claim-v1|chainID|bitcoinAddress|destination[|referrer]")` ties the chain, the address, the destination and the referrer to the proof.
- `RIPEMD160(PubKeyHashSHA256) == Hash160(bitcoinAddress)` closes the Hash160 binding to the Bitcoin address.

Keeping RIPEMD160 and the message derivation out of the circuit roughly halves prover time, and lets the message format change without touching the circuit or the verifying key.

### 4.3 Circuit Constraints Detail

The `Define()` method enforces two constraint groups. A third binding — message derivation — is completed natively by the verifier.

#### Constraint Group 1: Signature Verification

gnark's standard `ecdsa.Verify` gadget verifies the ECDSA signature against the public key and message hash.

**What this proves**: The prover knows a valid signature for `MessageHash` under the claimed public key.

#### Constraint Group 2: Public Key Commitment

The public key is a finite point on secp256k1, and `SHA256(SEC-compressed pubkey) == PubKeyHashSHA256`.

`ecdsa.Verify` does not check that the key is on the curve, so the circuit asserts it (`compressCheckedPubKey`). gnark's `AssertIsOnCurve` accepts `(0, 0)` as the point at infinity, so that point is rejected separately.

**What this proves**: The public key used to verify the signature matches the claimed SHA256 commitment. The verifier then natively applies RIPEMD160 to recover the Bitcoin `AddressHash`.

#### Constraint Group 3: Message Binding (Native in Verifier)

The verifier independently computes the BIP-137 digest of the claim text and uses it as the `MessageHash` public input. A proof made for any other text fails PLONK verification.

**What this proves**: The signature was created for the specific claim parameters (chain, address, destination, referrer).

### 4.4 Public Key Compression (In-Circuit)

**File**: `x/qbtc/zk/hash.go`, functions `compressCheckedPubKey` and `compressPubKeyFromPoint`

Bitcoin uses compressed public keys (33 bytes):

- Byte 0: `0x02` if Y is even, `0x03` if Y is odd
- Bytes 1-32: X coordinate (big-endian)

The circuit extracts the canonical bits (below the field modulus) of the X and Y coordinates with `ToBitsCanonical`, determines Y parity from the LSB, constructs the prefix byte, and packs X bits into 32 big-endian bytes. With plain `ToBits`, a witness could give X as `x + p`, which is the same point but would hash to a different byte string.

### 4.5 Pubkey Hashing (Split Between Circuit and Verifier)

**File**: `x/qbtc/zk/hash.go` (in-circuit); `x/qbtc/zk/verifier.go` (native).

- **SHA-256** runs in-circuit via gnark's `std/hash/sha2` and commits the compressed pubkey to the public input `PubKeyHashSHA256`.
- **RIPEMD-160** runs natively in the verifier via `golang.org/x/crypto/ripemd160`, closing the binding to the 20-byte `AddressHash`.

This split preserves full Hash160 soundness (RIPEMD160 is collision-resistant) while cutting out ~320K constraints that a prior in-circuit RIPEMD160 gadget added. The dominant in-circuit cost is now ECDSA verification (~800K constraints); SHA-256 over the 33-byte compressed pubkey contributes ~170K.

### 4.6 Byte-to-Scalar Conversion

**File**: `x/qbtc/zk/hash.go`, function `bytesToScalar`

Converts 32 bytes (message hash) to a secp256k1 scalar field element:

- Input: 32 bytes in big-endian
- Output: 4 limbs × 64 bits (gnark's emulated field representation)

The conversion handles big-endian to little-endian limb ordering and proper bit packing.

---

## 5. Message Format and Binding

### 5.1 Claim Message Text

**File**: `x/qbtc/zk/message.go`

The user signs a single line of ASCII text:

```
qbtc-claim-v1|<chain-id>|<bitcoin address>|<destination qbtc address>[|<referrer qbtc address>]
```

| Field           | Example                                      | Source                                          |
| --------------- | -------------------------------------------- | ----------------------------------------------- |
| Version         | `qbtc-claim-v1`                              | `ClaimMessageVersion`                           |
| Chain ID        | `qbtc-1`                                     | `sdk.Context.ChainID()`                         |
| Bitcoin address | `bc1q4wr4k0uwzryx9jyss3tsd60gaulpxaggzm3mnc` | `MsgClaimWithProof.bitcoin_address`, which must equal `UTXO.ScriptPubKey.Address` byte for byte |
| Destination     | `qbtc1...`                                   | `MsgClaimWithProof.receiver`, else `.claimer`   |
| Referrer        | `qbtc1...`, optional                         | `MsgClaimWithProof.referrer`                    |

The referrer is optional. Without one its field is left out entirely, so the text is the four-field `qbtc-claim-v1|qbtc-1|bc1q...|qbtc1...` that signers used before referrals existed; with one it is `qbtc-claim-v1|qbtc-1|bc1q...|qbtc1...|qbtc1...`. No address alphabet (base58, bech32) contains `|`, and a Bitcoin address never starts with the qbtc bech32 prefix, so the text parses unambiguously even if the chain ID contains `|`: it ends in a referrer exactly when its last two fields are both qbtc addresses.

### 5.2 BIP-137 Digest

The ECDSA message scalar is the standard "Bitcoin Signed Message" digest:

```
MessageHash = SHA256(SHA256(varstr("Bitcoin Signed Message:\n") || varstr(text)))
```

where `varstr` is a Bitcoin compact-size length prefix followed by the bytes. This is exactly what `bitcoin-cli signmessage`, Electrum, Sparrow, Ledger and Trezor sign. The magic prefix guarantees the digest can never be a valid transaction hash. A TSS/MPC signer signs this 32-byte digest directly.

### 5.3 Signature Encoding

Wallets return a base64 string of 65 bytes: `header || r (32) || s (32)`. The header encodes the recovery id and, informally, the address type:

| Header | Meaning                          | Accepted |
| ------ | -------------------------------- | -------- |
| 27..30 | P2PKH, uncompressed public key   | No       |
| 31..34 | P2PKH, compressed public key     | Yes      |
| 35..38 | P2SH-P2WPKH                      | Yes*     |
| 39..42 | P2WPKH                           | Yes      |

Wallets disagree on which range to use for segwit addresses, so `zk.ParseBIP137Signature` accepts every header from 31 to 42 and uses only its recovery id (`(header-27) & 3`) to recover the public key with `RecoverCompact`. The recovered key must then own the claimed address (`zk.CheckPubKeyOwnsAddress`); a P2SH-P2WPKH signature recovers fine but fails that check because the address type is unsupported.

Headers 27 to 30 are rejected: the circuit commits to the 33-byte compressed public key, so addresses derived from an uncompressed key cannot be claimed.

### 5.4 Binding Properties

| Binding         | Prevents                                                |
| --------------- | ------------------------------------------------------- |
| Bitcoin address | Claiming someone else's Bitcoin (together with Hash160) |
| Destination     | Front-running (proof only works for intended recipient) |
| Referrer        | Referrer swap by whoever relays the proof               |
| Chain ID        | Cross-chain replay attacks                              |
| Version string  | Cross-version replay attacks                            |

### 5.5 Referral Rewards

**Files**: `x/qbtc/keeper/keeper_referral.go`, `x/qbtc/types/msg_claim_with_proof.go`

The referrer is a plain qbtc address; there are no registered codes. Because the Bitcoin key signs it as part of the claim text, the proof service, a validator or a mempool watcher cannot replace, add or drop it, and no second transaction is needed. Memo (OP_RETURN) claims carry no referrer.

- `ValidateBasic` (and `types.ValidateReferrer`, which `zkprover` and the proof service call before anyone signs) requires the referrer to be canonical lowercase bech32 and different from the destination.
- After the UTXOs are minted, the referrer receives `ReferrerRewardBps` and the destination `RefereeRewardBps` basis points of the claimed amount, rounded down, so splitting a claim never earns more. Defaults: 500 (5%) and 0.
- Rewards are paid from the `referral` module account, which can neither mint nor burn. Governance funds it from the reserve with `MsgFundReferralPool` and returns funds with `MsgDrainReferralPool`. The referrer is paid first; a reward the pool cannot cover is cut to the balance and nothing is owed afterwards.
- A claim never fails because of its referral: the payout runs in its own cache context and a failure only drops the referral.
- Totals per address (`ReferralStats`: referred claims and amount, rewards paid as referrer and as referee) are tracked from genesis, also while the pool is empty, and each claimed UTXO stores its referrer. Query them with `qbtcd q qbtc referral-stats <address>` and `qbtcd q qbtc referral-pool`; each payout emits a `referral_reward` event.

Self-referral through a second address cannot be detected on chain. The pool cap bounds the loss, and keeping `RefereeRewardBps` at 0 halves what it earns.

---

## 6. Trusted Setup

### 6.1 Structured Reference String (SRS)

PLONK requires a universal SRS derived from a Powers of Tau ceremony.

**Production**: Uses the Hermez/Polygon Powers of Tau ceremony:

- URL: `https://circom.info/powersOfTau28_hez_final_21.ptau` (the former `storage.googleapis.com/zkevm/ptau` location returns HTTP 403)
- Default power: 21 (2²¹ = ~2M constraints)
- Participants: 54+ independent contributors
- Security: 1-of-N honest participant assumption

**Blake2b hashes** (from [snarkjs docs](https://github.com/iden3/snarkjs#7-prepare-phase-2)):

- Power 21: `9aef0573cef4ded9c4a75f148709056bf989f80dad96876aadeb6f1c6d062391f07a394a9e756d16f7eb233198d5b69407cca44594c763ab4a5b67ae73254678`
- Power 22: `0d64f63dba1a6f11139df765cb690da69d9b2f469a1ddd0de5e4aa628abb28f787f04c6a5fb84a235ec5ea7f41d0548746653ecab0559add658a83502d1cb21b`
- Power 23: `3063a0bd81d68711197c8820a92466d51aeac93e915f5136d74f63c394ee6d88c5e8016231ea6580bec02e25d491f319d92e77f5c7f46a9caa8f3b53c0ea544f`

PTAU files are verified against these hashes before use, including a file already in the cache. A power without a pinned hash is refused. The gnark SRS is always derived from the verified PTAU file; converted SRS files are not cached.

**Verifying key check**: genesis validation (`qbtcd genesis validate`) rejects a verifying key whose KZG `[τ]G2` point is not the Hermez one, or whose number of public inputs is not 64. A key from the unsafe test SRS fails this check. See `zk.ValidateClaimVerifyingKey`.

### 6.2 Setup Modes

**File**: `x/qbtc/zk/setup.go`

| Mode                | Description          | Use Case                 |
| ------------------- | -------------------- | ------------------------ |
| `SetupModeTest`     | Unsafe test SRS      | Development/testing only |
| `SetupModeFile`     | Load from file       | Custom SRS               |
| `SetupModeDownload` | Download Hermez PTAU | Production               |

### 6.3 PTAU Conversion

The Hermez PTAU format is converted to gnark's SRS format:

1. Parse PTAU sections (G1 points, G2 points)
2. Validate all points are on the curve
3. Construct gnark SRS structure with proving and verifying keys
4. Compute the KZG verifying key's precomputed pairing lines from its G2 points (`srsFromPTAU`)

Step 4 matters: `gnark-ptau`'s `ToSRS` leaves the pairing lines at zero, and the KZG pairing check uses the lines, not the G2 points. With zero lines the pairing check accepts any input, which removes PLONK's soundness. Verifying keys built before this fix (including the first qbtc chain's key) have zero lines. As a second safeguard, `NewVerifier` recomputes the lines from the key's G2 points, and genesis validation rejects a key whose lines do not match.

**Security Note**: The toxic waste τ is never reconstructed. Only the points [τⁱ]G are used.

### 6.4 Verifying Key Distribution

The verifying key (VK) is:

1. Generated during setup
2. Serialized and written to genesis as base64 (`app_state.qbtc.zk_verifying_key`)
3. Embedded in chain genesis
4. Loaded once at node startup
5. Immutable thereafter

### 6.5 Mainnet Setup Files

`zkprover prove --setup-dir` and the proof service's `setup_dir` need `circuit.cs` and `proving.key`. For `qbtc-1`, download them and check their SHA-256:

```bash
mkdir -p zk-setup && cd zk-setup
curl -fO https://proof-service.qbtc.net/zk/circuit.cs
curl -fO https://proof-service.qbtc.net/zk/proving.key
sha256sum -c <<'EOF'
a59581b485494ed1b1c4d02b52ab31c55912b79455b4c6874148fb03b2031ef1  circuit.cs
1920f40e3d1c8073a07cdbaf96f5dc8208f69c93aaacf6c82c908904ec00d912  proving.key
EOF
```

The matching verifying key has SHA-256 `1f9408039e138003fae07e3d670c5c82296893866e67a134b5a2218dc9701484`. To check that it is the key the chain uses:

```bash
curl -s https://rpc.qbtc.net/genesis \
  | jq -r '.result.genesis.app_state.qbtc.zk_verifying_key' | base64 -d | sha256sum
```

Setup files from the chain that ran before `qbtc-1` do not work: the chain rejects proofs made with them.

---

## 7. Proof Generation

### 7.1 Prover Interface

**File**: `x/qbtc/zk/setup.go`

The `Prover` struct holds the constraint system and proving key. The `ProofParams` struct contains all inputs needed for proof generation:

- Signature components (r, s as big integers)
- Public key coordinates (x, y as big integers)
- `MessageHash` (32 bytes, the BIP-137 digest)

`zk.ParseBIP137Signature` produces (r, s, pubkey) from a wallet's base64 signature and `zk.ProofParamsFromSignature` packs them. The chain ID, address and destination are not prover inputs — they bind to the proof via `MessageHash`.

### 7.2 Proof Generation Flow

1. Create witness assignment from ProofParams
2. Convert big integers to gnark's emulated field limbs
3. Create full witness (private + public inputs)
4. Generate PLONK proof using constraint system and proving key
5. Serialize proof to bytes

### 7.3 Proof Serialization Format

Wire format: `[4-byte proof length (big-endian)][proof data][public inputs witness]`

**Validation constraints**:

- The proof must have the exact compressed PLONK BN254 layout for the verifying key, checked by `CheckProofLayout` in `x/qbtc/zk/proof_layout.go`. For the claim circuit, which has one BSB22 commitment, that is 584 bytes.
- Both length prefixes must match the key: `BatchedProof.ClaimedValues` holds `6 + len(vk.Qcp)` scalars and `Bsb22Commitments` holds `len(vk.Qcp)` points.
- Every point must be compressed.

gnark-crypto allocates a point slice from its untrusted length prefix before reading any point, so a proof must pass this check before `plonk.Proof.ReadFrom` sees it. `ValidateBasic` runs it with the claim circuit's commitment count, and `VerifyProof` runs it again with the count taken from the stored verifying key.

---

## 8. Proof Verification

### 8.1 Global Verifier

**File**: `x/qbtc/zk/verifier.go`

The verifier is a thread-safe singleton initialized once from genesis. After initialization, the `initialized` flag prevents any re-registration, protecting against VK replacement attacks.

### 8.2 Verification Flow

1. **Address binding check**: Decode the Bitcoin address to its Hash160; reject unless `RIPEMD160(PubKeyHashSHA256)` equals it
2. **Message derivation**: Compute the BIP-137 digest of the claim text from `(ChainID, BitcoinAddress, QBTCAddress, Referrer)`
3. **Proof deserialization**: Check the proof layout against the verifying key, then parse the PLONK proof from bytes
4. **Public witness construction**: Create witness with the derived `MessageHash` and the supplied `PubKeyHashSHA256`
5. **PLONK verification**: Call gnark's PLONK verifier with proof, VK, and witness

### 8.3 On-Chain Handler

**File**: `x/qbtc/keeper/handle_msg_claim_with_proof.go`

The handler:

1. Takes the Bitcoin address from the message (`bitcoin_address`) and checks that one listed UTXO is at that address, unclaimed and has enough confirmations
2. Resolves the destination (receiver when set, otherwise claimer)
3. Calls the global verifier with the chain ID, the address, the destination, the referrer and the supplied `pub_key_hash_sha256`
4. On success, claims the listed UTXOs whose stored address equals that string by minting tokens, zeroing EntitledAmount and recording the referrer on each UTXO. UTXOs of the same key at its other address type are skipped, because the signature does not name them
5. If the claim names a referrer, pays the referral rewards (Section 5.5)
6. Emits a `claim_with_proof` event. Its `broadcaster` attribute is the transaction's signer and `receiver` is the address that was paid. The message's `claimer` field is not in the event: when a receiver is set, nothing binds it

---

## 9. Security Analysis

### 9.1 Threat Model

| Actor              | Capabilities                       | Goal                                     |
| ------------------ | ---------------------------------- | ---------------------------------------- |
| **Malicious User** | Can generate arbitrary proofs      | Claim UTXOs they don't own               |
| **Malicious Node** | Controls a validator               | Forge proofs or modify VK                |
| **Front-runner**   | Observes mempool                   | Intercept proof and claim for themselves |
| **Replayer**       | Has valid proof from another chain | Reuse proof on this chain                |

### 9.2 Security Properties

#### 9.2.1 Soundness

**Claim**: A computationally bounded adversary cannot generate a valid proof for an address they don't control.

**Argument**:

1. PLONK is computationally sound under the algebraic group model
2. Circuit enforces: valid ECDSA signature ∧ pubkey hashes to address
3. Breaking soundness requires either:
   - Breaking ECDSA (forge signature)
   - Breaking PLONK (forge proof)
   - Finding Hash160 collision (find different pubkey with same hash)

All three are computationally infeasible.

#### 9.2.2 Zero-Knowledge

**Claim**: The proof reveals nothing about the signature or public key.

**Argument**:

1. SignatureR, SignatureS, PublicKeyX, PublicKeyY are marked as secret inputs
2. PLONK is zero-knowledge: proofs are simulatable without witness
3. Only public inputs (hashes) are revealed

#### 9.2.3 Front-Running Resistance

**Claim**: An attacker who observes a proof cannot redirect the claim.

**Argument**:

1. Proof commits to `MessageHash`, which the verifier re-derives from the claim text naming the destination address
2. If an attacker submits with a different claimer, receiver or referrer, the re-derived `MessageHash` won't match the one committed in the proof
3. Proof verification fails

#### 9.2.4 Replay Resistance

**Claim**: A proof cannot be reused on a different chain or after protocol upgrade.

**Argument**:

1. ChainID is bound into the signed message
2. ClaimMessageVersion ("qbtc-claim-v1") is bound into the message
3. Cross-chain or cross-version replay changes expected message hash
4. Proof verification fails

#### 9.2.5 Double-Spend Prevention

**Claim**: The same UTXO cannot be claimed twice.

**Argument**:

1. After successful claim, UTXO.EntitledAmount is set to 0
2. Handler skips UTXOs with EntitledAmount == 0
3. Subsequent claims for same UTXO will find no claimable amount

### 9.3 Attack Vectors and Mitigations

| Attack              | Mitigation                    | Code Reference                       |
| ------------------- | ----------------------------- | ------------------------------------ |
| VK replacement      | Verifier immutable after init | `verifier.go:128`                    |
| Proof forgery       | PLONK soundness               | gnark library                        |
| Signature forgery   | ECDSA security                | secp256k1                            |
| Address collision   | Hash160 collision resistance  | 160-bit security                     |
| Front-running       | Destination in signed text    | `message.go`                         |
| Cross-chain replay  | Chain ID in signed text       | `message.go`                         |
| Version replay      | Version string in signed text | `message.go`                         |
| Double-spend        | EntitledAmount zeroing        | `keeper_claim_utxo.go:44`            |
| DoS via large proof | Exact proof layout check      | `proof_layout.go`                    |
| DoS via many UTXOs  | Max 50 UTXOs per batch        | protobuf validation                  |
| Free-claim spam     | Proof verified and claim dry-run in CheckTx; a failed claim leaves no ante writes | `claim_verification.go` |
| Claim-filled blocks | `MaxClaimsPerBlock` (200), checked in Prepare/ProcessProposal | `keeper/abci/abci.go` |
| Unbounded block gas | `block.max_gas` 100,000,000; free claims run with a gas limit computed from their UTXOs | `app/consensus_params.go`, `types/claim_tx.go` |

### 9.3.1 Claim Admission

A free claim transaction (only `MsgClaimWithProof`, no fee) is checked by `ClaimProofDecorator` in the ante handler, after its signature:

- **CheckTx, simulation and FinalizeBlock:** claims are enabled, one referenced UTXO exists, is unclaimed, has an address and has `MinUtxoConfirmationBlocks` confirmations, and the PLONK proof verifies (about 3 ms). A claim that fails never enters the mempool, and none of its ante writes, such as the sequence increment, are kept. The signer (the broadcaster) must already have an account; the claimed coins go to the claimer or receiver, whose account the bank send creates. FinalizeBlock verifies again because a proposer can include transactions that never passed an honest mempool; the message handler then skips its own verification.
- **ReCheckTx:** the state checks only, so a claim whose UTXOs an earlier block claimed leaves the mempool. A proof's validity cannot change, and re-verifying a full mempool after every block would take seconds. It cannot change because every input of the verification is either in the transaction (the Bitcoin address in `bitcoin_address`, the destination, the referrer and `pub_key_hash_sha256`) or fixed for the chain (the chain ID and the verifying key). The address is not derived from the listed UTXOs, so a block that claims, spends or adds a UTXO cannot move a claim to another holder's address.
- **CheckTx and ReCheckTx, dry run:** after those checks the message handler runs on a copy of the state, which is then dropped. A claim can pass every check and still fail in the message handler, for example when its destination is a module account the bank refuses to send to, or when the handler runs out of gas, as with a 255-byte destination and referrer. In a block such a claim would pay nothing, leave its UTXOs unclaimed and be valid again for the next block, so it never enters the mempool. The handler gets the gas the transaction has left after the ante handler, which is what it has in a block, since `ClaimProofDecorator` is the last ante decorator and the post handler charges nothing. That gas is metered separately and not charged to the transaction, whose limit pays for one execution. Block execution does not repeat the dry run, because the handler runs next. If the state changes between CheckTx and the block, a claim right at its limit can still run out of gas once; the next ReCheckTx sees the new state and drops it.

A claim is accepted only as the single message of a free claim transaction. The ante handler rejects, in every mode, a transaction that carries a claim together with other messages or nested in authz `MsgExec`, and the message handler rejects a claim the ante handler did not verify, such as one in a governance proposal. So a claim admitted to the mempool through CheckTx is the only message of its transaction and has a valid proof for a distinct Bitcoin address, and every claim in a block costs at most the one verification its ante handler runs. This holds for transactions from an honest mempool, not for every block: a proposer can include a claim that never passed CheckTx. `ProcessProposal` counts it against `MaxClaimsPerBlock` like any other, and FinalizeBlock's ante handler verifies its proof and rejects it.

A free claim runs with a gas limit computed from the claim, whatever gas it declares: 450,000 for the first UTXO and 50,000 for each further one, 2,900,000 for a full batch of 50. One UTXO uses about 250,000 gas and each further UTXO about 35,500, with 20-byte addresses. It cannot be left to declare its own gas: a claim declaring too little would run out of gas in its block, leave its UTXOs unclaimed, and could be sent again forever at no cost. A free claim over 16 KiB is rejected, so padding the transaction, which the ante handler charges for byte by byte, cannot use up the gas its handler needs. For the same reason a free claim must pay no fee, name no fee granter, and have its broadcaster as fee payer, so it has a single signer: a fee deduction, a fee grant's read and rewrite, or a second signer would each spend the claim's gas limit in the ante handler. The destination and referrer can be up to 255 bytes, and the handler's store writes are charged by the byte, so a claim with long ones can need more than its limit; the mempool dry run turns such a claim away. The limit is the gas the transaction reports to CometBFT, which drops a transaction with negative reported gas once `max_gas` is set.

`qbtcd init` and `qbtcd multi-node` write `block.max_gas = 100,000,000` to genesis. The SDK's transaction selection in `PrepareProposal` counts a free claim at that computed gas too, not its declared gas: a claim declaring the whole `max_gas` would otherwise leave every other transaction out of the block. A batch of injected Bitcoin blocks can use more gas than `max_gas`, so it never charges the block's gas: the SDK's block gas meter is off by default, and if it is turned on the inject transaction runs on a meter of its own.

`MaxClaimsPerBlock` (default 200, a governance parameter) caps `MsgClaimWithProof` messages per block, including those nested in `MsgExec`, so one block costs at most about 0.6 s of verification. `PrepareProposal` leaves out claims past the cap (they stay in the mempool), and `ProcessProposal` rejects a proposal past it or past `max_gas`; with qbtc's no-op app mempool the SDK's own `ProcessProposal` checks neither. CheckTx and ReCheckTx turn away a transaction with more claim messages than the cap, counting nested ones: no proposal could include it, so it would never pay its fee or leave the mempool, and since CometBFT selects transactions by gas before the application filters them, one declaring the block's `max_gas` would leave every proposal empty. Copies of one valid claim sent under different broadcaster keys would all pass the checks above, but only the first can succeed, and the rest would fill the claim cap. So the mempool holds one free claim per Bitcoin address, the address the claim names and its proof covers: CheckTx and ReCheckTx look the address up in the module's transient store before verifying anything, so a copy costs a state read rather than a verification, and record it once the claim passes. Only a claim with a valid proof is recorded, so no one can hold an address without a valid proof for it. Someone who relays a holder's own claim can still take the address's place for a block, as described below. The record lives in the mempool's copy of the state, which every commit replaces; ReCheckTx rebuilds it in mempool order, keeping the first claim of each address. Block execution and simulation ignore it. `PrepareProposal` applies the same rule and also leaves out a claim whose UTXOs were claimed, which covers nodes that turn ReCheckTx off.

The proof binds the address, the destination and the referrer, but not which UTXOs a claim lists. Anyone who sees a claim can resend it, under another key, with only some of its UTXOs. The coins still go where the proof says, so nothing can be stolen, but a node that receives the copy first rejects the full claim ("a claim for Bitcoin address … is already in the mempool") until the copy is in a block. The owner then sends the claim again after that block for the remaining UTXOs. A wallet or proof service that gets this error should resend after the next block.

A free claim must have no timeout height, no timeout timestamp, and must not be unordered. CheckTx runs at the last committed height and block time, where a timeout equal to that height (or a timestamp just after that time) has not passed, but it has passed in every later block. Such a copy of a claim would enter the mempool and keep the holder's own claim out of that node until the next recheck dropped it. A proposer does not run the ante handler on the transactions it selects, so it could also include the copy, which then fails in its block and takes one of the block's claim slots. A copy without a timeout is included like any other claim and pays the destination the proof names.

CheckTx shares one ABCI lock with block execution, so a flood of claims at a node slows that node. Validators should accept transactions only through sentry or RPC nodes.

### 9.4 Trust Assumptions

1. **Trusted Setup**: At least one participant in Hermez ceremony was honest
2. **Cryptographic Hardness**: ECDSA, SHA-256, RIPEMD-160, BN254 pairings are secure
3. **Implementation Correctness**: gnark library is correctly implemented
4. **Genesis Integrity**: VK in genesis is correct and matches proving key

---

## 10. Implementation Details

### 10.1 Field Emulation

secp256k1 operations are emulated over BN254's scalar field using gnark's `std/math/emulated` package:

- **Fp** (base field): 256-bit prime, represented as 4 × 64-bit limbs
- **Fr** (scalar field): 256-bit prime, represented as 4 × 64-bit limbs
- Operations use multi-precision arithmetic with range checks

### 10.2 Constraint Count

Constraint breakdown with gnark v0.16.4. Components were compiled on their own, so they share range-check tables and do not add up exactly to the total:

| Component                          | Constraints   |
| ---------------------------------- | ------------- |
| ECDSA verification                 | ~687,000      |
| Public key checks and compression  | ~7,000        |
| SHA-256 (in circuit)               | ~496,000      |
| RIPEMD-160                         | native (~µs)  |
| **Total**                          | **1,202,299** |

With gnark v0.14.0 the total was 979,212. The gnark v0.16 soundness fixes ([GHSA-3mvx-pp85-pm65](https://github.com/Consensys/gnark/security/advisories/GHSA-3mvx-pp85-pm65)) add range checks to `std/math/uints`, which roughly triples the cost of SHA-256. The circuit now needs a 2²¹ PLONK domain.

### 10.3 Performance Characteristics

Measured on an Intel i7-6700 @ 3.40GHz, 8 threads, PLONK/BN254, test SRS, with gnark v0.14.0 (before the 1.21M-constraint circuit; expect slower proving now):

| Operation           | Time    | Memory  |
| ------------------- | ------- | ------- |
| Circuit compilation | ~30s    | ~2 GB   |
| Proof generation    | ~18s    | ~3 GB   |
| Proof verification  | ~3 ms   | ~50 MB  |
| Proof size          | 584 B   | —       |

Prior to the RIPEMD160-out-of-circuit change: ~1.3M constraints, ~36s proof, ~5 GB. See PR history for the benchmark comparison.

---

## 11. File Reference

### 11.1 Core Implementation

| File                             | Purpose                                        |
| -------------------------------- | ---------------------------------------------- |
| `x/qbtc/zk/circuit.go`           | ECDSA ownership circuit (P2PKH/P2WPKH)         |
| `x/qbtc/zk/hash.go`              | SHA-256 and pubkey-compression helpers in-circuit |
| `x/qbtc/zk/message.go`           | Claim text and BIP-137 digest                  |
| `x/qbtc/zk/bip137.go`            | Wallet signature parsing and pubkey recovery   |
| `x/qbtc/zk/zktest/`              | Local-key claim signing for tests and demos    |
| `x/qbtc/zk/setup.go`             | PLONK setup and prover                         |
| `x/qbtc/zk/verifier.go`          | Global verifier and verification               |
| `x/qbtc/zk/btc.go`               | Bitcoin address utilities                      |

### 11.2 Integration

| File                                           | Purpose                         |
| ---------------------------------------------- | ------------------------------- |
| `x/qbtc/keeper/genesis.go`                     | VK loading from genesis         |
| `x/qbtc/keeper/handle_msg_claim_with_proof.go` | On-chain claim handler          |
| `cmd/zkprover/main.go`                         | CLI proof generation tool       |
| `cmd/tss-emulator/main.go`                     | TSS signer emulator for testing |

### 11.3 Tests

| File                                                | Coverage                       |
| --------------------------------------------------- | ------------------------------ |
| `x/qbtc/zk/circuit_test.go`                         | ECDSA circuit end-to-end tests |
| `x/qbtc/zk/message_test.go`                         | Claim text, digest, signature parsing |
| `x/qbtc/zk/bip137_vectors_test.go`                  | Signatures from other implementations (`testdata/bip137_vectors.json`) |
| `x/qbtc/zk/integration_test.go`                     | Full claim flow simulation     |
| `x/qbtc/zk/security_audit_test.go`                  | Security property verification |
| `x/qbtc/keeper/handle_msg_claim_with_proof_test.go` | Handler integration tests      |

### 11.4 Protocol Buffers

| File                                            | Purpose             |
| ----------------------------------------------- | ------------------- |
| `proto/qbtc/qbtc/v1/msg_claim_with_proof.proto` | Message definitions |

---

## Appendix A: Signing the Claim

### A.1 With a Bitcoin Wallet

```bash
zkprover message --chain-id qbtc-1 --bitcoin-address bc1q... --claimer qbtc1...
# → qbtc-claim-v1|qbtc-1|bc1q...|qbtc1...
```

Sign the printed line with the wallet that holds the address ("Sign message" in Electrum or Sparrow, `bitcoin-cli signmessage` for legacy addresses, the message-signing feature of Ledger or Trezor). Then:

```bash
zkprover prove --chain-id qbtc-1 --bitcoin-address bc1q... --claimer qbtc1... \
  --utxo <txid>:<vout> --signature '<base64 from the wallet>' -o claim.json
qbtcd tx qbtc claim-with-proof claim.json --from <key>
```

Add `--receiver qbtc1...` to both commands to send the coins elsewhere, and `--referrer qbtc1...` to both to name who referred the claim. The address must be given exactly as the chain stores it on the UTXO (`qbtcd q qbtc utxo`).

### A.2 With a TSS/MPC Signer

`zkprover prove --tss-url http://host:port ...` asks the signer for a signature over the 32-byte BIP-137 digest of the claim text (printed on stderr by `zkprover message`).

**Endpoint**: `POST /sign`

**Request**: JSON object with `message_hash` field (the digest, 64 hex characters)

**Response**: JSON object with:

- `signature.r`: 32-byte scalar (big-endian hex)
- `signature.s`: 32-byte scalar (big-endian hex)
- `signature.v`: Recovery ID (0 or 1)
- `public_key`: 33-byte compressed SEC1 format (66 hex characters)

### A.3 TSS Emulator

For testing, use the provided emulator:

```bash
tss-emulator --port :8080 --private-key <32-byte-hex>
```

---

## 12. Supported Bitcoin Script Types

### 12.1 Full Support

#### P2PKH (Pay-to-Public-Key-Hash)

- **Address format**: `1...` (Base58Check, mainnet)
- **Script**: `OP_DUP OP_HASH160 <pubkeyHash> OP_EQUALVERIFY OP_CHECKSIG`
- **Circuit**: `BTCPubKeyOwnershipCircuit`
- **Binding**: Hash160(compressed_pubkey) == AddressHash

#### P2WPKH (Pay-to-Witness-Public-Key-Hash)

- **Address format**: `bc1q...` (Bech32, 42 characters)
- **Script**: `OP_0 <20-byte-pubkeyHash>`
- **Circuit**: `BTCPubKeyOwnershipCircuit`
- **Binding**: Hash160(compressed_pubkey) == AddressHash

### 12.2 Not Supported

Other script types (P2TR, P2SH, P2WSH, P2PK, multisig, script-path Taproot, arbitrary P2SH) are not currently supported. `BitcoinAddressToHash160` rejects them at the API boundary.

---

## 13. Security Audit Results

### 13.1 Properties Verified

| Property                  | Status      | Test                           |
| ------------------------- | ----------- | ------------------------------ |
| **Soundness**             | ✅ Verified | Invalid proofs rejected        |
| **Zero-Knowledge**        | ✅ Verified | Signatures/keys remain private |
| **Address Binding**       | ✅ Verified | Proof bound to Bitcoin address |
| **Destination Binding**   | ✅ Verified | Front-running protection       |
| **Chain Binding**         | ✅ Verified | Cross-chain replay protection  |
| **Verifier Immutability** | ✅ Verified | VK replacement attacks blocked |

### 13.2 Attack Scenarios Tested

| Attack                           | Result                                  |
| -------------------------------- | --------------------------------------- |
| Claim someone else's address     | ❌ BLOCKED - constraint fails           |
| Invalid signature                | ❌ BLOCKED - verification fails         |
| Front-running proof interception | ❌ BLOCKED - proof bound to destination |
| Cross-chain replay               | ❌ BLOCKED - chain ID mismatch          |
| VK replacement                   | ❌ BLOCKED - verifier immutable         |

### 13.3 Test Coverage

```
x/qbtc/zk/security_audit_test.go     - Security property tests
x/qbtc/zk/circuit_test.go            - ECDSA circuit tests
x/qbtc/zk/integration_test.go        - Full flow tests
```
