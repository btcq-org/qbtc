# Account key derivation

An account key is an ML-DSA-65 key, generated from a 32-byte seed that `qbtcd` derives from a BIP-39 mnemonic.
There are two derivations. They give different addresses for the same mnemonic.

| | PQHD | Legacy BIP-44 |
| --- | --- | --- |
| Used for | every key `qbtcd keys add` creates | recovering keys created before PQHD was added |
| Flag with `--recover` | `--pqhd` | `--legacy-bip44` |
| Default path | `m/83696968'/505153'/118'/201'/0'/0'` | `m/44'/118'/0'/0/0` |
| Mnemonic | 24 words | 12 to 24 words |
| Seed | hash of the BIP-32 key at the path | the BIP-32 key at the path |

The chain sees only the ML-DSA-65 public key, so it treats both kinds the same.
The derivation is a wallet matter: no upgrade is involved and existing accounts keep working.

## Why the legacy derivation is not quantum-safe

The legacy seed at `m/44'/118'/0'/0/0` is exactly the secp256k1 private key that the same mnemonic has on the
Cosmos Hub and on other chains with coin type 118. A quantum computer can compute a secp256k1 private key from its
public key, and a Cosmos account publishes its public key with its first transaction. From there it has the ML-DSA-65
seed, and with it the qbtc account.

An account is exposed when its mnemonic is also used in a secp256k1 wallet. The extended public key of any level at or
above the key also exposes it. A legacy account whose mnemonic was only ever used with `qbtcd` has published neither.

## PQHD

[PQHD](https://pqhd.projecteleven.com) is a draft standard. `crypto/pqhd` implements ML-DSA-65 of draft v0.1.0,
[commit `befdce1`](https://github.com/pqdh/pqhd/tree/befdce14cecbb5d485d3239982bfa5b207cdb922), and is tested with its vectors:

1. The BIP-39 seed of the mnemonic and passphrase, both NFKD-normalized.
2. The BIP-32 key at `m/83696968'/505153'/<coin type>'/201'/<account>'/<index>'`. Every level is hardened.
3. `HMAC-SHA512(key = "bip-entropy-from-k", data = that key)`.
4. The first 32 bytes of `SHAKE256` of the result, used as the ML-DSA-65 key generation seed.

The coin type is 118, the same as before. Changing it would change the address a mnemonic gives.

A PQHD seed cannot be computed from the public key of any account of the mnemonic. It can still be computed from the
*master* extended public key, or from one on the PQHD path itself. Wallets normally reveal neither, but to rule it out,
use a mnemonic for qbtc that no other wallet holds.

## Recovering a key

`--recover` needs one of the two flags, because a mnemonic does not say which derivation its key used:

```bash
# the account was created by a qbtcd version without the --pqhd flag
qbtcd keys add <name> --recover --legacy-bip44

# the account was created by a version with it
qbtcd keys add <name> --recover --pqhd
```

If you do not know, add `--dry-run` and compare the address each of them prints with yours. Nothing is stored.

`qbtcd` removes spaces at the start and end of a BIP-39 passphrase, for both derivations. A wallet that keeps them
gives another address for such a passphrase.

## Moving a legacy account

Keys already in a keyring keep working and nothing has to be done for the chain's sake. To make an account
quantum-safe, move its coins to a new key:

1. Create a key from a fresh mnemonic with `qbtcd keys add <new name>`. The same mnemonic with `--pqhd` also gives a
   safe seed, but a fresh one does not depend on where the old one was used.
2. Send a small amount to the new address and spend it from there.
3. Send the rest. Delegated coins have to be undelegated first.

A validator's operator address is the address of its account key and cannot be changed.
