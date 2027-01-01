# qbtc

**qbtc** is a blockchain built using Cosmos SDK and CometBFT that enables Bitcoin holders to claim tokens by proving ownership of their Bitcoin addresses using zero-knowledge proofs.

## Features

- **Zero-Knowledge Proof Verification**: Claim Bitcoin UTXOs without revealing private keys or signatures
- **Multi-Script Support**: Supports all major Bitcoin address types
- **TSS/MPC Compatible**: Works with threshold signature schemes
- **Front-running Protection**: Proofs are bound to destination addresses
- **Cross-chain Replay Protection**: Proofs are bound to chain ID

## Supported Bitcoin Address Types

| Address Type | Format | Status |
|--------------|--------|--------|
| P2PKH | `1...` | ✅ Supported |
| P2WPKH (Native SegWit) | `bc1q...` (42 chars) | ✅ Supported |

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                         USER DOMAIN                              │
├─────────────────────────────────────────────────────────────────┤
│  Wallet / TSS    ──▶  zkprover CLI  ──▶  PLONK Proof            │
│  (BIP-137 sig)        (hides signature)                          │
└───────────────────────────────┬─────────────────────────────────┘
                                │
                                ▼ Submit MsgClaimWithProof
┌─────────────────────────────────────────────────────────────────┐
│                         CHAIN DOMAIN                             │
├─────────────────────────────────────────────────────────────────┤
│  Keeper Handler  ──▶  ZK Verifier  ──▶  Mint Tokens             │
└─────────────────────────────────────────────────────────────────┘
```

## Mainnet

Mainnet, chain ID `qbtc-1`, has been producing blocks since December 24, 2026. **Claims are not open yet**: a governance vote switches them on.

| | |
|---|---|
| Cosmos REST | `https://rest.qbtc.net` |
| CometBFT RPC | `https://rpc.qbtc.net` |
| Proof service | `https://proof-service.qbtc.net` |
| Claim app, for use once claims open | `https://claim.qbtc.net` |
| Explorer | <https://explorer.qbtc.net> |
| Documentation | <https://docs.qbtc.net> |
| Commit mainnet runs | `822943aae48debbdf12ec95dd26ab03f6daaf00c` |

The nodes report this build as commit `88f8c76`. The source tree is identical; only the commit hash differs.

- [Genesis files and how to check them](genesis.md#mainnet-qbtc-1)
- [Proving files for `zkprover` and the proof service](docs/ZK_SYSTEM.md#65-mainnet-setup-files)

Some parameters differ from the defaults in `constants/constants.go`. For example, a new Bitcoin output waits 4,320 confirmations (about 30 days) before it can claim, not 144. Read the current values from <https://rest.qbtc.net/qbtc/v1/params>.

## Getting Started

### Prerequisites

- Go 1.26.8+
- Make

### Build

```bash
make build
```

### Run Tests

```bash
# Run all tests
make test

# Run ZK-specific tests
go test -tags=testing ./x/qbtc/zk/...
```

### Start a Local Node

```bash
./scripts/start-node.sh
```

## Running a Node

> **Mainnet status:** there is no release for `qbtc-1` yet, so the install script below cannot download a binary or verify the genesis files. Public peers are not published yet either, so an outside node has nothing to sync from. To prepare a node, build the commit above with `make build` and follow [genesis.md](genesis.md#mainnet-qbtc-1).

Use the install script to set up a qbtc node on a server:

```bash
curl -sSL https://raw.githubusercontent.com/btcq-org/qbtc/main/scripts/install.sh | bash
```

The script will guide you through:

1. **Installing binaries** - Downloads `qbtcd` to `/usr/local/bin`
2. **Cosmovisor setup** - Optional for managed upgrades
3. **Node initialization** - Creates config directory and downloads genesis file
4. **Systemd service** - Sets up a service for automatic startup and management

### Manual Installation

If you prefer to install manually or need a specific version:

```bash
# Download specific version
curl -sSL https://raw.githubusercontent.com/btcq-org/qbtc/main/scripts/install.sh | bash -s -- -v 1.0.7

# Or set version via environment variable
QBTC_VERSION=1.0.7 bash -c "$(curl -sSL https://raw.githubusercontent.com/btcq-org/qbtc/main/scripts/install.sh)"
```

### Post-Installation

After installation, configure your node:

1. Point qbtcd at your own Bitcoin node in the `[btc_reader]` section of `~/.qbtc/config/app.toml`:
   ```toml
   [btc_reader]
   enable = true
   bitcoin_host = "127.0.0.1"
   bitcoin_port = 8332
   bitcoin_rpc_user = "bitcoinrpc"
   bitcoin_rpc_password = "securepassword"
   confirmation_depth = 6
   ```
   Each validator's qbtcd reads Bitcoin through this in-process reader and attests blocks in ABCI vote extensions. The next proposer injects blocks attested by more than 2/3 of the voting power, together with the signed votes as evidence.

2. Start the service:
   ```bash
   sudo systemctl start qbtcd
   ```

3. Check status:
   ```bash
   sudo systemctl status qbtcd
   sudo journalctl -u qbtcd -f
   ```

## Documentation

- [ZK Proof System Technical Specification](docs/ZK_SYSTEM.md) - Detailed documentation of the zero-knowledge proof system

## Project Structure

```
qbtc/
├── app/                    # Cosmos SDK application
├── bitcoin/               # Bitcoin indexer
├── cmd/
│   ├── qbtcd/            # Main chain daemon
│   ├── zkprover/         # ZK proof generation CLI
│   └── tss-emulator/     # TSS signer emulator for testing
├── common/                # Shared types and utilities
├── constants/             # Chain constants
├── docs/                  # Documentation
├── proto/                 # Protocol buffer definitions
├── scripts/               # Utility scripts
├── testdata/              # Test fixtures
├── testutil/              # Test utilities
└── x/
    └── qbtc/
        ├── keeper/       # State management
        ├── module/       # Cosmos module definition
        ├── types/        # Type definitions
        └── zk/           # Zero-knowledge proof system
```

## ZK Proof System

The ZK system uses PLONK proofs with KZG commitments to verify Bitcoin address ownership:

- **Proof System**: PLONK with BN254 pairing curve
- **Signature Scheme**: ECDSA (secp256k1)
- **Hash Functions**: SHA-256, RIPEMD-160
- **Trusted Setup**: Hermez/Polygon Powers of Tau ceremony

### Circuit

| Circuit | Script Types | Signature |
|---------|--------------|-----------|
| `BTCPubKeyOwnershipCircuit` | P2PKH, P2WPKH | ECDSA |

## Security

The ZK system has been audited for:

- **Soundness**: Invalid proofs are rejected
- **Zero-Knowledge**: Signatures and keys remain private
- **Binding**: Proofs are bound to address, destination, and chain
- **Immutability**: Verifier keys cannot be replaced after initialization

See [Security Audit Results](docs/ZK_SYSTEM.md#13-security-audit-results) for details.

## License

[License information here]
