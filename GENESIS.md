# Genesis

## Mainnet (qbtc-1)

| | |
|---|---|
| Chain ID | `qbtc-1` |
| Genesis time | `2026-12-24T09:16:53Z` |
| Block 1 hash | `33924CD8EC75473A87C0D3FB4F223BD2BFBA420F5950326608F531013F46C023` |
| Genesis supply | 200 qbtc (`20000000000` base units), 50 to each of the four genesis validators |
| `btc_initial_height` | `980434` |
| UTXO snapshot | Bitcoin block 980,433, in 162 chunks |
| `genesis.bin` | <https://sgp1.vultrobjects.com/genesis/genesis-980433.bin> (32,517,695,784 bytes) |

Genesis overrides three `x/qbtc` parameters: `ClaimWithProofDisabled = 1`, `MemoClaimDisabled = 1` and `MinUtxoConfirmationBlocks = 4320`. Governance proposal 1 later set `EmissionCurve` to `0`.

To prepare a node:

```bash
qbtcd init my-node --chain-id qbtc-1
curl -fsS https://rpc.qbtc.net/genesis | jq '.result.genesis' > ~/.qbtc/config/genesis.json
qbtcd genesis validate
curl -f -C - -o ~/.qbtc/config/genesis.bin \
  https://sgp1.vultrobjects.com/genesis/genesis-980433.bin
```

`genesis.bin` needs no separate checksum: `genesis.json` holds the SHA-256 of each chunk, and the node refuses a file that does not match. Keep twice its size free, because the node writes the chunks next to it.

These files in the same bucket belong to the chain that ran before `qbtc-1`. Do not use them for mainnet: `genesis.json`, `genesis-954355.bin`, `circuit.cs`, `proving.key` and `verifying.key`. The mainnet proving files are in [docs/ZK_SYSTEM.md](docs/ZK_SYSTEM.md#65-mainnet-setup-files).

## Creating the genesis of a new network

```bash
## mainnet uses chain-id qbtc-1 (scripts/install.sh); a new network needs its
## own chain-id so claim proofs and attestations from another chain never apply
./qbtcd config set client chain-id qbtc-testnet

## the chain accepts ML-DSA-65 keys only: `init` writes
## consensus_params.validator.pub_key_types = ["ml_dsa_65"] and creates an
## ML-DSA-65 consensus key, and `keys add` creates ML-DSA-65 account keys
## (both are the defaults; --consensus-key-algo / --algo accept nothing else)
./qbtcd init qbtc --chain-id qbtc-testnet --consensus-key-algo ml_dsa_65
./qbtcd keys add qbtc-init-validator --algo ml_dsa_65
## init also writes consensus_params.block.max_gas = 100000000 and
## minimum-gas-prices = "0.0025qbtc" in app.toml; claims pay no fee

## mint 50 qbtc to genesis node
## every genesis allocation must go to the address of a single ML-DSA-65 key,
## the only kind that can sign on this chain: coins at any other address
## (multisig, secp256k1, ...) can never be spent. Given a key name, the command
## checks the key; given an address it cannot, so take addresses only from
## `qbtcd keys add`
./qbtcd genesis add-genesis-account qbtc-init-validator "5000000000qbtc"

# add validator
./qbtcd genesis gentx qbtc-init-validator 1000000000qbtc --chain-id qbtc-testnet

./qbtcd genesis collect-gentxs

./qbtcd genesis validate-genesis

# generate the proving and verifying keys into ./zk-setup (make build-prover
# first); a network that uses the same circuit can take the qbtc-1 files instead,
# see docs/ZK_SYSTEM.md section 6.5
./build/zkprover setup --output ./zk-setup

# every step below edits the genesis file in the node home, the same file
# init, gentx and collect-gentxs wrote (set NODE_HOME to your --home if it is
# not the default)
NODE_HOME="$HOME/.qbtc"
GENESIS="$NODE_HOME/config/genesis.json"

# update genesis file to include the verifying key, as base64 (not the hex in
# verifying.key.hex: genesis.json holds bytes fields as base64)
jq --arg key "$(base64 -w0 ./zk-setup/verifying.key)" '.app_state.qbtc.zk_verifying_key = $key' "$GENESIS" > tmp.json && mv tmp.json "$GENESIS"

# set the Bitcoin anchor: START is the first Bitcoin height the chain processes,
# and the anchor is the block before it (see docs/BTC_BLOCK_INGESTION.md)
START=<first bitcoin height>
ANCHOR=$((START - 1))
HEADER_HEX=$(bitcoin-cli getblockheader "$(bitcoin-cli getblockhash $ANCHOR)" false)
PERIOD_START_TIME=$(bitcoin-cli getblockheader "$(bitcoin-cli getblockhash $((ANCHOR - ANCHOR % 2016)))" | jq .time)
jq --arg start "$START" \
   --arg header "$(echo -n "$HEADER_HEX" | xxd -r -p | base64)" \
   --argjson period "$PERIOD_START_TIME" \
   '.app_state.qbtc.btc_initial_height = $start
    | .app_state.qbtc.btc_anchor_header = $header
    | .app_state.qbtc.btc_anchor_period_start_time = $period' "$GENESIS" > tmp.json && mv tmp.json "$GENESIS"

# governance fund addresses (string params), kept by export and import; an
# empty value leaves the address unset. A module account the bank does not
# send to (fee collector, staking pools, qbtc, reserve, referral) is refused
jq --arg dev "<dev fund address>" --arg mkt "<marketing fund address>" \
   '.app_state.qbtc.string_params = [{"key":"DevFundAddress","value":$dev},{"key":"MarketingFundAddress","value":$mkt}]' \
   "$GENESIS" > tmp.json && mv tmp.json "$GENESIS"

# claims are off by default, with a proof (ClaimWithProofDisabled = 1) and by
# memo (MemoClaimDisabled = 1); governance enables them with MsgUpdateParam
# once the chain is ready

# genesis UTXO snapshot: with $NODE_HOME/config/genesis.bin in place, write
# the SHA-256 of each of its chunks into $GENESIS. Every node splits its
# genesis.bin the same way at InitChain, refuses one that does not match, and
# checks each chunk again before loading it (one chunk per block). Bitcoin
# blocks and claims apply only after the last chunk. A genesis.bin without
# these hashes is refused, and so is one with a txid that is not 64 lowercase
# hex characters, as Bitcoin Core writes it.
./qbtcd genesis set-utxo-chunk-hashes --home "$NODE_HOME"

./qbtcd genesis validate-genesis --home "$NODE_HOME"

# only now, after the last edit: publish $GENESIS and
# $NODE_HOME/config/genesis.bin, and add these lines to the release's
# sha256sum.txt. scripts/install.sh looks the files up by the bare names
# genesis.json and genesis.bin, so run sha256sum from the config directory.
(cd "$NODE_HOME/config" && sha256sum genesis.json genesis.bin)
```

`config/genesis.bin` and `utxo_chunks/` in the node home may be deleted to free
disk once the snapshot has loaded and that is committed: wait for the
`loaded genesis UTXO chunk` log line of the last chunk, then for the node to
commit a later block. The line is logged while its block executes; a node that
stops before that block commits executes it again and needs the chunk file. The
node never deletes them itself.

`qbtcd export --for-zero-height` is not supported; export at the last height.

A chain restarted from an export must not reuse `genesis.bin`. The exported
`genesis.json` lists every UTXO inline, as it is now: claimed UTXOs have no
entitlement left and spent ones are gone. The snapshot would write the original
rows back, and they could be claimed a second time. So an exported genesis has
no `utxo_chunk_hashes`, and:

- remove `config/genesis.bin` and `utxo_chunks/` from the node home before
  starting from an export (a node that finds `genesis.bin` without hashes
  refuses to start);
- do not run `qbtcd genesis set-utxo-chunk-hashes` on an exported genesis. The
  command refuses a genesis with inline UTXOs, and the node refuses a genesis
  that has both inline UTXOs and `utxo_chunk_hashes`.

## setup firewall
```bash
sudo ufw allow 26656/tcp
sudo ufw allow 26657/tcp
sudo ufw allow 1317/tcp
sudo ufw allow 30006/tcp
```

## changing consensus parameters after launch

A governance proposal with `cosmos.consensus.v1.MsgUpdateParams` must name the
`block`, `evidence` and `validator` sections, also when it changes one value
such as `block.max_gas`. Read the current values with
`qbtcd q consensus params` and restate them, with
`validator.pub_key_types = ["ml_dsa_65"]`.

The chain accepts ML-DSA-65 validator keys only, and a list without
`ml_dsa_65` would halt the chain at the next change of a validator's voting
power. So a transaction that sets any other list is refused: a proposal that
carries such an update cannot be submitted, and neither can the update itself,
directly or in an authz `MsgExec`. As a fallback, if the stored list is ever
anything else at the end of a block, the node writes `["ml_dsa_65"]` back,
logs an error and emits a `validator_key_types_restored` event; the other
values are kept.
