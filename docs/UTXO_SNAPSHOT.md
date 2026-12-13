# Genesis UTXO snapshot

How `utxo-indexer` builds `genesis.bin`, the set of unspent Bitcoin outputs a chain starts with, what the tool checks, and what the operator has to check before the file is published. `genesis.md` describes how a node loads the file.

## Building the snapshot

`utxo-indexer` reads `config.json` from the directory it is started in:

| Field | Meaning |
|---|---|
| `host`, `port`, `rpc_user`, `password` | RPC endpoint of a fully synced Bitcoin node |
| `local_db_path` | Directory of the tool's LevelDB index. Required. A new snapshot starts in a new, empty directory |
| `network` | `mainnet` (default), `testnet3`, `signet` or `regtest`. An index is built for one network and is refused with another one configured |
| `confirmation_depth` | Confirmations a block needs before it is indexed, the block itself included. Default 6 |
| `stop_height` | Height of the snapshot: the last block indexed. With 0 the tool follows the chain until it is stopped |
| `stop_hash` | Hash the block at `stop_height` must have |

```bash
# index up to stop_height, then exit
./build/utxo-indexer

# write the snapshot
./build/utxo-indexer -export-utxo -export-utxo-file genesis.bin
```

The tool can be stopped and started again; it continues after the last block it wrote. The export prints the snapshot's block height and hash, the number of rows and their total amount.

The snapshot holds every unspent output with a value, including outputs nobody can spend, each with its full amount as entitlement. Outputs of zero value and the coinbase of Bitcoin's genesis block are left out. Rows are written in the order of their `<txid>-<vout>` keys.

## What the tool checks

The tool reads raw blocks (`getblock <hash> 0`) in height order and derives transaction ids, amounts and scripts from their bytes. Before a block is applied:

- the node counts `confirmation_depth` confirmations for the block's hash (`getblockheader`);
- the block hashes to the hash the node gave for its height, and that hash meets the proof-of-work target in its header;
- the block builds on the block indexed before it, starting from the network's genesis block;
- its first transaction, and only the first, is a coinbase, no transaction repeats, and the merkle root of the transactions equals the header's;
- at `stop_height`, its hash is `stop_hash`, when one is set. A block with another hash is not written: the index stays at the block before and can continue with a node that has the expected chain.

A block's spent outputs, new outputs and the position of the index are written in one LevelDB batch. If the write fails, the tool stops with the index at the block before, and the next run applies the block again.

A block is indexed only once it has `confirmation_depth` confirmations, so a reorganization of the tip never reaches the index. The index cannot undo a block. If the node's chain changes below the indexed height (a deeper reorganization, or another node), the tool stops with an error, and the snapshot has to be built again in a new, empty `local_db_path`.

With a `stop_height`, the export refuses an index that has not reached it, and with a `stop_hash` also one whose block at that height has another hash. A row that cannot be decoded fails the export. The export writes to a temporary file of its own in the target directory, and the file appears under its name only when it is complete.

A database built by the earlier indexer, which read blocks as JSON and did not check them, is refused.

## What the operator has to check

The tool does not check the difficulty retarget, and it does not run scripts or add up amounts. What ties the snapshot to the real Bitcoin chain is the hash of its last block: every indexed block links to the one before it, so that one hash fixes all of them.

Before the snapshot is published:

1. Set `stop_hash` to the hash of the block at `stop_height`, taken from sources other than the node the tool reads (other nodes, block explorers). Without it, compare the hash the export prints by hand.
2. Compare the total with a second Bitcoin node at the same height. The node needs `-coinstatsindex=1` to answer for a past height:

   ```bash
   bitcoin-cli gettxoutsetinfo none <stop_height>
   ```

   Bitcoin Core keeps no UTXO for outputs whose script starts with `OP_RETURN` or is longer than 10,000 bytes, so the export also prints the total without them. The export prints satoshis and `total_amount` is in BTC: the figure should equal `total_amount` × 100,000,000 exactly. The row counts differ: Bitcoin Core counts spendable outputs of zero value, which the snapshot leaves out.
3. Write the chunk hashes into genesis with `qbtcd genesis set-utxo-chunk-hashes` (see `genesis.md`).
