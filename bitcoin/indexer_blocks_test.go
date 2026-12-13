package bitcoin

import (
	"bufio"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"testing"

	qbtctypes "github.com/btcq-org/qbtc/x/qbtc/types"
	"github.com/btcsuite/btcd/wire"
	protoio "github.com/cosmos/gogoproto/io"
	"github.com/stretchr/testify/require"
	"github.com/syndtr/goleveldb/leveldb"
	"github.com/syndtr/goleveldb/leveldb/storage"
)

// readExport reads the UTXO records of an exported snapshot.
func readExport(t *testing.T, path string) []qbtctypes.UTXO {
	t.Helper()
	f, err := os.Open(path)
	require.NoError(t, err)
	defer f.Close()
	reader := protoio.NewDelimitedReader(bufio.NewReader(f), qbtctypes.MaxUtxoMessageSize)
	var utxos []qbtctypes.UTXO
	for {
		var utxo qbtctypes.UTXO
		err := reader.ReadMsg(&utxo)
		if errors.Is(err, io.EOF) {
			return utxos
		}
		require.NoError(t, err)
		utxos = append(utxos, utxo)
	}
}

// The index holds exactly the unspent outputs with value, described from the
// blocks' bytes, and the export writes them in key order.
func TestIndexer_BuildsTheUtxoSet(t *testing.T) {
	const fee = 1_000
	node := newFakeNode()
	block1 := node.mine(t)
	coinbase1 := block1.Transactions[0]

	// Pays a P2WPKH and a P2PKH output, and burns value in an OP_RETURN. The
	// zero-value output is not indexed.
	const burned = 5_000
	split := spend([]wire.OutPoint{outputOf(coinbase1, 0)},
		p2wpkhOut(t, otherPkHash, 20*1e8),
		p2pkhOut(t, otherPkHash, 30*1e8-fee-burned),
		opReturnOut(t, burned),
		opReturnOut(t, 0),
	)
	block2 := node.mine(t, split)

	// The second transaction spends an output the first creates in the same block.
	parent := spend([]wire.OutPoint{outputOf(split, 0)}, p2pkhOut(t, testPkHash, 20*1e8-fee))
	child := spend([]wire.OutPoint{outputOf(parent, 0)}, p2wpkhOut(t, testPkHash, 20*1e8-2*fee))
	block3 := node.mine(t, parent, child)

	indexer := newTestIndexer(t, Config{ConfirmationDepth: 1, StopHeight: 3, StopHash: block3.BlockHash().String()}, node)
	require.NoError(t, indexer.run())

	type row struct {
		tx      *wire.MsgTx
		vout    uint32
		amount  uint64
		typ     string
		address string
	}
	want := []row{
		{block2.Transactions[0], 0, coinbaseValue, "pubkeyhash", p2pkhAddress(t, testPkHash)},
		{block3.Transactions[0], 0, coinbaseValue, "pubkeyhash", p2pkhAddress(t, testPkHash)},
		{split, 1, 30*1e8 - fee - burned, "pubkeyhash", p2pkhAddress(t, otherPkHash)},
		{split, 2, burned, "nulldata", ""},
		{child, 0, 20*1e8 - 2*fee, "witness_v0_keyhash", p2wpkhAddress(t, testPkHash)},
	}
	sort.Slice(want, func(a, b int) bool { return keyOf(want[a].tx, want[a].vout) < keyOf(want[b].tx, want[b].vout) })

	out := filepath.Join(t.TempDir(), "genesis.bin")
	summary, err := indexer.ExportUTXO(out)
	require.NoError(t, err)
	got := readExport(t, out)
	require.Len(t, got, len(want))
	total := uint64(0)
	for n, w := range want {
		require.Equal(t, w.tx.TxHash().String(), got[n].Txid)
		require.Equal(t, w.vout, got[n].Vout)
		require.Equal(t, w.amount, got[n].Amount)
		require.Equal(t, w.amount, got[n].EntitledAmount)
		require.Zero(t, got[n].BlockHeight)
		require.Equal(t, w.typ, got[n].ScriptPubKey.Type)
		require.Equal(t, w.address, got[n].ScriptPubKey.Address)
		require.Equal(t, w.tx.TxOut[w.vout].PkScript, mustDecodeHex(t, got[n].ScriptPubKey.Hex))
		total += w.amount
	}
	require.Equal(t, ExportSummary{
		Height:          3,
		Hash:            block3.BlockHash().String(),
		Utxos:           uint64(len(want)),
		TotalAmount:     total,
		SpendableAmount: total - burned,
	}, summary)
	require.Equal(t, []string{"genesis.bin"}, fileNames(t, filepath.Dir(out)))
	info, err := os.Stat(out)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o644), info.Mode().Perm())
}

// The export writes to a file of its own and leaves a file that happens to
// have a temporary-looking name alone.
func TestIndexer_ExportLeavesOtherFilesAlone(t *testing.T) {
	node := newFakeNode()
	node.mine(t)
	indexer := newTestIndexer(t, Config{ConfirmationDepth: 1, StopHeight: 1}, node)
	require.NoError(t, indexer.run())

	out := filepath.Join(t.TempDir(), "genesis.bin")
	require.NoError(t, os.WriteFile(out+".tmp", []byte("not ours"), 0o600))
	_, err := indexer.ExportUTXO(out)
	require.NoError(t, err)
	require.Equal(t, []string{"genesis.bin", "genesis.bin.tmp"}, fileNames(t, filepath.Dir(out)))
	kept, err := os.ReadFile(out + ".tmp")
	require.NoError(t, err)
	require.Equal(t, "not ours", string(kept))
}

// A block is indexed only once it has ConfirmationDepth confirmations.
func TestIndexer_WaitsForConfirmations(t *testing.T) {
	node := newFakeNode()
	for range 10 {
		node.mine(t)
	}
	indexer := newTestIndexer(t, Config{ConfirmationDepth: 6}, node)

	// With the tip at 10, block 5 has six confirmations and block 6 has five.
	block, _, err := indexer.nextBlock(5)
	require.NoError(t, err)
	require.NotNil(t, block)
	block, _, err = indexer.nextBlock(6)
	require.NoError(t, err)
	require.Nil(t, block)

	require.NoError(t, indexer.Start())
	require.Eventually(t, func() bool { return mustCursor(t, indexer).Height == 5 }, waitFor, tick)
	indexer.stopOnce.Do(func() { close(indexer.stop) })
	<-indexer.Done()
	require.NoError(t, indexer.Err())
	require.Equal(t, int64(5), mustCursor(t, indexer).Height)

	// One more block confirms block 6.
	node.mine(t)
	block, _, err = indexer.nextBlock(6)
	require.NoError(t, err)
	require.NotNil(t, block)

	// A depth near the largest integer does not wrap around.
	indexer.cfg.ConfirmationDepth = math.MaxInt64
	block, _, err = indexer.nextBlock(5)
	require.NoError(t, err)
	require.Nil(t, block)
}

// The confirmations that count are those of the block that is fetched. Here
// the node reported tip 6 and its best chain then changed to one that ends at
// height 1, so the block at height 1 has one confirmation.
func TestIndexer_CountsConfirmationsOfTheFetchedBlock(t *testing.T) {
	node := newFakeNode()
	node.mine(t)
	node.staleTip = new(int64(6))
	indexer := newTestIndexer(t, Config{ConfirmationDepth: 6}, node)

	block, _, err := indexer.nextBlock(1)
	require.NoError(t, err)
	require.Nil(t, block)

	node.staleTip = nil
	for range 5 {
		node.mine(t)
	}
	block, _, err = indexer.nextBlock(1)
	require.NoError(t, err)
	require.NotNil(t, block)
}

// An indexer runs one worker.
func TestIndexer_StartsOnce(t *testing.T) {
	indexer := newTestIndexer(t, Config{ConfirmationDepth: 1}, newFakeNode())
	require.NoError(t, indexer.Start())
	require.ErrorContains(t, indexer.Start(), "already started")
	indexer.stopOnce.Do(func() { close(indexer.stop) })
	<-indexer.Done()
	require.NoError(t, indexer.Err())
}

// A reorg of the tip never reaches the index: with block A at height 1
// replaced by B1 and B2, the index holds B1's output and not A's, the same as
// an index built from the B chain alone.
func TestIndexer_ReorgedTipIsNotIndexed(t *testing.T) {
	node := newFakeNode()
	genesis := node.tip()
	orphan := mineBlock(t, genesis, 1, "orphan")
	replacement := mineBlock(t, genesis, 1, "replacement")
	next := mineBlock(t, replacement, 2, "")
	confirming := mineBlock(t, next, 3, "")

	node.reorgTo(0, orphan)
	indexer := newTestIndexer(t, Config{ConfirmationDepth: 2, StopHeight: 2}, node)
	block, _, err := indexer.nextBlock(1)
	require.NoError(t, err)
	require.Nil(t, block, "the unconfirmed tip must not be indexed")

	node.reorgTo(0, replacement, next, confirming)
	require.NoError(t, indexer.run())

	control := newFakeNode()
	control.reorgTo(0, replacement, next, confirming)
	clean := newTestIndexer(t, Config{ConfirmationDepth: 2, StopHeight: 2}, control)
	require.NoError(t, clean.run())

	keys := indexedKeys(t, indexer)
	require.Equal(t, indexedKeys(t, clean), keys)
	require.Contains(t, keys, keyOf(replacement.Transactions[0], 0))
	require.NotContains(t, keys, keyOf(orphan.Transactions[0], 0))
}

// If the node's chain changes below the indexed height, the indexer stops and
// leaves the index as it was. It does not continue on the new chain with the
// old chain's outputs.
func TestIndexer_ChainChangeBelowTheIndexIsRefused(t *testing.T) {
	node := newFakeNode()
	genesis := node.tip()
	orphan := mineBlock(t, genesis, 1, "orphan")
	replacement := mineBlock(t, genesis, 1, "replacement")
	next := mineBlock(t, replacement, 2, "")

	node.reorgTo(0, orphan)
	indexer := newTestIndexer(t, Config{ConfirmationDepth: 1, StopHeight: 1}, node)
	require.NoError(t, indexer.run())

	node.reorgTo(0, replacement, next)
	indexer.cfg.StopHeight = 2
	require.ErrorIs(t, indexer.run(), ErrChainChanged)
	require.Equal(t, indexCursor{Network: "regtest", Height: 1, Hash: orphan.BlockHash().String()}, mustCursor(t, indexer))
	require.Equal(t, []string{keyOf(orphan.Transactions[0], 0)}, indexedKeys(t, indexer))
}

// The node's answer is checked against the hash it gave for the height: a
// block with other transactions than its header commits to is refused, and
// nothing of it is written.
func TestIndexer_RefusesBlockThatDoesNotMatchItsHash(t *testing.T) {
	invented := spend([]wire.OutPoint{{Index: 7}}, p2pkhOut(t, otherPkHash, 21_000_000*1e8))
	paid := func(t *testing.T, node *fakeNode) *wire.MsgTx {
		return spend([]wire.OutPoint{outputOf(node.best[1].Transactions[0], 0)}, p2pkhOut(t, otherPkHash, 1e8))
	}
	tests := []struct {
		name string
		// forge returns what the node answers when asked for honest.
		forge   func(t *testing.T, node *fakeNode, honest *wire.MsgBlock) *wire.MsgBlock
		wantErr string
		wantIs  error
	}{
		{
			name: "an invented transaction under the real header",
			forge: func(t *testing.T, _ *fakeNode, honest *wire.MsgBlock) *wire.MsgBlock {
				forged := honest.Copy()
				require.NoError(t, forged.AddTransaction(invented))
				return forged
			},
			wantErr: "merkle root",
		},
		{
			name: "an output's amount changed under the real header",
			forge: func(_ *testing.T, _ *fakeNode, honest *wire.MsgBlock) *wire.MsgBlock {
				forged := honest.Copy()
				forged.Transactions[1].TxOut[0].Value *= 2
				return forged
			},
			wantErr: "merkle root",
		},
		{
			name: "another block",
			forge: func(t *testing.T, node *fakeNode, _ *wire.MsgBlock) *wire.MsgBlock {
				return mineBlock(t, node.best[1], 2, "other", invented)
			},
			wantIs: ErrUnexpectedBlock,
		},
		{
			// CVE-2012-2459: with an odd number of transactions, repeating
			// the last one leaves the merkle root unchanged.
			name: "the last transaction repeated",
			forge: func(t *testing.T, _ *fakeNode, honest *wire.MsgBlock) *wire.MsgBlock {
				require.Len(t, honest.Transactions, 3)
				forged := honest.Copy()
				require.NoError(t, forged.AddTransaction(forged.Transactions[2]))
				return forged
			},
			wantErr: "repeats transaction",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			node := newFakeNode()
			node.mine(t)
			first := paid(t, node)
			second := spend([]wire.OutPoint{outputOf(first, 0)}, p2pkhOut(t, testPkHash, 1e8-1_000))
			honest := node.mine(t, first, second)
			node.answer(honest.BlockHash(), tc.forge(t, node, honest))

			indexer := newTestIndexer(t, Config{ConfirmationDepth: 1, StopHeight: 2}, node)
			err := indexer.run()
			if tc.wantIs != nil {
				require.ErrorIs(t, err, tc.wantIs)
			} else {
				require.ErrorContains(t, err, tc.wantErr)
			}
			require.Equal(t, int64(1), mustCursor(t, indexer).Height)
			require.Equal(t, []string{keyOf(node.best[1].Transactions[0], 0)}, indexedKeys(t, indexer))
		})
	}
}

// A header whose hash does not meet its own target is refused, as is a block
// with a second coinbase.
func TestIndexer_RefusesInvalidBlocks(t *testing.T) {
	t.Run("no proof of work", func(t *testing.T) {
		node := newFakeNode()
		block := mineBlock(t, node.tip(), 1, "")
		mineHeader(t, &block.Header, false)
		node.reorgTo(0, block)
		indexer := newTestIndexer(t, Config{ConfirmationDepth: 1, StopHeight: 1}, node)
		require.ErrorContains(t, indexer.run(), "higher than expected max")
		require.Empty(t, indexedKeys(t, indexer))
	})
	t.Run("two coinbases", func(t *testing.T) {
		node := newFakeNode()
		block := mineBlock(t, node.tip(), 1, "", coinbaseTx(t, 1, "second"))
		node.reorgTo(0, block)
		indexer := newTestIndexer(t, Config{ConfirmationDepth: 1, StopHeight: 1}, node)
		require.ErrorContains(t, indexer.run(), "only the first transaction is a coinbase")
		require.Empty(t, indexedKeys(t, indexer))
	})
}

// A block whose write fails is not skipped: the indexer stops with the index
// at the block before, and a later run applies the block. The index then
// equals one built without the failure.
func TestIndexer_FailedWriteDoesNotAdvance(t *testing.T) {
	node := newFakeNode()
	block1 := node.mine(t)
	first := spend([]wire.OutPoint{outputOf(block1.Transactions[0], 0)}, p2pkhOut(t, otherPkHash, 1e8))
	node.mine(t, first)
	second := spend([]wire.OutPoint{outputOf(first, 0)}, p2pkhOut(t, testPkHash, 1e8-1_000))
	node.mine(t, second)
	cfg := Config{ConfirmationDepth: 1, StopHeight: 3}

	indexer := newTestIndexer(t, cfg, node)
	write := indexer.write
	indexer.write = func(batch *leveldb.Batch) error {
		if mustCursor(t, indexer).Height == 1 {
			return errors.New("disk failure")
		}
		return write(batch)
	}
	require.ErrorContains(t, indexer.run(), "disk failure")
	require.Equal(t, int64(1), mustCursor(t, indexer).Height)
	require.Equal(t, []string{keyOf(block1.Transactions[0], 0)}, indexedKeys(t, indexer))

	indexer.write = write
	require.NoError(t, indexer.run())

	clean := newTestIndexer(t, cfg, node)
	require.NoError(t, clean.run())
	require.Equal(t, indexedKeys(t, clean), indexedKeys(t, indexer))
	require.NotContains(t, indexedKeys(t, indexer), keyOf(block1.Transactions[0], 0))
	require.NotContains(t, indexedKeys(t, indexer), keyOf(first, 0))
	require.Contains(t, indexedKeys(t, indexer), keyOf(second, 0))
}

// The index must end at the configured stop block, or the indexer and the
// export refuse it.
func TestIndexer_StopBlock(t *testing.T) {
	node := newFakeNode()
	node.mine(t)
	block2 := node.mine(t)
	node.mine(t)
	out := filepath.Join(t.TempDir(), "genesis.bin")

	t.Run("the index stops at the stop height", func(t *testing.T) {
		indexer := newTestIndexer(t, Config{ConfirmationDepth: 1, StopHeight: 2, StopHash: block2.BlockHash().String()}, node)
		require.NoError(t, indexer.run())
		require.Equal(t, indexCursor{Network: "regtest", Height: 2, Hash: block2.BlockHash().String()}, mustCursor(t, indexer))
		_, err := indexer.ExportUTXO(out)
		require.NoError(t, err)
	})
	t.Run("another block at the stop height is not indexed", func(t *testing.T) {
		expected := mineBlock(t, node.best[1], 2, "expected")
		cfg := Config{ConfirmationDepth: 1, StopHeight: 2, StopHash: expected.BlockHash().String()}
		indexer := newTestIndexer(t, cfg, node)
		require.ErrorContains(t, indexer.run(), "stop_hash is "+cfg.StopHash)
		require.Equal(t, int64(1), mustCursor(t, indexer).Height)
		_, err := indexer.ExportUTXO(filepath.Join(t.TempDir(), "genesis.bin"))
		require.ErrorContains(t, err, "the index ends at block 1, not at stop_height 2")

		// The index continues on a node that has the expected block.
		onExpected := newFakeNode()
		onExpected.reorgTo(0, node.best[1], expected)
		indexer.source = onExpected
		require.NoError(t, indexer.run())
		require.Equal(t, indexCursor{Network: "regtest", Height: 2, Hash: cfg.StopHash}, mustCursor(t, indexer))
	})
	t.Run("an index that ends at another block", func(t *testing.T) {
		other := mineBlock(t, node.best[1], 2, "other").BlockHash().String()
		indexer := newTestIndexer(t, Config{ConfirmationDepth: 1, StopHeight: 2}, node)
		require.NoError(t, indexer.run())
		indexer.cfg.StopHash = other
		require.ErrorContains(t, indexer.run(), "stop_hash is "+other)
		_, err := indexer.ExportUTXO(filepath.Join(t.TempDir(), "genesis.bin"))
		require.ErrorContains(t, err, "stop_hash is "+other)
	})
	t.Run("the index has not reached the stop height", func(t *testing.T) {
		indexer := newTestIndexer(t, Config{ConfirmationDepth: 1, StopHeight: 2}, node)
		require.NoError(t, indexer.run())
		indexer.cfg.StopHeight = 3
		path := filepath.Join(t.TempDir(), "genesis.bin")
		_, err := indexer.ExportUTXO(path)
		require.ErrorContains(t, err, "the index ends at block 2, not at stop_height 3")
		_, err = os.Stat(path)
		require.ErrorIs(t, err, os.ErrNotExist)
	})
	t.Run("an empty index", func(t *testing.T) {
		indexer := newTestIndexer(t, Config{ConfirmationDepth: 1}, node)
		_, err := indexer.ExportUTXO(filepath.Join(t.TempDir(), "genesis.bin"))
		require.ErrorContains(t, err, "holds no block yet")
	})
}

// A row that cannot be read fails the export; no file is left behind.
func TestIndexer_ExportRefusesUnreadableRow(t *testing.T) {
	node := newFakeNode()
	node.mine(t)
	indexer := newTestIndexer(t, Config{ConfirmationDepth: 1, StopHeight: 1}, node)
	require.NoError(t, indexer.run())
	require.NoError(t, indexer.db.Put(utxoKey("ff", 0), []byte{0xff}, nil))

	out := filepath.Join(t.TempDir(), "genesis.bin")
	_, err := indexer.ExportUTXO(out)
	require.ErrorContains(t, err, "failed to decode the row at utxo/ff-0")
	require.Empty(t, fileNames(t, filepath.Dir(out)))
}

// An index holds one network's addresses, so it cannot be continued or
// exported with another network configured.
func TestIndexer_RefusesIndexOfAnotherNetwork(t *testing.T) {
	db, err := leveldb.Open(storage.NewMemStorage(), nil)
	require.NoError(t, err)
	defer db.Close()
	node := newFakeNode()
	node.mine(t)
	indexer := newTestIndexerOn(t, Config{ConfirmationDepth: 1, StopHeight: 1}, node, db)
	require.NoError(t, indexer.run())

	_, err = newIndexer(Config{Network: "mainnet"}, node, db)
	require.ErrorContains(t, err, `the index was built for network "regtest", the configured network is "mainnet"`)
	_, err = newIndexer(Config{Network: "regtest"}, node, db)
	require.NoError(t, err)
}

// Without a directory the index would be kept in memory and lost between the
// indexing run and the export.
func TestNewIndexer_NeedsLocalDBPath(t *testing.T) {
	_, err := NewIndexer(Config{})
	require.ErrorContains(t, err, "local_db_path is not set")
}

// A database of the indexer that did not verify blocks cannot be continued.
func TestIndexer_RefusesLegacyDatabase(t *testing.T) {
	db, err := leveldb.Open(storage.NewMemStorage(), nil)
	require.NoError(t, err)
	defer db.Close()
	require.NoError(t, db.Put([]byte(legacyCursorKey), []byte("954355"), nil))
	_, err = newIndexer(Config{Network: "regtest"}, newFakeNode(), db)
	require.ErrorContains(t, err, "earlier utxo-indexer")
}

func TestConfig_ValidateIndexer(t *testing.T) {
	hash := newFakeNode().tip().BlockHash().String()
	tests := []struct {
		name    string
		cfg     Config
		wantErr string
	}{
		{name: "defaults", cfg: Config{}},
		{name: "stop block", cfg: Config{Network: "mainnet", StopHeight: 100, StopHash: hash}},
		{name: "unknown network", cfg: Config{Network: "bitcoin"}, wantErr: "unknown network"},
		{name: "negative depth", cfg: Config{ConfirmationDepth: -1}, wantErr: "confirmation_depth"},
		{name: "negative stop height", cfg: Config{StopHeight: -1}, wantErr: "stop_height"},
		{name: "stop hash without height", cfg: Config{StopHash: hash}, wantErr: "stop_hash needs a stop_height"},
		{name: "stop hash not a hash", cfg: Config{StopHeight: 1, StopHash: "00"}, wantErr: "64 lowercase hex"},
		{name: "stop hash in uppercase", cfg: Config{StopHeight: 1, StopHash: upper(hash)}, wantErr: "64 lowercase hex"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.cfg.validateIndexer()
			if tc.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tc.wantErr)
		})
	}
	require.Equal(t, int64(DefaultConfirmationDepth), Config{}.confirmationDepth())
	require.Equal(t, int64(100), Config{ConfirmationDepth: 100}.confirmationDepth())
}
