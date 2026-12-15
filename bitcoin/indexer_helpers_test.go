package bitcoin

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/btcsuite/btcd/blockchain"
	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
	"github.com/stretchr/testify/require"
	"github.com/syndtr/goleveldb/leveldb"
	"github.com/syndtr/goleveldb/leveldb/storage"
)

var testParams = &chaincfg.RegressionNetParams

// fakeNode is a Bitcoin node that serves a regtest chain from memory.
type fakeNode struct {
	mu sync.Mutex
	// best is the best chain; best[0] is the regtest genesis block.
	best []*wire.MsgBlock
	// blocks holds every block the node knows, by hash, on or off the best chain.
	blocks map[string]*wire.MsgBlock
	// answers replaces what GetBlock returns for a hash.
	answers map[string]*wire.MsgBlock
	// staleTip, when set, is what GetBlockCount returns: a tip height the
	// node read before its best chain changed.
	staleTip *int64
}

func newFakeNode() *fakeNode {
	genesis := testParams.GenesisBlock
	return &fakeNode{
		best:    []*wire.MsgBlock{genesis},
		blocks:  map[string]*wire.MsgBlock{genesis.BlockHash().String(): genesis},
		answers: map[string]*wire.MsgBlock{},
	}
}

func (n *fakeNode) GetBlockCount() (int64, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.staleTip != nil {
		return *n.staleTip, nil
	}
	return int64(len(n.best) - 1), nil
}

func (n *fakeNode) GetBlockConfirmations(hash string) (int64, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if _, ok := n.blocks[hash]; !ok {
		return 0, errors.New("Block not found")
	}
	for height, block := range n.best {
		if block.BlockHash().String() == hash {
			return int64(len(n.best) - height), nil
		}
	}
	return -1, nil
}

func (n *fakeNode) GetBlockHash(height int64) (string, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if height < 0 || height >= int64(len(n.best)) {
		return "", errors.New("Block height out of range")
	}
	return n.best[height].BlockHash().String(), nil
}

func (n *fakeNode) GetBlock(hash string) (*wire.MsgBlock, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if block, ok := n.answers[hash]; ok {
		return block, nil
	}
	block, ok := n.blocks[hash]
	if !ok {
		return nil, errors.New("Block not found")
	}
	return block, nil
}

// tip returns the best chain's last block.
func (n *fakeNode) tip() *wire.MsgBlock {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.best[len(n.best)-1]
}

// mine adds a block with the given transactions, after its own coinbase, to
// the best chain and returns it.
func (n *fakeNode) mine(t *testing.T, txs ...*wire.MsgTx) *wire.MsgBlock {
	t.Helper()
	n.mu.Lock()
	defer n.mu.Unlock()
	block := mineBlock(t, n.best[len(n.best)-1], int64(len(n.best)), "", txs...)
	n.best = append(n.best, block)
	n.blocks[block.BlockHash().String()] = block
	return block
}

// reorgTo replaces the best chain above height with blocks.
func (n *fakeNode) reorgTo(height int64, blocks ...*wire.MsgBlock) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.best = append(n.best[:height+1:height+1], blocks...)
	for _, block := range blocks {
		n.blocks[block.BlockHash().String()] = block
	}
}

// answer makes the node return block when it is asked for hash.
func (n *fakeNode) answer(hash chainhash.Hash, block *wire.MsgBlock) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.answers[hash.String()] = block
}

// mineBlock builds a block at height on top of prev that meets regtest's
// proof-of-work target. tag makes the coinbase, and so the block, differ from
// another block at the same height.
func mineBlock(t *testing.T, prev *wire.MsgBlock, height int64, tag string, txs ...*wire.MsgTx) *wire.MsgBlock {
	t.Helper()
	block := wire.NewMsgBlock(&wire.BlockHeader{
		Version:   4,
		PrevBlock: prev.BlockHash(),
		Timestamp: prev.Header.Timestamp.Add(10 * time.Minute),
		Bits:      testParams.PowLimitBits,
	})
	require.NoError(t, block.AddTransaction(coinbaseTx(t, height, tag)))
	for _, tx := range txs {
		require.NoError(t, block.AddTransaction(tx))
	}
	setMerkleRoot(block)
	mineHeader(t, &block.Header, true)
	return block
}

func setMerkleRoot(block *wire.MsgBlock) {
	txs := make([]*btcutil.Tx, len(block.Transactions))
	for n, tx := range block.Transactions {
		txs[n] = btcutil.NewTx(tx)
	}
	block.Header.MerkleRoot = blockchain.CalcMerkleRoot(txs, false)
}

// mineHeader sets the nonce so the header's hash meets its target, or misses
// it when valid is false.
func mineHeader(t *testing.T, header *wire.BlockHeader, valid bool) {
	t.Helper()
	target := blockchain.CompactToBig(header.Bits)
	for nonce := uint32(0); nonce < 1<<20; nonce++ {
		header.Nonce = nonce
		hash := header.BlockHash()
		if (blockchain.HashToBig(&hash).Cmp(target) <= 0) == valid {
			return
		}
	}
	t.Fatal("could not find a nonce")
}

// coinbaseValue is what every test coinbase pays, to testPkHash.
const coinbaseValue = 50 * btcutil.SatoshiPerBitcoin

var (
	testPkHash  = bytes.Repeat([]byte{0x11}, 20)
	otherPkHash = bytes.Repeat([]byte{0x22}, 20)
)

func coinbaseTx(t *testing.T, height int64, tag string) *wire.MsgTx {
	t.Helper()
	sigScript, err := txscript.NewScriptBuilder().AddInt64(height).AddData([]byte("qbtc-test" + tag)).Script()
	require.NoError(t, err)
	tx := wire.NewMsgTx(2)
	tx.AddTxIn(wire.NewTxIn(wire.NewOutPoint(&chainhash.Hash{}, wire.MaxPrevOutIndex), sigScript, nil))
	tx.AddTxOut(p2pkhOut(t, testPkHash, coinbaseValue))
	return tx
}

func p2pkhOut(t *testing.T, pkHash []byte, sats int64) *wire.TxOut {
	t.Helper()
	addr, err := btcutil.NewAddressPubKeyHash(pkHash, testParams)
	require.NoError(t, err)
	script, err := txscript.PayToAddrScript(addr)
	require.NoError(t, err)
	return wire.NewTxOut(sats, script)
}

func p2wpkhOut(t *testing.T, pkHash []byte, sats int64) *wire.TxOut {
	t.Helper()
	addr, err := btcutil.NewAddressWitnessPubKeyHash(pkHash, testParams)
	require.NoError(t, err)
	script, err := txscript.PayToAddrScript(addr)
	require.NoError(t, err)
	return wire.NewTxOut(sats, script)
}

func opReturnOut(t *testing.T, sats int64) *wire.TxOut {
	t.Helper()
	script, err := txscript.NullDataScript([]byte("memo"))
	require.NoError(t, err)
	return wire.NewTxOut(sats, script)
}

func p2pkhAddress(t *testing.T, pkHash []byte) string {
	t.Helper()
	addr, err := btcutil.NewAddressPubKeyHash(pkHash, testParams)
	require.NoError(t, err)
	return addr.EncodeAddress()
}

func p2wpkhAddress(t *testing.T, pkHash []byte) string {
	t.Helper()
	addr, err := btcutil.NewAddressWitnessPubKeyHash(pkHash, testParams)
	require.NoError(t, err)
	return addr.EncodeAddress()
}

// spend spends the given outputs into outs. The indexer does not run scripts,
// so the inputs carry no signature.
func spend(ins []wire.OutPoint, outs ...*wire.TxOut) *wire.MsgTx {
	tx := wire.NewMsgTx(2)
	for n := range ins {
		tx.AddTxIn(wire.NewTxIn(&ins[n], nil, nil))
	}
	for _, out := range outs {
		tx.AddTxOut(out)
	}
	return tx
}

func outputOf(tx *wire.MsgTx, vout uint32) wire.OutPoint {
	return *wire.NewOutPoint(new(tx.TxHash()), vout)
}

// newTestIndexer returns an indexer on node with an empty in-memory database.
func newTestIndexer(t *testing.T, cfg Config, node BlockSource) *Indexer {
	t.Helper()
	db, err := leveldb.Open(storage.NewMemStorage(), nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	return newTestIndexerOn(t, cfg, node, db)
}

func newTestIndexerOn(t *testing.T, cfg Config, node BlockSource, db *leveldb.DB) *Indexer {
	t.Helper()
	cfg.Network = "regtest"
	indexer, err := newIndexer(cfg, node, db)
	require.NoError(t, err)
	indexer.retry = time.Millisecond
	return indexer
}

// indexedKeys returns the keys of the UTXO rows in the index, as txid-vout.
func indexedKeys(t *testing.T, indexer *Indexer) []string {
	t.Helper()
	var keys []string
	it := indexer.db.NewIterator(nil, nil)
	defer it.Release()
	for it.Next() {
		key := string(it.Key())
		if key == cursorKey {
			continue
		}
		require.True(t, len(key) > len(utxoKeyPrefix) && key[:len(utxoKeyPrefix)] == utxoKeyPrefix, "unexpected key %s", key)
		keys = append(keys, key[len(utxoKeyPrefix):])
	}
	require.NoError(t, it.Error())
	return keys
}

// fileNames returns the names of the files in dir, sorted.
func fileNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	names := make([]string, len(entries))
	for n, entry := range entries {
		names[n] = entry.Name()
	}
	return names
}

func keyOf(tx *wire.MsgTx, vout uint32) string {
	return fmt.Sprintf("%s-%d", tx.TxHash(), vout)
}

func mustCursor(t *testing.T, indexer *Indexer) indexCursor {
	t.Helper()
	cursor, err := indexer.cursor()
	require.NoError(t, err)
	return cursor
}

const (
	waitFor = 5 * time.Second
	tick    = 5 * time.Millisecond
)

func mustDecodeHex(t *testing.T, s string) []byte {
	t.Helper()
	bz, err := hex.DecodeString(s)
	require.NoError(t, err)
	return bz
}

func upper(s string) string {
	return strings.ToUpper(s)
}
