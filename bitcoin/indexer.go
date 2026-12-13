package bitcoin

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	qbtctypes "github.com/btcq-org/qbtc/x/qbtc/types"
	"github.com/btcsuite/btcd/blockchain"
	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/wire"
	protoio "github.com/cosmos/gogoproto/io"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/syndtr/goleveldb/leveldb"
	"github.com/syndtr/goleveldb/leveldb/util"
)

const (
	// utxoKeyPrefix starts the key of every UTXO row: utxo/<txid>-<vout>.
	utxoKeyPrefix = "utxo/"
	// cursorKey holds the last indexed block. It is written in the same batch
	// as that block's rows.
	cursorKey = "meta/cursor"
	// legacyCursorKey is the cursor of the indexer that read blocks as JSON
	// and did not verify them.
	legacyCursorKey = "start_block_height"

	// retryInterval is the wait before a failed RPC request is repeated, and
	// between checks for the next block to get enough confirmations.
	retryInterval = 10 * time.Second
	// progressInterval is the number of blocks between two progress lines.
	progressInterval = 1000
	// maxScriptSize is Bitcoin's limit on the size of a script that can run.
	maxScriptSize = 10_000
	// opReturnHex is OP_RETURN as it starts a script's hex.
	opReturnHex = "6a"
)

// ErrChainChanged is returned when the node's best chain no longer builds on
// the indexed blocks.
var ErrChainChanged = errors.New("the bitcoin node's best chain does not build on the indexed blocks")

// BlockSource is what the indexer reads from a Bitcoin node.
type BlockSource interface {
	// GetBlockCount returns the height of the best chain tip.
	GetBlockCount() (int64, error)
	// GetBlockHash returns the hash of the best-chain block at height.
	GetBlockHash(height int64) (string, error)
	// GetBlockConfirmations returns the number of confirmations of the block
	// with the given hash, the block itself included, or -1 when the block is
	// not on the best chain.
	GetBlockConfirmations(hash string) (int64, error)
	// GetBlock returns the block with the given hash, decoded from its raw
	// serialization.
	GetBlock(hash string) (*wire.MsgBlock, error)
}

// indexCursor is the last block the index holds, and the Bitcoin network the
// index was built for. Before the first block it is height 0 with the hash of
// the network's genesis block, whose coinbase is not spendable and is not
// indexed.
type indexCursor struct {
	Network string `json:"network"`
	Height  int64  `json:"height"`
	Hash    string `json:"hash"`
}

// Indexer builds the set of unspent Bitcoin outputs at a block height, the
// genesis UTXO snapshot. It reads raw blocks in height order and checks each
// one before it applies it:
//
//   - the node counts ConfirmationDepth confirmations for the block's hash;
//   - the block hashes to that hash, and the hash meets the proof-of-work
//     target in the header;
//   - it builds on the block indexed before it;
//   - its transactions are the ones the header's merkle root commits to;
//   - at the stop height, its hash is Config.StopHash.
//
// Transaction ids, amounts and scripts are derived from the block's bytes. A
// block's changes and the cursor are written in one batch, so the index always
// holds whole blocks. The indexer cannot undo a block: it stays
// ConfirmationDepth blocks behind the tip, and stops with ErrChainChanged if
// the node's chain changes below the indexed height.
//
// The difficulty retarget is not checked. What ties the index to the real
// chain is the hash of its last block: every block links to the one before
// it, so comparing that one hash with an independent source (Config.StopHash)
// covers all of them.
type Indexer struct {
	cfg    Config
	params *chaincfg.Params
	source BlockSource
	db     *leveldb.DB
	logger zerolog.Logger

	// write commits one block's batch; tests replace it to fail a write.
	write func(*leveldb.Batch) error
	// retry is the wait between attempts; tests shorten it.
	retry time.Duration

	started  atomic.Bool
	wg       sync.WaitGroup
	stop     chan struct{}
	stopOnce sync.Once
	done     chan struct{}
	runErr   error
}

// NewIndexer opens the local database and connects to the Bitcoin node.
func NewIndexer(cfg Config) (*Indexer, error) {
	if err := cfg.validateIndexer(); err != nil {
		return nil, err
	}
	if cfg.LocalDBPath == "" {
		return nil, errors.New("local_db_path is not set: the index needs a directory that is kept between the indexing run and the export")
	}
	db, err := NewLevelDB(cfg.LocalDBPath, true)
	if err != nil {
		return nil, fmt.Errorf("failed to create level db: %w", err)
	}
	btcClient, err := NewBtcClient(cfg)
	if err != nil {
		return nil, errors.Join(fmt.Errorf("failed to create BTC client: %w", err), db.Close())
	}
	indexer, err := newIndexer(cfg, btcClient, db)
	if err != nil {
		return nil, errors.Join(err, btcClient.Close(), db.Close())
	}
	return indexer, nil
}

func newIndexer(cfg Config, source BlockSource, db *leveldb.DB) (*Indexer, error) {
	if err := cfg.validateIndexer(); err != nil {
		return nil, err
	}
	params, err := cfg.chainParams()
	if err != nil {
		return nil, err
	}
	legacy, err := db.Has([]byte(legacyCursorKey), nil)
	if err != nil {
		return nil, fmt.Errorf("failed to read the local database: %w", err)
	}
	if legacy {
		return nil, errors.New("the local database was built by an earlier utxo-indexer, which did not verify the blocks it read: start again with a new, empty directory as local_db_path")
	}
	indexer := &Indexer{
		cfg:    cfg,
		params: params,
		source: source,
		db:     db,
		logger: log.With().Str("module", "bitcoin_indexer").Logger(),
		write:  func(batch *leveldb.Batch) error { return db.Write(batch, nil) },
		retry:  retryInterval,
		stop:   make(chan struct{}),
		done:   make(chan struct{}),
	}
	// refuses an index that was built for another network
	if _, err := indexer.cursor(); err != nil {
		return nil, err
	}
	return indexer, nil
}

// Start indexes blocks in the background from where the index left off. Done
// is closed when it ends, and Err then tells why. An indexer starts once.
func (i *Indexer) Start() error {
	cursor, err := i.cursor()
	if err != nil {
		return err
	}
	if !i.started.CompareAndSwap(false, true) {
		return errors.New("the indexer was already started")
	}
	i.logger.Info().Int64("height", cursor.Height).Str("hash", cursor.Hash).Msg("indexer continues after block")
	i.wg.Add(1)
	go func() {
		defer i.wg.Done()
		defer close(i.done)
		i.runErr = i.run()
	}()
	return nil
}

// Done is closed when indexing has ended: at the stop height, on Stop, or on
// an error.
func (i *Indexer) Done() <-chan struct{} {
	return i.done
}

// Err returns why indexing ended, once Done is closed. It is nil at the stop
// height and after Stop.
func (i *Indexer) Err() error {
	select {
	case <-i.done:
		return i.runErr
	default:
		return nil
	}
}

// Stop ends indexing after the block being applied, and closes the database
// and the connection to the node.
func (i *Indexer) Stop() {
	i.stopOnce.Do(func() { close(i.stop) })
	i.wg.Wait()

	if err := i.db.Close(); err != nil {
		i.logger.Err(err).Msg("failed to close leveldb")
	} else {
		i.logger.Info().Msg("leveldb closed")
	}
	if closer, ok := i.source.(interface{ Close() error }); ok {
		if err := closer.Close(); err != nil {
			i.logger.Err(err).Msg("failed to close BTC client")
		}
	}
	i.logger.Info().Msg("indexer stopped")
}

// run indexes blocks until the stop height, Stop, or an error it cannot
// recover from by asking the node again.
func (i *Indexer) run() error {
	for {
		cursor, err := i.cursor()
		if err != nil {
			return err
		}
		if i.cfg.StopHeight > 0 && cursor.Height >= i.cfg.StopHeight {
			if err := i.checkStopBlock(cursor); err != nil {
				return err
			}
			i.logger.Info().Int64("height", cursor.Height).Str("hash", cursor.Hash).Msg("reached the stop height")
			return nil
		}
		select {
		case <-i.stop:
			return nil
		default:
		}

		height := cursor.Height + 1
		block, hash, err := i.nextBlock(height)
		switch {
		case errors.Is(err, ErrUnexpectedBlock):
			return err
		case err != nil:
			i.logger.Error().Err(err).Int64("height", height).Msg("failed to read the block, will retry")
			if !i.wait() {
				return nil
			}
			continue
		case block == nil:
			if !i.wait() {
				return nil
			}
			continue
		}
		if err := i.checkBlock(block, hash, height, cursor); err != nil {
			return err
		}
		if err := i.applyBlock(block, hash, height); err != nil {
			return err
		}
		if height%progressInterval == 0 {
			i.logger.Info().Int64("height", height).Str("hash", hash.String()).Msg("indexed block")
		}
	}
}

// wait pauses before the next attempt. It returns false if the indexer was
// stopped meanwhile.
func (i *Indexer) wait() bool {
	timer := time.NewTimer(i.retry)
	defer timer.Stop()
	select {
	case <-i.stop:
		return false
	case <-timer.C:
		return true
	}
}

// nextBlock reads the block at height from the node. It returns a nil block
// while that block does not have enough confirmations.
func (i *Indexer) nextBlock(height int64) (*wire.MsgBlock, chainhash.Hash, error) {
	depth := i.cfg.confirmationDepth()
	tip, err := i.source.GetBlockCount()
	if err != nil {
		return nil, chainhash.Hash{}, fmt.Errorf("get block count: %w", err)
	}
	// the block itself counts as one confirmation
	if tip < height || tip-height < depth-1 {
		return nil, chainhash.Hash{}, nil
	}
	hashStr, err := i.source.GetBlockHash(height)
	if err != nil {
		return nil, chainhash.Hash{}, fmt.Errorf("get block hash: %w", err)
	}
	hash, err := chainhash.NewHashFromStr(hashStr)
	if err != nil {
		return nil, chainhash.Hash{}, fmt.Errorf("the node gave an invalid block hash %q: %w", hashStr, err)
	}
	// The tip above was read before the hash, and the best chain can change
	// between the two requests. The node counts the confirmations of this
	// hash in one answer.
	confirmations, err := i.source.GetBlockConfirmations(hashStr)
	if err != nil {
		return nil, chainhash.Hash{}, fmt.Errorf("get confirmations of block %s: %w", hashStr, err)
	}
	if confirmations < depth {
		return nil, chainhash.Hash{}, nil
	}
	block, err := i.source.GetBlock(hashStr)
	if err != nil {
		return nil, chainhash.Hash{}, fmt.Errorf("get block %s: %w", hashStr, err)
	}
	return block, *hash, nil
}

// checkBlock checks that block is the block the node named at height, that it
// builds on the indexed block, that at the stop height it is the stop block,
// and that its transactions are the ones its header commits to.
func (i *Indexer) checkBlock(block *wire.MsgBlock, hash chainhash.Hash, height int64, cursor indexCursor) error {
	if got := block.BlockHash(); got != hash {
		return fmt.Errorf("%w: block %s for %s at height %d", ErrUnexpectedBlock, got, hash, height)
	}
	if prev := block.Header.PrevBlock.String(); prev != cursor.Hash {
		return fmt.Errorf("%w: block %d (%s) builds on %s, the index holds %s at height %d. "+
			"The chain was reorganized deeper than confirmation_depth, or this is another node or network. "+
			"The index cannot be rolled back: start again with a new, empty directory as local_db_path",
			ErrChainChanged, height, hash, prev, cursor.Hash, cursor.Height)
	}
	// Checked before the block is written, so the index stays at the block
	// before and can continue with a node that has the expected chain.
	if height == i.cfg.StopHeight && i.cfg.StopHash != "" && hash.String() != i.cfg.StopHash {
		return fmt.Errorf("block %d on the node is %s, stop_hash is %s: the node's chain is not the expected one. "+
			"The index still ends at block %d and can continue with another node",
			height, hash, i.cfg.StopHash, cursor.Height)
	}
	if err := blockchain.CheckProofOfWork(btcutil.NewBlock(block), i.params.PowLimit); err != nil {
		return fmt.Errorf("block %d (%s): %w", height, hash, err)
	}
	if len(block.Transactions) == 0 {
		return fmt.Errorf("block %d (%s) has no transactions", height, hash)
	}
	txs := make([]*btcutil.Tx, len(block.Transactions))
	seen := make(map[chainhash.Hash]struct{}, len(block.Transactions))
	for n, tx := range block.Transactions {
		if blockchain.IsCoinBaseTx(tx) != (n == 0) {
			return fmt.Errorf("block %d (%s): only the first transaction is a coinbase, transaction %d breaks that", height, hash, n)
		}
		txs[n] = btcutil.NewTx(tx)
		// A repeated transaction can leave the merkle root unchanged (CVE-2012-2459).
		txid := *txs[n].Hash()
		if _, dup := seen[txid]; dup {
			return fmt.Errorf("block %d (%s) repeats transaction %s", height, hash, txid)
		}
		seen[txid] = struct{}{}
	}
	if root := blockchain.CalcMerkleRoot(txs, false); root != block.Header.MerkleRoot {
		return fmt.Errorf("block %d (%s): merkle root %s of the transactions does not match the header's %s", height, hash, root, block.Header.MerkleRoot)
	}
	return nil
}

// applyBlock removes the outputs the block spends, adds the ones it creates,
// and moves the cursor to it, all in one batch. Outputs without value are not
// indexed.
func (i *Indexer) applyBlock(block *wire.MsgBlock, hash chainhash.Hash, height int64) error {
	batch := new(leveldb.Batch)
	for n, tx := range block.Transactions {
		if n > 0 {
			for _, in := range tx.TxIn {
				batch.Delete(utxoKey(in.PreviousOutPoint.Hash.String(), in.PreviousOutPoint.Index))
			}
		}
		txid := tx.TxHash().String()
		for vout, out := range tx.TxOut {
			if out.Value <= 0 {
				continue
			}
			utxo := qbtctypes.UTXO{
				Txid:           txid,
				Vout:           uint32(vout),
				Amount:         uint64(out.Value),
				EntitledAmount: uint64(out.Value),
				ScriptPubKey:   qbtctypes.DescribeScriptPubKey(i.params, out.PkScript),
			}
			row, err := utxo.Marshal()
			if err != nil {
				return fmt.Errorf("block %d: failed to encode utxo %s: %w", height, utxo.GetKey(), err)
			}
			batch.Put(utxoKey(txid, utxo.Vout), row)
		}
	}
	cursor, err := json.Marshal(indexCursor{Network: i.params.Name, Height: height, Hash: hash.String()})
	if err != nil {
		return err
	}
	batch.Put([]byte(cursorKey), cursor)
	if err := i.write(batch); err != nil {
		return fmt.Errorf("failed to write block %d (%s), the index still ends at block %d: %w", height, hash, height-1, err)
	}
	return nil
}

func utxoKey(txid string, vout uint32) []byte {
	return []byte(fmt.Sprintf("%s%s-%d", utxoKeyPrefix, txid, vout))
}

// cursor reads the last indexed block. It refuses an index that was built for
// another network than the configured one: its rows hold that network's
// addresses.
func (i *Indexer) cursor() (indexCursor, error) {
	value, err := i.db.Get([]byte(cursorKey), nil)
	if errors.Is(err, leveldb.ErrNotFound) {
		return indexCursor{Network: i.params.Name, Height: 0, Hash: i.params.GenesisHash.String()}, nil
	}
	if err != nil {
		return indexCursor{}, fmt.Errorf("failed to read the index cursor: %w", err)
	}
	var cursor indexCursor
	if err := json.Unmarshal(value, &cursor); err != nil {
		return indexCursor{}, fmt.Errorf("failed to decode the index cursor: %w", err)
	}
	if cursor.Network != i.params.Name {
		return indexCursor{}, fmt.Errorf("the index was built for network %q, the configured network is %q", cursor.Network, i.params.Name)
	}
	return cursor, nil
}

// checkStopBlock checks that the index ends at the configured stop block.
func (i *Indexer) checkStopBlock(cursor indexCursor) error {
	if i.cfg.StopHeight == 0 {
		return nil
	}
	if cursor.Height != i.cfg.StopHeight {
		return fmt.Errorf("the index ends at block %d, not at stop_height %d", cursor.Height, i.cfg.StopHeight)
	}
	if i.cfg.StopHash != "" && cursor.Hash != i.cfg.StopHash {
		return fmt.Errorf("block %d in the index is %s, stop_hash is %s: the node's chain is not the expected one. Start again with a new, empty directory as local_db_path and another node",
			cursor.Height, cursor.Hash, i.cfg.StopHash)
	}
	return nil
}

// ExportSummary describes an exported snapshot.
type ExportSummary struct {
	// Height and Hash name the last block the snapshot includes.
	Height int64
	Hash   string
	// Utxos is the number of rows written, and TotalAmount their sum in satoshis.
	Utxos       uint64
	TotalAmount uint64
	// SpendableAmount leaves out the outputs Bitcoin Core does not keep in
	// its UTXO set (scripts that start with OP_RETURN or are longer than
	// 10,000 bytes), to compare with total_amount of gettxoutsetinfo.
	SpendableAmount uint64
}

// ExportUTXO writes the indexed UTXOs to outPath as length-delimited UTXO
// records, the format of genesis.bin, in key order. With a stop height
// configured, it refuses an index that does not end at the stop block. A row
// that cannot be decoded fails the export, and the file appears at outPath
// only when it is complete.
func (i *Indexer) ExportUTXO(outPath string) (ExportSummary, error) {
	if outPath == "" {
		return ExportSummary{}, errors.New("output filepath is empty")
	}
	cursor, err := i.cursor()
	if err != nil {
		return ExportSummary{}, err
	}
	if cursor.Height == 0 {
		return ExportSummary{}, errors.New("the index holds no block yet")
	}
	if err := i.checkStopBlock(cursor); err != nil {
		return ExportSummary{}, err
	}
	summary := ExportSummary{Height: cursor.Height, Hash: cursor.Hash}

	// a file of its own next to outPath, so the rename stays on one filesystem
	f, err := os.CreateTemp(filepath.Dir(outPath), filepath.Base(outPath)+".*.tmp")
	if err != nil {
		return ExportSummary{}, fmt.Errorf("failed to create export file: %w", err)
	}
	tmpPath := f.Name()
	if err := i.writeUtxos(f, &summary); err != nil {
		return ExportSummary{}, errors.Join(err, f.Close(), os.Remove(tmpPath))
	}
	// a temporary file is private to its owner; the snapshot is published
	if err := f.Chmod(0o644); err != nil {
		return ExportSummary{}, errors.Join(err, f.Close(), os.Remove(tmpPath))
	}
	if err := f.Sync(); err != nil {
		return ExportSummary{}, errors.Join(err, f.Close(), os.Remove(tmpPath))
	}
	if err := f.Close(); err != nil {
		return ExportSummary{}, errors.Join(err, os.Remove(tmpPath))
	}
	if err := os.Rename(tmpPath, outPath); err != nil {
		return ExportSummary{}, errors.Join(err, os.Remove(tmpPath))
	}
	i.logger.Info().
		Int64("height", summary.Height).
		Str("hash", summary.Hash).
		Uint64("utxos", summary.Utxos).
		Uint64("total_amount", summary.TotalAmount).
		Uint64("spendable_amount", summary.SpendableAmount).
		Msg("exported utxos")
	return summary, nil
}

// writeUtxos writes every UTXO row to f and adds it to summary.
func (i *Indexer) writeUtxos(f *os.File, summary *ExportSummary) error {
	bufWriter := bufio.NewWriter(f)
	protoWriter := protoio.NewDelimitedWriter(bufWriter)
	it := i.db.NewIterator(util.BytesPrefix([]byte(utxoKeyPrefix)), nil)
	defer it.Release()
	for it.Next() {
		var utxo qbtctypes.UTXO
		if err := utxo.Unmarshal(it.Value()); err != nil {
			return fmt.Errorf("failed to decode the row at %s: %w", it.Key(), err)
		}
		if key := string(utxoKey(utxo.Txid, utxo.Vout)); key != string(it.Key()) {
			return fmt.Errorf("the row at %s holds utxo %s", it.Key(), utxo.GetKey())
		}
		if err := protoWriter.WriteMsg(&utxo); err != nil {
			return err
		}
		summary.Utxos++
		summary.TotalAmount += utxo.Amount
		if !coreLeavesOut(utxo.ScriptPubKey.GetHex()) {
			summary.SpendableAmount += utxo.Amount
		}
		if summary.Utxos%1_000_000 == 0 {
			i.logger.Info().Uint64("count", summary.Utxos).Msg("exporting utxos")
		}
	}
	if err := it.Error(); err != nil {
		return fmt.Errorf("iterator error during export: %w", err)
	}
	return bufWriter.Flush()
}

// coreLeavesOut reports whether Bitcoin Core keeps no UTXO for an output with
// this script: one that starts with OP_RETURN or is too long to run.
func coreLeavesOut(scriptHex string) bool {
	// two hex characters per byte
	if len(scriptHex) > 2*maxScriptSize {
		return true
	}
	return strings.HasPrefix(scriptHex, opReturnHex)
}
