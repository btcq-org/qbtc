package keeper_test

import (
	"bytes"
	"strings"
	"testing"

	"cosmossdk.io/collections"
	"github.com/btcq-org/qbtc/x/qbtc/types"

	"github.com/stretchr/testify/require"
)

func TestGenesis(t *testing.T) {
	genesisState := types.GenesisState{}

	f := initFixture(t)
	err := f.keeper.InitGenesis(f.ctx, genesisState)
	require.NoError(t, err)
	got, err := f.keeper.ExportGenesis(f.ctx)
	require.NoError(t, err)
	require.NotNil(t, got)

}

// Export then import keeps the governance string params, the const overrides
// and the UTXOs.
func TestGenesis_ExportImportRoundTrip(t *testing.T) {
	f := initFixture(t)
	devAddr, err := f.GetRandomQbtcAddress()
	require.NoError(t, err)
	genesisState := types.GenesisState{
		Params: []*types.Param{{Key: "EmissionCurve", Value: 9}},
		StringParams: []types.StringParam{
			{Key: types.DevFundAddressKey, Value: devAddr},
			{Key: types.MarketingFundAddressKey, Value: devAddr},
		},
		Utxos: []*types.UTXO{{Txid: "11", Vout: 1, Amount: 5, EntitledAmount: 5, ScriptPubKey: &types.ScriptPubKeyResult{Address: "a"}}},
	}

	require.NoError(t, f.keeper.InitGenesis(f.ctx, genesisState))
	exported, err := f.keeper.ExportGenesis(f.ctx)
	require.NoError(t, err)
	require.NoError(t, exported.Validate())
	require.ElementsMatch(t, genesisState.StringParams, exported.StringParams)

	imported := initFixture(t)
	require.NoError(t, imported.keeper.InitGenesis(imported.ctx, *exported))
	got, err := imported.keeper.GetStringParam(imported.ctx, types.DevFundAddressKey)
	require.NoError(t, err)
	require.Equal(t, devAddr, got)
	again, err := imported.keeper.ExportGenesis(imported.ctx)
	require.NoError(t, err)
	require.Equal(t, exported, again)
}

// InitGenesis refuses a fund address it cannot parse: InitChain does not run
// ValidateGenesis, and the gov claim handler would fail on it.
func TestGenesis_InvalidStringParam(t *testing.T) {
	f := initFixture(t)
	err := f.keeper.InitGenesis(f.ctx, types.GenesisState{
		StringParams: []types.StringParam{{Key: types.DevFundAddressKey, Value: "nope"}},
	})
	require.ErrorContains(t, err, "invalid address")
	_, err = f.keeper.StringParams.Get(f.ctx, types.DevFundAddressKey)
	require.ErrorIs(t, err, collections.ErrNotFound)
}

// InitGenesis refuses a key set twice, which would otherwise keep the last
// entry: here an empty value that would leave the fund address unset.
func TestGenesis_DuplicateStringParam(t *testing.T) {
	f := initFixture(t)
	devAddr, err := f.GetRandomQbtcAddress()
	require.NoError(t, err)
	err = f.keeper.InitGenesis(f.ctx, types.GenesisState{
		StringParams: []types.StringParam{
			{Key: types.DevFundAddressKey, Value: devAddr},
			{Key: types.DevFundAddressKey, Value: ""},
		},
	})
	require.ErrorContains(t, err, "set twice")
	_, err = f.keeper.StringParams.Get(f.ctx, types.DevFundAddressKey)
	require.ErrorIs(t, err, collections.ErrNotFound)
}

// The chunk hashes are stored at InitGenesis. The export refuses while chunks
// are left to load, since those UTXOs are only in the chunk files, and leaves
// the hashes out once every chunk is loaded, since the UTXOs are then exported.
func TestGenesis_UtxoChunkHashes(t *testing.T) {
	hashes := [][]byte{bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)}
	f := initFixture(t)
	require.NoError(t, f.keeper.InitGenesis(f.ctx, types.GenesisState{UtxoChunkHashes: hashes}))

	index, hash, done, err := f.keeper.NextUtxoChunk(f.ctx)
	require.NoError(t, err)
	require.False(t, done)
	require.Equal(t, uint64(0), index)
	require.Equal(t, hashes[0], hash)

	_, err = f.keeper.ExportGenesis(f.ctx)
	require.ErrorContains(t, err, "snapshot is loading")

	require.NoError(t, f.keeper.MarkUtxoChunkLoaded(f.ctx, 0))
	require.NoError(t, f.keeper.MarkUtxoChunkLoaded(f.ctx, 1))
	loaded, err := f.keeper.UtxoSnapshotLoaded(f.ctx)
	require.NoError(t, err)
	require.True(t, loaded)
	exported, err := f.keeper.ExportGenesis(f.ctx)
	require.NoError(t, err)
	require.Empty(t, exported.UtxoChunkHashes)
}

// An exported state must not be given the snapshot its chain started from: the
// export has a claimed UTXO at zero entitlement, and loading the snapshot over
// it would make it claimable again. InitGenesis refuses the pair and writes
// nothing, since InitChain does not run ValidateGenesis.
func TestGenesis_ExportWithSnapshotHashesRefused(t *testing.T) {
	hashes := [][]byte{bytes.Repeat([]byte{1}, 32)}
	txid := strings.Repeat("ab", 32)

	f := initFixture(t)
	require.NoError(t, f.keeper.InitGenesis(f.ctx, types.GenesisState{UtxoChunkHashes: hashes}))
	require.NoError(t, f.keeper.MarkUtxoChunkLoaded(f.ctx, 0))
	// the snapshot's UTXO, after its claim
	claimed := types.UTXO{Txid: txid, Vout: 0, Amount: 1000, EntitledAmount: 0, ScriptPubKey: &types.ScriptPubKeyResult{Address: "a"}}
	require.NoError(t, f.keeper.Utxoes.Set(f.ctx, claimed.GetKey(), claimed))

	exported, err := f.keeper.ExportGenesis(f.ctx)
	require.NoError(t, err)
	require.NoError(t, exported.Validate())
	require.Len(t, exported.Utxos, 1)
	require.Zero(t, exported.Utxos[0].EntitledAmount)
	require.Empty(t, exported.UtxoChunkHashes)

	exported.UtxoChunkHashes = hashes
	require.ErrorContains(t, exported.Validate(), "inline utxos and 1 utxo_chunk_hashes")

	imported := initFixture(t)
	require.ErrorContains(t, imported.keeper.InitGenesis(imported.ctx, *exported), "inline utxos and 1 utxo_chunk_hashes")
	_, err = imported.keeper.Utxoes.Get(imported.ctx, claimed.GetKey())
	require.ErrorIs(t, err, collections.ErrNotFound)
	_, err = imported.keeper.UtxoChunkHashes.Get(imported.ctx, 0)
	require.ErrorIs(t, err, collections.ErrNotFound)

	// without the hashes the export imports as it is, the claim included
	exported.UtxoChunkHashes = nil
	require.NoError(t, imported.keeper.InitGenesis(imported.ctx, *exported))
	got, err := imported.keeper.Utxoes.Get(imported.ctx, claimed.GetKey())
	require.NoError(t, err)
	require.Zero(t, got.EntitledAmount)
	loaded, err := imported.keeper.UtxoSnapshotLoaded(imported.ctx)
	require.NoError(t, err)
	require.True(t, loaded)
}

// The Bitcoin anchor is loaded from genesis, and an export carries the current
// tip forward as the anchor, so an imported chain continues at the next block.
func TestGenesis_BtcAnchor(t *testing.T) {
	f := initFixture(t)
	c := newRegtestChain(t, f, 800000)
	var anchor bytes.Buffer
	require.NoError(t, c.tip.Serialize(&anchor))
	genesisState := types.GenesisState{
		BtcInitialHeight:         800001,
		BtcAnchorHeader:          anchor.Bytes(),
		BtcAnchorPeriodStartTime: uint32(c.tip.Timestamp.Unix()),
	}

	imported := initFixture(t)
	require.NoError(t, imported.keeper.InitGenesis(imported.ctx, genesisState))
	exported, err := imported.keeper.ExportGenesis(imported.ctx)
	require.NoError(t, err)
	require.Equal(t, genesisState.BtcInitialHeight, exported.BtcInitialHeight)
	require.Equal(t, genesisState.BtcAnchorHeader, exported.BtcAnchorHeader)
	require.Equal(t, genesisState.BtcAnchorPeriodStartTime, exported.BtcAnchorPeriodStartTime)

	// after one more block, the export anchors at that block
	block := c.nextBlock(c.coinbase())
	c.mustSubmit(block)
	exported, err = f.keeper.ExportGenesis(f.ctx)
	require.NoError(t, err)
	var tip bytes.Buffer
	require.NoError(t, block.Header.Serialize(&tip))
	require.Equal(t, uint64(800002), exported.BtcInitialHeight)
	require.Equal(t, tip.Bytes(), exported.BtcAnchorHeader)
}
