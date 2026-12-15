package keeper_test

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"cosmossdk.io/collections"
	"github.com/btcsuite/btcd/wire"
	"github.com/consensys/gnark/frontend"
	sdk "github.com/cosmos/cosmos-sdk/types"
	"github.com/stretchr/testify/require"

	"github.com/btcq-org/qbtc/x/qbtc/types"
	"github.com/btcq-org/qbtc/x/qbtc/zk"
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
		Utxos: []*types.UTXO{{Txid: strings.Repeat("11", 32), Vout: 1, Amount: 5, EntitledAmount: 5, ScriptPubKey: &types.ScriptPubKeyResult{Address: "a"}}},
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

// InitGenesis refuses a fund address it cannot parse: the gov claim handler
// would fail on it.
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
	// Genesis checks the anchor against Bitcoin mainnet's proof of work, so
	// the imported anchor is a real mainnet header.
	mainnet := mainnetHeader(t, mainnetHeader923827)
	var anchor bytes.Buffer
	require.NoError(t, mainnet.Serialize(&anchor))
	genesisState := types.GenesisState{
		BtcInitialHeight:         923828,
		BtcAnchorHeader:          anchor.Bytes(),
		BtcAnchorPeriodStartTime: uint32(mainnet.Timestamp.Unix()),
	}

	imported := initFixture(t)
	require.NoError(t, imported.keeper.InitGenesis(imported.ctx, genesisState))
	exported, err := imported.keeper.ExportGenesis(imported.ctx)
	require.NoError(t, err)
	require.Equal(t, genesisState.BtcInitialHeight, exported.BtcInitialHeight)
	require.Equal(t, genesisState.BtcAnchorHeader, exported.BtcAnchorHeader)
	require.Equal(t, genesisState.BtcAnchorPeriodStartTime, exported.BtcAnchorPeriodStartTime)

	// after one more block, the export anchors at that block
	f := initFixture(t)
	c := newRegtestChain(t, f, 800000)
	block := c.nextBlock(c.coinbase())
	c.mustSubmit(block)
	exported, err = f.keeper.ExportGenesis(f.ctx)
	require.NoError(t, err)
	var tip bytes.Buffer
	require.NoError(t, block.Header.Serialize(&tip))
	require.Equal(t, uint64(800002), exported.BtcInitialHeight)
	require.Equal(t, tip.Bytes(), exported.BtcAnchorHeader)
}

// A chain that starts at Bitcoin height 1 has block 0 as its anchor and last
// processed height 0. Its export, before any block, keeps the initial height:
// genesis validation refuses an anchor without one.
func TestGenesis_ExportKeepsInitialHeightOne(t *testing.T) {
	f := initFixture(t)
	newRegtestChain(t, f, 0)
	exported, err := f.keeper.ExportGenesis(f.ctx)
	require.NoError(t, err)
	require.NotEmpty(t, exported.BtcAnchorHeader)
	require.Equal(t, uint64(1), exported.BtcInitialHeight)

	// no anchor, no initial height
	empty := initFixture(t)
	exported, err = empty.keeper.ExportGenesis(empty.ctx)
	require.NoError(t, err)
	require.Empty(t, exported.BtcAnchorHeader)
	require.Zero(t, exported.BtcInitialHeight)
}

// Bitcoin lets a block's timestamp go back below that of the first block of
// its difficulty period, and the chain accepts such a block as its tip. The
// export then has a period start later than its anchor's timestamp, which
// genesis validation must accept (TestGenesisState_ValidateBtcAnchor).
func TestGenesis_ExportsTipOlderThanPeriodStart(t *testing.T) {
	f := initFixture(t)
	c := newRegtestChain(t, f, 800000)
	periodStart, err := f.keeper.BtcPeriodStartTime.Get(f.ctx)
	require.NoError(t, err)

	block := c.nextBlock(c.coinbase())
	block.Header.Timestamp = time.Unix(int64(periodStart)-600, 0)
	mineHeader(t, &block.Header, c.params)
	c.mustSubmit(block)

	exported, err := f.keeper.ExportGenesis(f.ctx)
	require.NoError(t, err)
	require.Equal(t, uint32(periodStart), exported.BtcAnchorPeriodStartTime)
	var anchor wire.BlockHeader
	require.NoError(t, anchor.Deserialize(bytes.NewReader(exported.BtcAnchorHeader)))
	require.Less(t, anchor.Timestamp.Unix(), int64(exported.BtcAnchorPeriodStartTime))
}

// sixtyFourInputsCircuit has the claim circuit's 64 public inputs and checks
// nothing, so its key can be set up quickly from the unsafe test SRS.
type sixtyFourInputsCircuit struct {
	In [zk.ClaimCircuitNbPublicInputs]frontend.Variable `gnark:",public"`
}

func (c *sixtyFourInputsCircuit) Define(api frontend.API) error {
	api.AssertIsEqual(c.In[0], c.In[0])
	return nil
}

// InitChain runs InitGenesis without the module's ValidateGenesis, so
// InitGenesis must refuse every genesis that Validate refuses, before it
// writes anything.
func TestGenesis_InitGenesisRefusesWhatValidateRefuses(t *testing.T) {
	f := initFixture(t)
	addr, err := f.GetRandomQbtcAddress()
	require.NoError(t, err)

	// an 80-byte header that does not meet its proof-of-work target
	var header bytes.Buffer
	require.NoError(t, (&wire.BlockHeader{Version: 4, Timestamp: time.Unix(1_700_000_000, 0), Bits: 0x1d00ffff}).Serialize(&header))

	// a verifying key with the claim circuit's public inputs, from the unsafe test SRS
	setup, err := zk.SetupCircuitWithOptions(&sixtyFourInputsCircuit{}, zk.TestSetupOptions())
	require.NoError(t, err)
	testKey, err := zk.SerializeVerifyingKey(setup.VerifyingKey)
	require.NoError(t, err)

	utxo := &types.UTXO{Txid: strings.Repeat("11", 32), Vout: 1, Amount: 5, EntitledAmount: 5, ScriptPubKey: &types.ScriptPubKeyResult{Address: "a"}}
	cases := map[string]types.GenesisState{
		"anchor of 3 bytes":                {BtcInitialHeight: 2, BtcAnchorHeader: []byte{1, 2, 3}, BtcAnchorPeriodStartTime: 1},
		"anchor without proof of work":     {BtcInitialHeight: 2, BtcAnchorHeader: header.Bytes(), BtcAnchorPeriodStartTime: 1},
		"anchor without an initial height": {BtcAnchorHeader: header.Bytes(), BtcAnchorPeriodStartTime: 1},
		"initial height without an anchor": {BtcInitialHeight: 2},
		"UTXO chunk hash of 5 bytes":       {UtxoChunkHashes: [][]byte{{1, 2, 3, 4, 5}}},
		"referral stats twice for one address": {ReferralStats: []types.ReferralStats{
			{Address: addr, ReferredClaims: 1}, {Address: addr, ReferredClaims: 2},
		}},
		"verifying key from the unsafe test SRS": {ZkVerifyingKey: testKey},
	}
	for name, gs := range cases {
		t.Run(name, func(t *testing.T) {
			gs.Utxos = []*types.UTXO{utxo}
			validateErr := gs.Validate()
			require.Error(t, validateErr)

			ctx, _ := sdk.UnwrapSDKContext(f.ctx).CacheContext()
			err := f.keeper.InitGenesis(ctx, gs)
			require.ErrorContains(t, err, validateErr.Error())

			// nothing was written
			_, err = f.keeper.Utxoes.Get(ctx, utxo.GetKey())
			require.ErrorIs(t, err, collections.ErrNotFound)
			_, err = f.keeper.BtcTipHeader.Get(ctx)
			require.ErrorIs(t, err, collections.ErrNotFound)
			_, err = f.keeper.LastProcessedBlock.Get(ctx)
			require.ErrorIs(t, err, collections.ErrNotFound)
			_, err = f.keeper.ZkVerifyingKey.Get(ctx)
			require.ErrorIs(t, err, collections.ErrNotFound)
		})
	}
}

// InitChain does not run ValidateGenesis, so InitGenesis itself refuses a
// second spelling of a txid, which would be a second claimable UTXO.
func TestGenesis_InitGenesisRefusesNonCanonicalUtxos(t *testing.T) {
	f := initFixture(t)
	txid := strings.Repeat("ab", 32)
	err := f.keeper.InitGenesis(f.ctx, types.GenesisState{Utxos: []*types.UTXO{
		{Txid: txid, Vout: 0, Amount: 5, EntitledAmount: 5},
		{Txid: strings.ToUpper(txid), Vout: 0, Amount: 5, EntitledAmount: 5},
	}})
	require.ErrorContains(t, err, "txid must be lowercase hex")
	has, err := f.keeper.Utxoes.Has(f.ctx, txid+"-0")
	require.NoError(t, err)
	require.False(t, has, "nothing is written")
}
