package app

import (
	"math/rand"
	"testing"
	"time"

	abci "github.com/cometbft/cometbft/abci/types"
	"github.com/cometbft/cometbft/crypto/ed25519"
	cmtmldsa65 "github.com/cometbft/cometbft/crypto/mldsa65"
	cmtproto "github.com/cometbft/cometbft/proto/tendermint/types"
	dbm "github.com/cosmos/cosmos-db"
	"github.com/stretchr/testify/require"

	"cosmossdk.io/log/v2"

	"github.com/cosmos/cosmos-sdk/baseapp"
	"github.com/cosmos/cosmos-sdk/client/flags"
	"github.com/cosmos/cosmos-sdk/crypto/keys/mldsa65"
	simtestutil "github.com/cosmos/cosmos-sdk/testutil/sims"
	simtypes "github.com/cosmos/cosmos-sdk/types/simulation"
	authtypes "github.com/cosmos/cosmos-sdk/x/auth/types"
	consensustypes "github.com/cosmos/cosmos-sdk/x/consensus/types"
	govtypes "github.com/cosmos/cosmos-sdk/x/gov/types"
)

func TestRestoreValidatorKeyTypes(t *testing.T) {
	application, baseCtx, _ := setupTestApp(t)
	store := application.ConsensusParamsKeeper.ParamsStore
	mlDsa65Only := []string{cmtmldsa65.KeyType}

	tests := []struct {
		name      string
		validator *cmtproto.ValidatorParams
		restored  bool
	}{
		{name: "ml_dsa_65 only", validator: &cmtproto.ValidatorParams{PubKeyTypes: mlDsa65Only}},
		{name: "ed25519 only", validator: &cmtproto.ValidatorParams{PubKeyTypes: []string{ed25519.KeyType}}, restored: true},
		{name: "ed25519 next to ml_dsa_65", validator: &cmtproto.ValidatorParams{PubKeyTypes: []string{ed25519.KeyType, cmtmldsa65.KeyType}}, restored: true},
		{name: "ml_dsa_65 next to ed25519", validator: &cmtproto.ValidatorParams{PubKeyTypes: []string{cmtmldsa65.KeyType, ed25519.KeyType}}, restored: true},
		{name: "ml_dsa_65 twice", validator: &cmtproto.ValidatorParams{PubKeyTypes: []string{cmtmldsa65.KeyType, cmtmldsa65.KeyType}}, restored: true},
		{name: "empty list", validator: &cmtproto.ValidatorParams{}, restored: true},
		{name: "no validator params", restored: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctx, _ := baseCtx.CacheContext()
			params := *mlDsa65ConsensusParams()
			params.Block = &cmtproto.BlockParams{MaxBytes: 1_000_000, MaxGas: 77_000_000}
			params.Validator = tc.validator
			require.NoError(t, store.Set(ctx, params))

			rejected, restored, err := restoreValidatorKeyTypes(ctx, store)
			require.NoError(t, err)
			require.Equal(t, tc.restored, restored)
			if tc.restored && tc.validator != nil {
				require.Equal(t, tc.validator.PubKeyTypes, rejected)
			} else {
				require.Empty(t, rejected)
			}

			got, err := store.Get(ctx)
			require.NoError(t, err)
			require.Equal(t, mlDsa65Only, got.Validator.PubKeyTypes)
			params.Validator = &cmtproto.ValidatorParams{PubKeyTypes: mlDsa65Only}
			require.Equal(t, params, got, "the other consensus params are kept")
		})
	}

	t.Run("params never stored", func(t *testing.T) {
		ctx, _ := baseCtx.CacheContext()
		require.NoError(t, store.Remove(ctx))
		_, restored, err := restoreValidatorKeyTypes(ctx, store)
		require.NoError(t, err)
		require.False(t, restored)
		has, err := store.Has(ctx)
		require.NoError(t, err)
		require.False(t, has)
	})
}

// A governance MsgUpdateParams that changes block.max_gas has to restate
// validator.pub_key_types, and the consensus module accepts any key type
// CometBFT knows there. The block's EndBlocker keeps the gas change and writes
// the key types back.
func TestEndBlocker_KeepsValidatorKeyTypesAcrossGovernanceUpdate(t *testing.T) {
	application, baseCtx, _ := setupTestApp(t)
	store := application.ConsensusParamsKeeper.ParamsStore
	authority := authtypes.NewModuleAddress(govtypes.ModuleName).String()
	current := mlDsa65ConsensusParams()

	for _, keyTypes := range [][]string{
		{ed25519.KeyType},
		{ed25519.KeyType, cmtmldsa65.KeyType},
		{cmtmldsa65.KeyType},
	} {
		ctx, _ := baseCtx.CacheContext()
		require.NoError(t, store.Set(ctx, *current))

		_, err := application.ConsensusParamsKeeper.UpdateParams(ctx, &consensustypes.MsgUpdateParams{
			Authority: authority,
			Block:     &cmtproto.BlockParams{MaxBytes: current.Block.MaxBytes, MaxGas: 55_000_000},
			Evidence:  current.Evidence,
			Validator: &cmtproto.ValidatorParams{PubKeyTypes: keyTypes},
		})
		require.NoError(t, err, "the consensus module accepts %v", keyTypes)
		stored, err := store.Get(ctx)
		require.NoError(t, err)
		require.Equal(t, keyTypes, stored.Validator.PubKeyTypes)

		res, err := application.endBlocker(ctx)
		require.NoError(t, err)

		stored, err = store.Get(ctx)
		require.NoError(t, err)
		require.Equal(t, []string{cmtmldsa65.KeyType}, stored.Validator.PubKeyTypes, "after an update to %v", keyTypes)
		require.Equal(t, int64(55_000_000), stored.Block.MaxGas, "the rest of the update is kept")

		var events []abci.Event
		for _, e := range res.Events {
			if e.Type == EventTypeValidatorKeyTypesRestored {
				events = append(events, e)
			}
		}
		if len(keyTypes) == 1 && keyTypes[0] == cmtmldsa65.KeyType {
			require.Empty(t, events, "a correct update is left alone")
			continue
		}
		require.Len(t, events, 1)
		require.Equal(t, "restored", events[0].Attributes[1].Key)
		require.Equal(t, cmtmldsa65.KeyType, events[0].Attributes[1].Value)
	}
}

// The guard is the EndBlocker the app runs: a block that ends with other key
// types in the store returns ml_dsa_65 to CometBFT, so they never take effect.
func TestFinalizeBlock_ReturnsMlDsa65ValidatorKeyTypes(t *testing.T) {
	appOptions := make(simtestutil.AppOptionsMap, 0)
	appOptions[flags.FlagHome] = t.TempDir()
	application := New(log.NewNopLogger(), dbm.NewMemDB(), true, appOptions, baseapp.SetChainID("qbtc-test-1"))

	r := rand.New(rand.NewSource(1))
	accounts := simtypes.RandomAccounts(r, 3)
	for i := range accounts {
		consKey, err := mldsa65.GenPrivKey()
		require.NoError(t, err)
		accounts[i].ConsKey = &consKey
	}
	now := time.Now().UTC()
	appStateFn := simtestutil.AppStateFn(application.AppCodec(), application.SimulationManager(), application.DefaultGenesis())
	appState, _, _, _ := appStateFn(r, accounts, simtypes.Config{ChainID: "qbtc-test-1", GenesisTime: now.Unix()})
	_, err := application.InitChain(&abci.RequestInitChain{
		ChainId:         "qbtc-test-1",
		AppStateBytes:   appState,
		ConsensusParams: mlDsa65ConsensusParams(),
		InitialHeight:   1,
	})
	require.NoError(t, err)
	store := application.ConsensusParamsKeeper.ParamsStore
	block := func(height int64) *abci.ResponseFinalizeBlock {
		t.Helper()
		res, err := application.FinalizeBlock(&abci.RequestFinalizeBlock{Height: height, Time: now.Add(time.Duration(height) * time.Second)})
		require.NoError(t, err)
		_, err = application.Commit()
		require.NoError(t, err)
		return res
	}
	restoredEvents := func(res *abci.ResponseFinalizeBlock) (events []abci.Event) {
		for _, e := range res.Events {
			if e.Type == EventTypeValidatorKeyTypesRestored {
				events = append(events, e)
			}
		}
		return events
	}

	res := block(1)
	require.Equal(t, []string{cmtmldsa65.KeyType}, res.ConsensusParamUpdates.Validator.PubKeyTypes)
	require.Empty(t, restoredEvents(res), "the genesis params are left alone")

	// What a passed proposal leaves in the store, written between two blocks.
	ctx := application.NewUncachedContext(false, cmtproto.Header{Height: 1})
	params, err := store.Get(ctx)
	require.NoError(t, err)
	params.Validator = &cmtproto.ValidatorParams{PubKeyTypes: []string{ed25519.KeyType}}
	require.NoError(t, store.Set(ctx, params))

	res = block(2)
	require.Equal(t, []string{cmtmldsa65.KeyType}, res.ConsensusParamUpdates.Validator.PubKeyTypes)
	events := restoredEvents(res)
	require.Len(t, events, 1)
	require.Equal(t, "rejected", events[0].Attributes[0].Key)
	require.Equal(t, ed25519.KeyType, events[0].Attributes[0].Value)

	committed, err := store.Get(application.NewUncachedContext(false, cmtproto.Header{Height: 2}))
	require.NoError(t, err)
	require.Equal(t, []string{cmtmldsa65.KeyType}, committed.Validator.PubKeyTypes)

	res = block(3)
	require.Empty(t, restoredEvents(res))
}
