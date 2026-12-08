package app

import (
	"context"
	"math/rand"
	"testing"
	"time"

	abci "github.com/cometbft/cometbft/abci/types"
	"github.com/cometbft/cometbft/crypto/ed25519"
	cmtmldsa65 "github.com/cometbft/cometbft/crypto/mldsa65"
	cmtproto "github.com/cometbft/cometbft/proto/tendermint/types"
	dbm "github.com/cosmos/cosmos-db"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/anypb"

	"cosmossdk.io/log/v2"
	sdkmath "cosmossdk.io/math"

	"github.com/cosmos/cosmos-sdk/baseapp"
	"github.com/cosmos/cosmos-sdk/client/flags"
	codectypes "github.com/cosmos/cosmos-sdk/codec/types"
	sdked25519 "github.com/cosmos/cosmos-sdk/crypto/keys/ed25519"
	"github.com/cosmos/cosmos-sdk/crypto/keys/mldsa65"
	simtestutil "github.com/cosmos/cosmos-sdk/testutil/sims"
	sdk "github.com/cosmos/cosmos-sdk/types"
	sdkerrors "github.com/cosmos/cosmos-sdk/types/errors"
	simtypes "github.com/cosmos/cosmos-sdk/types/simulation"
	"github.com/cosmos/cosmos-sdk/types/tx/signing"
	authsigning "github.com/cosmos/cosmos-sdk/x/auth/signing"
	authtypes "github.com/cosmos/cosmos-sdk/x/auth/types"
	"github.com/cosmos/cosmos-sdk/x/authz"
	banktypes "github.com/cosmos/cosmos-sdk/x/bank/types"
	consensustypes "github.com/cosmos/cosmos-sdk/x/consensus/types"
	govtypes "github.com/cosmos/cosmos-sdk/x/gov/types"
	govv1 "github.com/cosmos/cosmos-sdk/x/gov/types/v1"
	stakingtypes "github.com/cosmos/cosmos-sdk/x/staking/types"
	txsigning "github.com/cosmos/cosmos-sdk/x/tx/signing"
	"github.com/cosmos/cosmos-sdk/x/tx/signing/direct"

	qbtcmoduletypes "github.com/btcq-org/qbtc/x/qbtc/types"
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

func TestCheckValidatorKeyTypeUpdates(t *testing.T) {
	authority := authtypes.NewModuleAddress(govtypes.ModuleName).String()
	update := func(keyTypes ...string) *consensustypes.MsgUpdateParams {
		params := mlDsa65ConsensusParams()
		return &consensustypes.MsgUpdateParams{
			Authority: authority, Block: params.Block, Evidence: params.Evidence,
			Validator: &cmtproto.ValidatorParams{PubKeyTypes: keyTypes},
		}
	}
	exec := func(msgs ...sdk.Msg) sdk.Msg {
		m := authz.NewMsgExec(sdk.AccAddress("grantee"), msgs)
		return &m
	}
	proposal := func(msgs ...sdk.Msg) sdk.Msg {
		m, err := govv1.NewMsgSubmitProposal(msgs, nil, authority, "", "title", "summary", false)
		require.NoError(t, err)
		return m
	}
	send := &banktypes.MsgSend{FromAddress: authority, ToAddress: authority}

	for _, tc := range []struct {
		name string
		msgs []sdk.Msg
		ok   bool
	}{
		{name: "ml_dsa_65 only", msgs: []sdk.Msg{update(cmtmldsa65.KeyType)}, ok: true},
		{name: "other messages", msgs: []sdk.Msg{send, exec(send), proposal(send)}, ok: true},
		{name: "ml_dsa_65 only, nested and in a proposal", msgs: []sdk.Msg{exec(update(cmtmldsa65.KeyType)), proposal(update(cmtmldsa65.KeyType))}, ok: true},
		{name: "ed25519", msgs: []sdk.Msg{update(ed25519.KeyType)}},
		{name: "ed25519 next to ml_dsa_65", msgs: []sdk.Msg{update(ed25519.KeyType, cmtmldsa65.KeyType)}},
		{name: "no key types", msgs: []sdk.Msg{update()}},
		{name: "no validator params", msgs: []sdk.Msg{&consensustypes.MsgUpdateParams{Authority: authority}}},
		{name: "after another message", msgs: []sdk.Msg{send, update(ed25519.KeyType)}},
		{name: "in authz MsgExec", msgs: []sdk.Msg{exec(update(ed25519.KeyType))}},
		{name: "in MsgExec in MsgExec", msgs: []sdk.Msg{exec(exec(update(ed25519.KeyType)))}},
		{name: "in a proposal", msgs: []sdk.Msg{proposal(send, update(ed25519.KeyType, cmtmldsa65.KeyType))}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkValidatorKeyTypeUpdates(tc.msgs)
			if tc.ok {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, sdkerrors.ErrInvalidRequest)
			require.ErrorContains(t, err, "the chain accepts only")
		})
	}
}

// When the consensus params authority is an ordinary account, its update is
// a transaction, and a later transaction of the same block would see the
// changed list before the EndBlocker restores it: a MsgCreateValidator there
// could add an ed25519 validator, and CometBFT would halt once it had voting
// power. The ante handler refuses the update, so the validator is refused too.
func TestAnteHandler_RefusesKeyTypeUpdateFromAnAccountAuthority(t *testing.T) {
	appOptions := make(simtestutil.AppOptionsMap, 0)
	appOptions[flags.FlagHome] = t.TempDir()
	application := New(log.NewNopLogger(), dbm.NewMemDB(), true, appOptions, baseapp.SetChainID("qbtc-test-1"))

	authority := newMlDsa65Key(t)
	authorityAddr := sdk.AccAddress(authority.PubKey().Address())
	operator := newMlDsa65Key(t)
	operatorAddr := sdk.AccAddress(operator.PubKey().Address())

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
	genesisParams := mlDsa65ConsensusParams()
	genesisParams.Authority = &cmtproto.AuthorityParams{Authority: authorityAddr.String()}
	_, err := application.InitChain(&abci.RequestInitChain{
		ChainId: "qbtc-test-1", AppStateBytes: appState, ConsensusParams: genesisParams, InitialHeight: 1,
	})
	require.NoError(t, err)
	block := func(height int64, txs ...[]byte) *abci.ResponseFinalizeBlock {
		t.Helper()
		res, err := application.FinalizeBlock(&abci.RequestFinalizeBlock{Height: height, Time: now.Add(time.Duration(height) * time.Second), Txs: txs})
		require.NoError(t, err)
		_, err = application.Commit()
		require.NoError(t, err)
		return res
	}
	block(1)

	ctx := application.NewUncachedContext(false, cmtproto.Header{Height: 1, ChainID: "qbtc-test-1"})
	bondDenom, err := application.StakingKeeper.BondDenom(ctx)
	require.NoError(t, err)
	for _, addr := range []sdk.AccAddress{authorityAddr, operatorAddr} {
		coins := sdk.NewCoins(sdk.NewCoin(bondDenom, sdkmath.NewIntWithDecimal(1, 18)))
		require.NoError(t, application.BankKeeper.MintCoins(ctx, qbtcmoduletypes.ModuleName, coins))
		require.NoError(t, application.BankKeeper.SendCoinsFromModuleToAccount(ctx, qbtcmoduletypes.ModuleName, addr, coins))
	}
	block(2)
	ctx = application.NewUncachedContext(false, cmtproto.Header{Height: 2, ChainID: "qbtc-test-1"})

	stored, err := application.ConsensusParamsKeeper.ParamsStore.Get(ctx)
	require.NoError(t, err)
	widen := &consensustypes.MsgUpdateParams{
		Authority: authorityAddr.String(), Block: stored.Block, Evidence: stored.Evidence,
		Validator: &cmtproto.ValidatorParams{PubKeyTypes: []string{ed25519.KeyType, cmtmldsa65.KeyType}},
	}
	create, err := stakingtypes.NewMsgCreateValidator(
		sdk.ValAddress(operatorAddr).String(), sdked25519.GenPrivKey().PubKey(), sdk.NewCoin(bondDenom, sdkmath.OneInt()),
		stakingtypes.Description{Moniker: "ed25519"},
		stakingtypes.NewCommissionRates(sdkmath.LegacyNewDecWithPrec(1, 1), sdkmath.LegacyNewDecWithPrec(2, 1), sdkmath.LegacyNewDecWithPrec(1, 2)),
		sdkmath.OneInt(),
	)
	require.NoError(t, err)

	res := block(3, signedTx(t, application, ctx, authority, widen), signedTx(t, application, ctx, operator, create))
	require.NotZero(t, res.TxResults[0].Code, "the update is refused")
	require.Contains(t, res.TxResults[0].Log, "the chain accepts only")
	require.NotZero(t, res.TxResults[1].Code, "the ed25519 validator is refused")
	ctx = application.NewUncachedContext(false, cmtproto.Header{Height: 3, ChainID: "qbtc-test-1"})
	_, err = application.StakingKeeper.GetValidator(ctx, sdk.ValAddress(operatorAddr))
	require.ErrorIs(t, err, stakingtypes.ErrNoValidatorFound)

	// the account authority can still change other params
	stored, err = application.ConsensusParamsKeeper.ParamsStore.Get(ctx)
	require.NoError(t, err)
	gasLimit := &consensustypes.MsgUpdateParams{
		Authority: authorityAddr.String(), Block: &cmtproto.BlockParams{MaxBytes: stored.Block.MaxBytes, MaxGas: 55_000_000},
		Evidence: stored.Evidence, Validator: &cmtproto.ValidatorParams{PubKeyTypes: []string{cmtmldsa65.KeyType}},
	}
	res = block(4, signedTx(t, application, ctx, authority, gasLimit))
	require.Zero(t, res.TxResults[0].Code, res.TxResults[0].Log)
	require.Equal(t, int64(55_000_000), res.ConsensusParamUpdates.Block.MaxGas)
}

// signedTx signs msgs with priv in SIGN_MODE_DIRECT, at the account's
// current sequence, and encodes the transaction.
func signedTx(t *testing.T, application *App, ctx sdk.Context, priv *mldsa65.PrivKey, msgs ...sdk.Msg) []byte {
	t.Helper()
	txCfg := application.TxConfig()
	builder := txCfg.NewTxBuilder()
	require.NoError(t, builder.SetMsgs(msgs...))
	builder.SetGasLimit(5_000_000)
	addr := sdk.AccAddress(priv.PubKey().Address())
	acc := application.AuthKeeper.GetAccount(ctx, addr)
	require.NotNil(t, acc)
	pubKey := priv.PubKey().(*mldsa65.PubKey)
	sig := signing.SignatureV2{PubKey: pubKey, Data: &signing.SingleSignatureData{SignMode: signing.SignMode_SIGN_MODE_DIRECT}, Sequence: acc.GetSequence()}
	require.NoError(t, builder.SetSignatures(sig))
	anyPk, err := codectypes.NewAnyWithValue(pubKey)
	require.NoError(t, err)
	signerData := txsigning.SignerData{
		Address: addr.String(), ChainID: "qbtc-test-1", AccountNumber: acc.GetAccountNumber(), Sequence: acc.GetSequence(),
		PubKey: &anypb.Any{TypeUrl: anyPk.TypeUrl, Value: anyPk.Value},
	}
	signDoc, err := direct.SignModeHandler{}.GetSignBytes(context.Background(), signerData, builder.GetTx().(authsigning.V2AdaptableTx).GetSigningTxData())
	require.NoError(t, err)
	sig.Data = &signing.SingleSignatureData{SignMode: signing.SignMode_SIGN_MODE_DIRECT, Signature: signRaw(t, priv, signDoc)}
	require.NoError(t, builder.SetSignatures(sig))
	bz, err := txCfg.TxEncoder()(builder.GetTx())
	require.NoError(t, err)
	return bz
}
