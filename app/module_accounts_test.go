package app

import (
	"encoding/json"
	"math/rand"
	"testing"
	"time"

	"cosmossdk.io/log/v2"
	abci "github.com/cometbft/cometbft/abci/types"
	cmtproto "github.com/cometbft/cometbft/proto/tendermint/types"
	dbm "github.com/cosmos/cosmos-db"
	"github.com/cosmos/cosmos-sdk/baseapp"
	"github.com/cosmos/cosmos-sdk/client/flags"
	"github.com/cosmos/cosmos-sdk/crypto/keys/mldsa65"
	simtestutil "github.com/cosmos/cosmos-sdk/testutil/sims"
	sdk "github.com/cosmos/cosmos-sdk/types"
	simtypes "github.com/cosmos/cosmos-sdk/types/simulation"
	authtypes "github.com/cosmos/cosmos-sdk/x/auth/types"
	bankkeeper "github.com/cosmos/cosmos-sdk/x/bank/keeper"
	banktypes "github.com/cosmos/cosmos-sdk/x/bank/types"
	govtypes "github.com/cosmos/cosmos-sdk/x/gov/types"
	"github.com/stretchr/testify/require"

	qbtckeeper "github.com/btcq-org/qbtc/x/qbtc/keeper"
	qbtcmoduletypes "github.com/btcq-org/qbtc/x/qbtc/types"
)

// genesisApp boots the full app from a simulated genesis, which edit may
// change, and returns the app and its simulation accounts. It does not run a
// block.
func genesisApp(t *testing.T, edit func(cdc map[string]json.RawMessage, a *App)) (*App, []simtypes.Account, error) {
	t.Helper()
	a := New(log.NewNopLogger(), dbm.NewMemDB(), true, simtestutil.AppOptionsMap{flags.FlagHome: t.TempDir()}, baseapp.SetChainID("qbtc-test-1"))
	r := rand.New(rand.NewSource(1))
	accounts := simtypes.RandomAccounts(r, 3)
	for i := range accounts {
		consKey, err := mldsa65.GenPrivKey()
		require.NoError(t, err)
		accounts[i].ConsKey = &consKey
	}
	appState, accounts, _, _ := simtestutil.AppStateFn(a.AppCodec(), a.SimulationManager(), a.DefaultGenesis())(
		r, accounts, simtypes.Config{ChainID: "qbtc-test-1", GenesisTime: time.Now().Unix()})
	if edit != nil {
		var state map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(appState, &state))
		edit(state, a)
		var err error
		appState, err = json.Marshal(state)
		require.NoError(t, err)
	}
	_, err := a.InitChain(&abci.RequestInitChain{ChainId: "qbtc-test-1", AppStateBytes: appState, ConsensusParams: mlDsa65ConsensusParams()})
	return a, accounts, err
}

// After genesis every module account in moduleAccPerms exists with its
// permissions, and no user transfer can open an ordinary account at the
// address of one of the qbtc module's accounts.
func TestModuleAccountsExistAfterGenesis(t *testing.T) {
	a, accounts, err := genesisApp(t, nil)
	require.NoError(t, err)
	_, err = a.FinalizeBlock(&abci.RequestFinalizeBlock{Height: 1, Time: time.Now().UTC()})
	require.NoError(t, err)
	_, err = a.Commit()
	require.NoError(t, err)
	ctx := a.NewUncachedContext(false, cmtproto.Header{Height: a.LastBlockHeight(), Time: time.Now().UTC(), ChainID: "qbtc-test-1"})

	for name, perms := range GetMaccPerms() {
		acc := a.AuthKeeper.GetAccount(ctx, authtypes.NewModuleAddress(name))
		require.NotNil(t, acc, name)
		macc, ok := acc.(sdk.ModuleAccountI)
		require.True(t, ok, name)
		require.ElementsMatch(t, perms, macc.GetPermissions(), name)
	}

	// The simulated genesis randomizes the bank params; transfers are enabled
	// by default.
	require.NoError(t, a.BankKeeper.SetParams(ctx, banktypes.DefaultParams()))
	bankMsgs := bankkeeper.NewMsgServerImpl(a.BankKeeper)
	coins := sdk.NewCoins(sdk.NewInt64Coin(sdk.DefaultBondDenom, 1))
	for _, name := range qbtcmoduletypes.ModuleAccountNames {
		to := authtypes.NewModuleAddress(name)
		_, err := bankMsgs.Send(ctx, banktypes.NewMsgSend(accounts[0].Address, to, coins))
		require.ErrorContains(t, err, "is not allowed to receive funds", name)
	}
}

// A genesis that holds an ordinary account at the address of one of the qbtc
// module's accounts does not start a chain: InitChain panics.
func TestGenesisRefusesAnOrdinaryAccountAtAModuleAddress(t *testing.T) {
	for _, name := range qbtcmoduletypes.ModuleAccountNames {
		withAccountAt := func(state map[string]json.RawMessage, a *App) {
			var auth authtypes.GenesisState
			a.AppCodec().MustUnmarshalJSON(state[authtypes.ModuleName], &auth)
			accs, err := authtypes.UnpackAccounts(auth.Accounts)
			require.NoError(t, err)
			accs = append(accs, authtypes.NewBaseAccount(authtypes.NewModuleAddress(name), nil, uint64(len(accs)), 0))
			packed, err := authtypes.PackAccounts(accs)
			require.NoError(t, err)
			auth.Accounts = packed
			state[authtypes.ModuleName] = a.AppCodec().MustMarshalJSON(&auth)
		}
		require.PanicsWithValue(t, "account is not a module account", func() {
			_, _, _ = genesisApp(t, withAccountAt)
		}, name)
	}
}

// A governance claim sends each fund its share with the bank, which refuses a
// blocked module account, and the refusal fails the whole claim. So neither
// genesis nor MsgUpdateParam may name a blocked module account as a fund
// address. This runs against the app's real bank and its block list.
func TestFundAddressCannotBeABlockedModuleAccount(t *testing.T) {
	blocked := []string{authtypes.FeeCollectorName, qbtcmoduletypes.ModuleName, qbtcmoduletypes.ReserveModuleName, qbtcmoduletypes.ReferralModuleName}

	for _, name := range blocked {
		addr := authtypes.NewModuleAddress(name).String()
		withFund := func(state map[string]json.RawMessage, a *App) {
			var gs qbtcmoduletypes.GenesisState
			a.AppCodec().MustUnmarshalJSON(state[qbtcmoduletypes.ModuleName], &gs)
			gs.StringParams = []qbtcmoduletypes.StringParam{{Key: qbtcmoduletypes.DevFundAddressKey, Value: addr}}
			state[qbtcmoduletypes.ModuleName] = a.AppCodec().MustMarshalJSON(&gs)
		}
		require.PanicsWithError(t,
			"failed to initialize qbtc genesis state: string param DevFundAddress: "+addr+" is a module account that cannot receive funds",
			func() { _, _, _ = genesisApp(t, withFund) }, name)
	}

	a, accounts, err := genesisApp(t, nil)
	require.NoError(t, err)
	ctx := a.NewUncachedContext(false, cmtproto.Header{ChainID: "qbtc-test-1"})
	msgs := qbtckeeper.NewMsgServerImpl(a.QbtcKeeper)
	gov := authtypes.NewModuleAddress(govtypes.ModuleName).String()
	for _, key := range []string{qbtcmoduletypes.DevFundAddressKey, qbtcmoduletypes.MarketingFundAddressKey} {
		for _, name := range blocked {
			_, err := msgs.UpdateParam(ctx, &qbtcmoduletypes.MsgUpdateParam{Authority: gov, Key: key, StringValue: authtypes.NewModuleAddress(name).String()})
			require.ErrorContains(t, err, "is a module account that cannot receive funds", "%s = %s", key, name)
		}
		_, err := msgs.UpdateParam(ctx, &qbtcmoduletypes.MsgUpdateParam{Authority: gov, Key: key, StringValue: accounts[0].Address.String()})
		require.NoError(t, err, "an ordinary account")
		_, err = msgs.UpdateParam(ctx, &qbtcmoduletypes.MsgUpdateParam{Authority: gov, Key: key, StringValue: ""})
		require.NoError(t, err, "unset")
	}
}
