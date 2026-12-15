package keeper_test

import (
	"encoding/hex"
	"testing"

	storetypes "github.com/cosmos/cosmos-sdk/store/v2/types"
	sdk "github.com/cosmos/cosmos-sdk/types"
	"github.com/golang/mock/gomock"
	"github.com/stretchr/testify/require"
	protov2 "google.golang.org/protobuf/proto"

	"github.com/btcq-org/qbtc/constants"
	"github.com/btcq-org/qbtc/x/qbtc/keeper"
	"github.com/btcq-org/qbtc/x/qbtc/types"
	"github.com/btcq-org/qbtc/x/qbtc/zk"
	"github.com/btcq-org/qbtc/x/qbtc/zk/zktest"
)

type msgsTx struct{ msgs []sdk.Msg }

func (t msgsTx) GetMsgs() []sdk.Msg                    { return t.msgs }
func (t msgsTx) GetMsgsV2() ([]protov2.Message, error) { return nil, nil }

func TestClaimProofDecorator(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}

	f := setupClaimTest(t)
	const txid = "cccc000000000000000000000000000000000000000000000000000000000001"
	utxo := types.UTXO{
		Txid:           txid,
		Vout:           0,
		Amount:         100_000_000,
		EntitledAmount: 70_000_000,
		ScriptPubKey:   &types.ScriptPubKeyResult{Address: f.btcAddress},
	}
	require.NoError(t, f.keeper.Utxoes.Set(f.ctx, utxo.GetKey(), utxo))

	proof, pubKeyHash := f.generateProof(t)
	valid := &types.MsgClaimWithProof{
		BitcoinAddress:   f.btcAddress,
		Claimer:          f.claimerAddr,
		Broadcaster:      f.claimerAddr,
		Utxos:            []types.UTXORef{{Txid: txid, Vout: 0}},
		Proof:            hex.EncodeToString(proof),
		PubKeyHashSha256: hex.EncodeToString(pubKeyHash[:]),
	}
	bogus := *valid
	bogus.Proof = hex.EncodeToString(zktest.WellFormedProof(zk.ClaimCircuitNbCommitments))

	decorator := keeper.NewClaimProofDecorator(f.keeper)
	ante := func(ctx sdk.Context, msgs ...sdk.Msg) (sdk.Context, bool, error) {
		t.Helper()
		var nextCtx sdk.Context
		called := false
		_, err := decorator.AnteHandle(ctx, msgsTx{msgs: msgs}, false, func(ctx sdk.Context, _ sdk.Tx, _ bool) (sdk.Context, error) {
			nextCtx, called = ctx, true
			return ctx, nil
		})
		return nextCtx, called, err
	}
	simulate := func(ctx sdk.Context, msgs ...sdk.Msg) error {
		t.Helper()
		_, err := decorator.AnteHandle(ctx, msgsTx{msgs: msgs}, true, func(ctx sdk.Context, _ sdk.Tx, _ bool) (sdk.Context, error) {
			return ctx, nil
		})
		return err
	}
	// checkCtx and recheckCtx are fresh copies of the state, as CheckTx and
	// ReCheckTx see it after a commit.
	checkCtx := func() sdk.Context {
		ctx, _ := f.ctx.CacheContext()
		return ctx.WithIsCheckTx(true)
	}
	recheckCtx := func() sdk.Context {
		ctx, _ := f.ctx.CacheContext()
		return ctx.WithIsReCheckTx(true)
	}
	server := keeper.NewMsgServerImpl(f.keeper)

	t.Run("non-claim tx passes through", func(t *testing.T) {
		ctx, _ := f.ctx.CacheContext()
		require.NoError(t, f.keeper.ConstOverrides.Set(ctx, constants.ClaimWithProofDisabled.String(), 1))
		_, called, err := ante(ctx, &types.MsgEmpty{})
		require.NoError(t, err)
		require.True(t, called)
	})

	t.Run("valid claim is verified once, in the ante handler", func(t *testing.T) {
		anteCtx, called, err := ante(f.ctx, valid)
		require.NoError(t, err)
		require.True(t, called)

		f.bankKeeper.EXPECT().MintCoins(gomock.Any(), types.ModuleName, gomock.Any()).Return(nil).Times(1)
		f.bankKeeper.EXPECT().SendCoinsFromModuleToAccount(gomock.Any(), types.ModuleName, gomock.Any(), gomock.Any()).Return(nil).Times(1)
		// With the ante handler's record the handler processes the claim.
		ctx, _ := anteCtx.CacheContext()
		resp, err := server.ClaimWithProof(ctx, valid)
		require.NoError(t, err)
		require.Equal(t, uint64(70_000_000), resp.TotalAmountClaimed)
		// The same claim on the same state without the record is rejected.
		ctx, _ = f.ctx.CacheContext()
		_, err = server.ClaimWithProof(ctx, valid)
		require.ErrorContains(t, err, "must be the only message of its transaction")
	})

	t.Run("the record covers only the claim that was verified", func(t *testing.T) {
		anteCtx, _, err := ante(f.ctx, valid)
		require.NoError(t, err)
		ctx, _ := anteCtx.CacheContext()
		_, err = server.ClaimWithProof(ctx, &bogus)
		require.ErrorContains(t, err, "must be the only message of its transaction")
	})

	t.Run("invalid proof is rejected in CheckTx", func(t *testing.T) {
		_, called, err := ante(checkCtx(), &bogus)
		require.ErrorContains(t, err, "proof verification failed")
		require.False(t, called)
	})

	t.Run("ReCheckTx skips the proof", func(t *testing.T) {
		_, called, err := ante(recheckCtx(), &bogus)
		require.NoError(t, err)
		require.True(t, called)
	})

	// Another holder's UTXO. A claim is checked against the address it names,
	// whatever it lists and whatever happens to the UTXOs it lists.
	other := types.UTXO{
		Txid:           "cccc000000000000000000000000000000000000000000000000000000000002",
		Amount:         100_000_000,
		EntitledAmount: 70_000_000,
		ScriptPubKey:   &types.ScriptPubKeyResult{Address: bitcoinAddressFromHash([20]byte{0xbb})},
	}
	require.NoError(t, f.keeper.Utxoes.Set(f.ctx, other.GetKey(), other))
	otherRef := types.UTXORef{Txid: other.Txid, Vout: 0}

	t.Run("a claim that lists another holder's UTXO stays at its own address", func(t *testing.T) {
		listsOther := *valid
		listsOther.Utxos = []types.UTXORef{{Txid: txid, Vout: 0}, otherRef}
		_, _, err := ante(checkCtx(), &listsOther)
		require.NoError(t, err)

		// A block claims its own UTXO: ReCheckTx drops it, and the other
		// holder's address is not recorded.
		ctx, _ := f.ctx.CacheContext()
		claimed := utxo
		claimed.EntitledAmount = 0
		require.NoError(t, f.keeper.Utxoes.Set(ctx, claimed.GetKey(), claimed))
		ctx = ctx.WithIsReCheckTx(true)
		_, called, err := ante(ctx, &listsOther)
		require.ErrorContains(t, err, "no valid claimable UTXOs found at Bitcoin address "+f.btcAddress)
		require.False(t, called)
		pending, err := f.keeper.PendingClaimAddresses.Has(ctx, other.ScriptPubKey.Address)
		require.NoError(t, err)
		require.False(t, pending)
		// The proposer leaves it out too.
		_, err = f.keeper.ClaimBitcoinAddress(ctx, &listsOther)
		require.ErrorContains(t, err, "no valid claimable UTXOs found")
	})

	t.Run("a claim that names another holder's address fails its proof", func(t *testing.T) {
		namesOther := *valid
		namesOther.BitcoinAddress = other.ScriptPubKey.Address
		namesOther.Utxos = []types.UTXORef{{Txid: txid, Vout: 0}, otherRef}
		ctx := checkCtx()
		_, called, err := ante(ctx, &namesOther)
		require.ErrorContains(t, err, "proof verification failed")
		require.False(t, called)
		pending, err := f.keeper.PendingClaimAddresses.Has(ctx, other.ScriptPubKey.Address)
		require.NoError(t, err)
		require.False(t, pending)
	})

	t.Run("the mempool takes one claim per address", func(t *testing.T) {
		ctx := checkCtx()
		_, _, err := ante(ctx, valid)
		require.NoError(t, err)
		pending, err := f.keeper.PendingClaimAddresses.Has(ctx, f.btcAddress)
		require.NoError(t, err)
		require.True(t, pending)

		// A copy is turned away.
		_, called, err := ante(ctx, valid)
		require.ErrorContains(t, err, "already in the mempool; send this claim again after the next block")
		require.False(t, called)
		// Before its proof is verified: the bogus proof would fail verification.
		_, _, err = ante(ctx, &bogus)
		require.ErrorContains(t, err, "already in the mempool")
	})

	t.Run("a claim CheckTx rejects is not recorded", func(t *testing.T) {
		ctx := checkCtx()
		_, _, err := ante(ctx, &bogus)
		require.ErrorContains(t, err, "proof verification failed")
		_, _, err = ante(ctx, valid)
		require.NoError(t, err)
	})

	t.Run("ReCheckTx keeps the first claim of an address", func(t *testing.T) {
		ctx := recheckCtx()
		_, _, err := ante(ctx, valid)
		require.NoError(t, err)
		_, _, err = ante(ctx, valid)
		require.ErrorContains(t, err, "already in the mempool")
	})

	t.Run("block execution and simulation ignore the record", func(t *testing.T) {
		ctx := checkCtx()
		_, _, err := ante(ctx, valid)
		require.NoError(t, err)
		_, _, err = ante(ctx.WithIsCheckTx(false), valid)
		require.NoError(t, err)
		require.NoError(t, simulate(ctx, valid))

		// and simulation records nothing
		ctx = checkCtx()
		require.NoError(t, simulate(ctx, valid))
		_, _, err = ante(ctx, valid)
		require.NoError(t, err)
	})

	t.Run("ReCheckTx drops a claim whose UTXOs were claimed", func(t *testing.T) {
		ctx, _ := f.ctx.CacheContext()
		claimed := utxo
		claimed.EntitledAmount = 0
		require.NoError(t, f.keeper.Utxoes.Set(ctx, claimed.GetKey(), claimed))
		_, called, err := ante(ctx.WithIsReCheckTx(true), valid)
		require.ErrorContains(t, err, "no valid claimable UTXOs found")
		require.False(t, called)
	})

	t.Run("claims disabled", func(t *testing.T) {
		ctx, _ := f.ctx.CacheContext()
		require.NoError(t, f.keeper.ConstOverrides.Set(ctx, constants.ClaimWithProofDisabled.String(), 1))
		_, called, err := ante(ctx, valid)
		require.ErrorContains(t, err, "ClaimWithProof feature is disabled")
		require.False(t, called)
	})

	// A chunk still to load could write back a UTXO claimed before it.
	t.Run("genesis UTXO snapshot still loading", func(t *testing.T) {
		ctx, _ := f.ctx.CacheContext()
		require.NoError(t, f.keeper.UtxoChunkHashes.Set(ctx, 0, make([]byte, 32)))
		_, called, err := ante(ctx, valid)
		require.ErrorContains(t, err, "once the genesis UTXO snapshot is loaded")
		require.False(t, called)
		_, err = server.ClaimWithProof(ctx, valid)
		require.ErrorContains(t, err, "once the genesis UTXO snapshot is loaded")
	})

	t.Run("more than one claim in a free claim tx", func(t *testing.T) {
		_, called, err := ante(f.ctx, valid, valid)
		require.ErrorContains(t, err, "must be the only message of its transaction")
		require.False(t, called)
	})

	t.Run("a claim the ante handler did not see is rejected without verifying it", func(t *testing.T) {
		// as a claim in a governance proposal reaches the handler
		ctx, _ := f.ctx.CacheContext()
		ctx = ctx.WithGasMeter(storetypes.NewInfiniteGasMeter())
		_, err := server.ClaimWithProof(ctx, &bogus)
		require.ErrorContains(t, err, "must be the only message of its transaction")
		require.Less(t, ctx.GasMeter().GasConsumed(), uint64(60_000), "no proof verification")
	})
}
