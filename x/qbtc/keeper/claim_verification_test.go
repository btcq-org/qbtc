package keeper_test

import (
	"encoding/hex"
	"errors"
	"fmt"
	"testing"

	storetypes "github.com/cosmos/cosmos-sdk/store/v2/types"
	sdk "github.com/cosmos/cosmos-sdk/types"
	sdkerror "github.com/cosmos/cosmos-sdk/types/errors"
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
	// expectDryRuns expects the bank calls of n one-UTXO claims that CheckTx
	// or ReCheckTx executes on a copy of the state.
	expectDryRuns := func(n int) {
		f.bankKeeper.EXPECT().MintCoins(gomock.Any(), types.ModuleName, gomock.Any()).Return(nil).Times(n)
		f.bankKeeper.EXPECT().SendCoinsFromModuleToAccount(gomock.Any(), types.ModuleName, gomock.Any(), gomock.Any()).Return(nil).Times(n)
	}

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
		expectDryRuns(1)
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
		expectDryRuns(1)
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
		expectDryRuns(1)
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
		expectDryRuns(1)
		ctx := checkCtx()
		_, _, err := ante(ctx, &bogus)
		require.ErrorContains(t, err, "proof verification failed")
		_, _, err = ante(ctx, valid)
		require.NoError(t, err)
	})

	t.Run("ReCheckTx keeps the first claim of an address", func(t *testing.T) {
		expectDryRuns(1)
		ctx := recheckCtx()
		_, _, err := ante(ctx, valid)
		require.NoError(t, err)
		_, _, err = ante(ctx, valid)
		require.ErrorContains(t, err, "already in the mempool")
	})

	t.Run("block execution and simulation ignore the record", func(t *testing.T) {
		// only the two CheckTx runs execute the claim
		expectDryRuns(2)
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

	t.Run("the mempool refuses a claim that would fail in its block", func(t *testing.T) {
		// The bank refuses the destination, as it does for a blocked module
		// account. The proof and every state check pass.
		refuse := func() {
			f.bankKeeper.EXPECT().MintCoins(gomock.Any(), types.ModuleName, gomock.Any()).Return(nil)
			f.bankKeeper.EXPECT().SendCoinsFromModuleToAccount(gomock.Any(), types.ModuleName, gomock.Any(), gomock.Any()).
				Return(errors.New("destination is not allowed to receive funds"))
		}
		for name, mempoolCtx := range map[string]func() sdk.Context{"CheckTx": checkCtx, "ReCheckTx": recheckCtx} {
			refuse()
			ctx := mempoolCtx()
			_, called, err := ante(ctx, valid)
			require.ErrorContains(t, err, "the claim would fail in its block", name)
			require.ErrorContains(t, err, "is not allowed to receive funds", name)
			require.False(t, called, name)
			pending, err := f.keeper.PendingClaimAddresses.Has(ctx, f.btcAddress)
			require.NoError(t, err)
			require.False(t, pending, name)
		}

		// Block execution and simulation do not run it: the message handler
		// follows, and fails the same way.
		ctx, _ := f.ctx.CacheContext()
		anteCtx, called, err := ante(ctx, valid)
		require.NoError(t, err)
		require.True(t, called)
		require.NoError(t, simulate(checkCtx(), valid))
		refuse()
		_, err = server.ClaimWithProof(anteCtx, valid)
		require.ErrorContains(t, err, "is not allowed to receive funds")
	})

	t.Run("the dry run changes no state and is not charged to the transaction", func(t *testing.T) {
		// A claim of many UTXOs, so that executing it costs far more gas than
		// the rest of the ante handler.
		const batch = 20
		state, _ := f.ctx.CacheContext()
		many := *valid
		for i := range batch {
			more := utxo
			more.Txid = fmt.Sprintf("dddd%060x", i)
			require.NoError(t, f.keeper.Utxoes.Set(state, more.GetKey(), more))
			many.Utxos = append(many.Utxos, types.UTXORef{Txid: more.Txid, Vout: more.Vout})
		}
		claims := len(many.Utxos)
		// executed twice: by CheckTx's dry run and by the handler
		f.bankKeeper.EXPECT().MintCoins(gomock.Any(), types.ModuleName, gomock.Any()).Return(nil).Times(2 * claims)
		f.bankKeeper.EXPECT().SendCoinsFromModuleToAccount(gomock.Any(), types.ModuleName, gomock.Any(), gomock.Any()).Return(nil).Times(2 * claims)

		anteGas := func(ctx sdk.Context) (sdk.Context, uint64) {
			t.Helper()
			ctx = ctx.WithGasMeter(storetypes.NewInfiniteGasMeter())
			nextCtx, called, err := ante(ctx, &many)
			require.NoError(t, err)
			require.True(t, called)
			return nextCtx, ctx.GasMeter().GasConsumed()
		}
		blockState, _ := state.CacheContext()
		blockCtx, blockGas := anteGas(blockState)
		mempoolState, _ := state.CacheContext()
		mempoolCtx, mempoolGas := anteGas(mempoolState.WithIsCheckTx(true))

		// CheckTx left every UTXO unclaimed.
		for _, ref := range many.Utxos {
			got, err := f.keeper.Utxoes.Get(mempoolCtx, fmt.Sprintf("%s-%d", ref.Txid, ref.Vout))
			require.NoError(t, err)
			require.Equal(t, utxo.EntitledAmount, got.EntitledAmount)
		}

		handlerCtx := blockCtx.WithGasMeter(storetypes.NewInfiniteGasMeter())
		resp, err := server.ClaimWithProof(handlerCtx, &many)
		require.NoError(t, err)
		require.Equal(t, uint32(claims), resp.UtxosClaimed)
		executionGas := handlerCtx.GasMeter().GasConsumed()

		// CheckTx costs the transaction what block execution's ante handler
		// costs, plus the record of the pending address: nowhere near a
		// second execution of the claim.
		require.GreaterOrEqual(t, mempoolGas, blockGas)
		require.Less(t, mempoolGas-blockGas, executionGas/4)
	})

	t.Run("the mempool refuses a claim that would run out of gas in its block", func(t *testing.T) {
		// The gas a block spends on the claim: the ante handler, then the
		// message handler.
		blockState, _ := f.ctx.CacheContext()
		blockState = blockState.WithGasMeter(storetypes.NewInfiniteGasMeter())
		blockCtx, called, err := ante(blockState, valid)
		require.NoError(t, err)
		require.True(t, called)
		expectDryRuns(1)
		_, err = server.ClaimWithProof(blockCtx, valid)
		require.NoError(t, err)
		blockGas := blockState.GasMeter().GasConsumed()

		// With one gas less the block would run out in the handler, so
		// CheckTx and ReCheckTx refuse the claim and record nothing.
		for name, mempoolCtx := range map[string]func() sdk.Context{"CheckTx": checkCtx, "ReCheckTx": recheckCtx} {
			f.bankKeeper.EXPECT().MintCoins(gomock.Any(), types.ModuleName, gomock.Any()).Return(nil).MaxTimes(1)
			f.bankKeeper.EXPECT().SendCoinsFromModuleToAccount(gomock.Any(), types.ModuleName, gomock.Any(), gomock.Any()).Return(nil).MaxTimes(1)
			ctx := mempoolCtx().WithGasMeter(storetypes.NewGasMeter(blockGas - 1))
			_, called, err := ante(ctx, valid)
			require.ErrorIs(t, err, sdkerror.ErrOutOfGas, name)
			require.ErrorContains(t, err, "the claim would fail in its block", name)
			require.False(t, called, name)
			pending, err := f.keeper.PendingClaimAddresses.Has(ctx, f.btcAddress)
			require.NoError(t, err)
			require.False(t, pending, name)
		}

		// With enough gas for the block and the mempool's own reads and
		// writes, CheckTx admits it.
		expectDryRuns(2)
		measured := checkCtx().WithGasMeter(storetypes.NewInfiniteGasMeter())
		_, _, err = ante(measured, valid)
		require.NoError(t, err)
		mempoolGas := measured.GasMeter().GasConsumed()
		_, called, err = ante(checkCtx().WithGasMeter(storetypes.NewGasMeter(blockGas+mempoolGas)), valid)
		require.NoError(t, err)
		require.True(t, called)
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
