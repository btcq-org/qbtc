package keeper_test

import (
	"testing"

	sdk "github.com/cosmos/cosmos-sdk/types"
	"github.com/cosmos/cosmos-sdk/x/authz"
	"github.com/stretchr/testify/require"

	"github.com/btcq-org/qbtc/constants"
	"github.com/btcq-org/qbtc/x/qbtc/keeper"
	"github.com/btcq-org/qbtc/x/qbtc/types"
)

// execOfClaims returns one authz MsgExec per count, each wrapping that many
// empty claims.
func execOfClaims(counts ...int) []sdk.Msg {
	var msgs []sdk.Msg
	for _, n := range counts {
		inner := make([]sdk.Msg, n)
		for i := range inner {
			inner[i] = &types.MsgClaimWithProof{}
		}
		exec := authz.NewMsgExec(sdk.AccAddress("grantee"), inner)
		msgs = append(msgs, &exec)
	}
	return msgs
}

// CheckTx and ReCheckTx turn away a transaction with more claim messages than
// a block takes: it could never be included, so it would stay in the mempool
// and, declaring the block's gas, leave every proposal empty.
func TestClaimProofDecorator_ClaimCap(t *testing.T) {
	f := initFixture(t)
	decorator := keeper.NewClaimProofDecorator(f.keeper)
	ante := func(ctx sdk.Context, msgs ...sdk.Msg) (bool, error) {
		t.Helper()
		called := false
		_, err := decorator.AnteHandle(ctx, msgsTx{msgs: msgs}, false, func(ctx sdk.Context, _ sdk.Tx, _ bool) (sdk.Context, error) {
			called = true
			return ctx, nil
		})
		return called, err
	}
	base := sdk.UnwrapSDKContext(f.ctx)
	mempool := map[string]sdk.Context{"CheckTx": base.WithIsCheckTx(true), "ReCheckTx": base.WithIsReCheckTx(true)}
	maxClaims := int(constants.DefaultValues[constants.MaxClaimsPerBlock])
	require.Equal(t, 200, maxClaims)

	for name, ctx := range mempool {
		_, err := ante(ctx, execOfClaims(67, 67, 67)...)
		require.ErrorContains(t, err, "transaction has 201 claim messages, more than the 200 a block takes", name)

		// within the cap, nested claims are still not admitted
		_, err = ante(ctx, execOfClaims(67, 67, 66)...)
		require.ErrorContains(t, err, "must be the only message of its transaction", name)
	}

	t.Run("governance lowers the cap", func(t *testing.T) {
		ctx, _ := base.WithIsCheckTx(true).CacheContext()
		require.NoError(t, f.keeper.ConstOverrides.Set(ctx, constants.MaxClaimsPerBlock.String(), 0))
		_, err := ante(ctx, &types.MsgClaimWithProof{})
		require.ErrorContains(t, err, "transaction has 1 claim messages, more than the 0 a block takes")
	})

}

// A claim is accepted only as the single message of a free claim transaction,
// in every mode: not nested in authz MsgExec and not sent with other messages.
// Only such a claim has its proof verified in the ante handler, so the claims
// a mempool admits each passed CheckTx with a valid proof, and no claim costs
// a verification outside the ante handler.
func TestClaimProofDecorator_ClaimMustBeTheOnlyMessage(t *testing.T) {
	f := initFixture(t)
	decorator := keeper.NewClaimProofDecorator(f.keeper)
	ante := func(ctx sdk.Context, msgs ...sdk.Msg) (bool, error) {
		t.Helper()
		called := false
		_, err := decorator.AnteHandle(ctx, msgsTx{msgs: msgs}, false, func(ctx sdk.Context, _ sdk.Tx, _ bool) (sdk.Context, error) {
			called = true
			return ctx, nil
		})
		return called, err
	}
	base := sdk.UnwrapSDKContext(f.ctx)
	modes := map[string]sdk.Context{"CheckTx": base.WithIsCheckTx(true), "ReCheckTx": base.WithIsReCheckTx(true), "FinalizeBlock": base}

	rejected := map[string][]sdk.Msg{
		"a claim nested in MsgExec":       execOfClaims(1),
		"200 claims nested in MsgExec":    execOfClaims(67, 67, 66),
		"a claim sent with other message": {&types.MsgClaimWithProof{}, &types.MsgEmpty{}},
		"another message before a claim":  {&types.MsgEmpty{}, &types.MsgClaimWithProof{}},
		"two claims":                      {&types.MsgClaimWithProof{}, &types.MsgClaimWithProof{}},
	}
	for mode, ctx := range modes {
		for name, msgs := range rejected {
			called, err := ante(ctx, msgs...)
			require.ErrorContains(t, err, "must be the only message of its transaction", "%s: %s", mode, name)
			require.False(t, called, "%s: %s", mode, name)
		}
		// a transaction without claims passes through
		called, err := ante(ctx, &types.MsgEmpty{})
		require.NoError(t, err, mode)
		require.True(t, called, mode)
	}
}
