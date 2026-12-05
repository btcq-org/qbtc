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

		called, err := ante(ctx, execOfClaims(67, 67, 66)...)
		require.NoError(t, err, name)
		require.True(t, called, name)
	}

	t.Run("governance lowers the cap", func(t *testing.T) {
		ctx, _ := base.WithIsCheckTx(true).CacheContext()
		require.NoError(t, f.keeper.ConstOverrides.Set(ctx, constants.MaxClaimsPerBlock.String(), 0))
		_, err := ante(ctx, &types.MsgClaimWithProof{})
		require.ErrorContains(t, err, "transaction has 1 claim messages, more than the 0 a block takes")
	})

	t.Run("block execution does not apply it", func(t *testing.T) {
		// ProcessProposal already rejects a proposal past the cap.
		called, err := ante(base, execOfClaims(67, 67, 67)...)
		require.NoError(t, err)
		require.True(t, called)
	})
}
