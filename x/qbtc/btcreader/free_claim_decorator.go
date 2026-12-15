package btcreader

import (
	"bytes"

	errorsmod "cosmossdk.io/errors"
	"github.com/btcq-org/qbtc/x/qbtc/types"
	storetypes "github.com/cosmos/cosmos-sdk/store/v2/types"
	sdk "github.com/cosmos/cosmos-sdk/types"
	sdkerrors "github.com/cosmos/cosmos-sdk/types/errors"
)

type FreeClaimDecorator struct{}

func NewFreeClaimDecorator() FreeClaimDecorator {
	return FreeClaimDecorator{}
}

// AnteHandle makes MsgClaimWithProof transactions free: zero minimum gas
// prices, and a gas meter whose limit types.FreeClaimTxGasLimit computes from
// the claim, whatever gas the transaction declares. A free claim larger than
// types.FreeClaimMaxTxBytes is rejected, so the ante handler's charge for its
// bytes cannot use up the gas its message handler needs. The signer must
// already have an account: the claimed coins go to the claimer or receiver,
// whose account the bank send creates, and a first-time claimer's transaction
// is signed by an existing broadcaster such as the proof service. Must be
// placed after SetUpContextDecorator so the gas meter override takes effect for
// all downstream decorators.
//
// A free claim must pay no fee, name no fee granter, and have its broadcaster
// as fee payer, so it has one signer. The rest of the ante handler runs on the
// claim's gas limit, and a fee deduction, a fee grant's read and rewrite, or a
// second signer would each spend gas the message handler needs: the claim
// could pass CheckTx and then run out of gas in its block, leaving its UTXOs
// unclaimed at no cost to the sender.
//
// A free claim must have no timeout height, no timeout timestamp, and must not
// be unordered (an unordered tx needs a timeout timestamp). CheckTx runs at the
// last committed height and time, so a claim that times out there passes
// CheckTx and fails in any later block. It would hold its Bitcoin address's
// place in the mempool until the next recheck, keeping the holder's own claim
// out, and if a proposer includes it, it fails there and takes a claim slot of
// that block, all at no cost to the sender.
func (fcd FreeClaimDecorator) AnteHandle(ctx sdk.Context, tx sdk.Tx, simulate bool, next sdk.AnteHandler) (sdk.Context, error) {
	if !types.IsClaimOnlyTx(tx) {
		return next(ctx, tx, simulate)
	}

	// A free-claim tx carries exactly one MsgClaimWithProof, so it costs one
	// proof verification, the unit MaxClaimsPerBlock and the ante handler's
	// proof check count in. Batch claiming across UTXOs is supported inside a
	// single MsgClaimWithProof via Utxos, so this limit doesn't block any
	// legitimate flow.
	if len(tx.GetMsgs()) != 1 {
		return ctx, errorsmod.Wrap(sdkerrors.ErrInvalidRequest,
			"free-claim tx must contain exactly one MsgClaimWithProof")
	}

	if n := len(ctx.TxBytes()); n > types.FreeClaimMaxTxBytes {
		return ctx, errorsmod.Wrapf(sdkerrors.ErrTxTooLarge,
			"free-claim tx is %d bytes, maximum is %d", n, types.FreeClaimMaxTxBytes)
	}

	// The fee checks below read fields that ValidateBasicDecorator, which
	// runs after this decorator, has not checked yet; the SDK's getters panic
	// on a fee coin without an amount or a payer that is not an address.
	if validateBasic, ok := tx.(sdk.HasValidateBasic); ok {
		if err := validateBasic.ValidateBasic(); err != nil {
			return ctx, err
		}
	}
	feeTx, ok := tx.(sdk.FeeTx)
	if !ok {
		return ctx, errorsmod.Wrap(sdkerrors.ErrTxDecode, "free-claim tx must be a FeeTx")
	}
	if fee := feeTx.GetFee(); !fee.IsZero() {
		return ctx, errorsmod.Wrapf(sdkerrors.ErrInvalidRequest, "free-claim tx must not pay a fee, got %s", fee)
	}
	if namesFeeGranter(feeTx) {
		return ctx, errorsmod.Wrap(sdkerrors.ErrInvalidRequest, "free-claim tx must not name a fee granter")
	}
	claim := tx.GetMsgs()[0].(*types.MsgClaimWithProof)
	broadcaster, err := sdk.AccAddressFromBech32(claim.Broadcaster)
	if err != nil {
		return ctx, errorsmod.Wrapf(sdkerrors.ErrInvalidAddress, "invalid broadcaster address: %v", err)
	}
	if !bytes.Equal(feeTx.FeePayer(), broadcaster) {
		return ctx, errorsmod.Wrap(sdkerrors.ErrInvalidRequest, "free-claim tx's fee payer must be its broadcaster")
	}
	timeoutTx, ok := tx.(sdk.TxWithUnordered)
	if !ok {
		return ctx, errorsmod.Wrap(sdkerrors.ErrTxDecode, "free-claim tx must be a TxWithUnordered")
	}
	heightTx, ok := tx.(sdk.TxWithTimeoutHeight)
	if !ok {
		return ctx, errorsmod.Wrap(sdkerrors.ErrTxDecode, "free-claim tx must be a TxWithTimeoutHeight")
	}
	if heightTx.GetTimeoutHeight() != 0 {
		return ctx, errorsmod.Wrap(sdkerrors.ErrInvalidRequest, "free-claim tx must not set a timeout height")
	}
	if !timeoutTx.GetTimeoutTimeStamp().IsZero() {
		return ctx, errorsmod.Wrap(sdkerrors.ErrInvalidRequest, "free-claim tx must not set a timeout timestamp")
	}
	if timeoutTx.GetUnordered() {
		return ctx, errorsmod.Wrap(sdkerrors.ErrInvalidRequest, "free-claim tx must not be unordered")
	}

	ctx = ctx.
		WithGasMeter(storetypes.NewGasMeter(types.FreeClaimTxGasLimit(tx))).
		WithMinGasPrices(sdk.DecCoins{})

	return next(ctx, tx, simulate)
}

// namesFeeGranter reports whether tx names a fee granter. The SDK's getter
// panics on a granter that is not a valid address, which is a named granter
// too.
func namesFeeGranter(tx sdk.FeeTx) (named bool) {
	defer func() {
		if recover() != nil {
			named = true
		}
	}()
	return len(tx.FeeGranter()) != 0
}
