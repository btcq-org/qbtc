package btcreader_test

import (
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protowire"

	"github.com/cosmos/cosmos-sdk/codec"
	codectestutil "github.com/cosmos/cosmos-sdk/codec/testutil"
	codectypes "github.com/cosmos/cosmos-sdk/codec/types"
	"github.com/cosmos/cosmos-sdk/std"
	sdk "github.com/cosmos/cosmos-sdk/types"
	sdkerrors "github.com/cosmos/cosmos-sdk/types/errors"
	sdktx "github.com/cosmos/cosmos-sdk/types/tx"
	"github.com/cosmos/cosmos-sdk/types/tx/signing"
	authtx "github.com/cosmos/cosmos-sdk/x/auth/tx"

	"github.com/btcq-org/qbtc/x/qbtc/btcreader"
	"github.com/btcq-org/qbtc/x/qbtc/types"
)

// FreeClaimDecorator runs before ValidateBasicDecorator, so it sees fee fields
// nobody has checked. On a transaction from the app's decoder, a malformed
// fee is refused with an error, not a panic, and the fee rules hold.
func TestFreeClaimDecorator_DecodedTx(t *testing.T) {
	prefix := sdk.GetConfig().GetBech32AccountAddrPrefix()
	registry := codectestutil.CodecOptions{AccAddressPrefix: prefix, ValAddressPrefix: prefix + "valoper"}.NewInterfaceRegistry()
	std.RegisterInterfaces(registry)
	types.RegisterInterfaces(registry)
	cdc := codec.NewProtoCodec(registry)
	decode := btcreader.TxDecoder(cdc, authtx.NewTxConfig(cdc, authtx.DefaultSignModes).TxDecoder())

	broadcaster := sdk.AccAddress([]byte("decoded-tx-broadcaster-1"))
	other := sdk.AccAddress([]byte("decoded-tx-other-account"))
	signerInfos := func() []byte {
		bz, err := cdc.Marshal(&sdktx.AuthInfo{SignerInfos: []*sdktx.SignerInfo{{
			ModeInfo: &sdktx.ModeInfo{Sum: &sdktx.ModeInfo_Single_{Single: &sdktx.ModeInfo_Single{Mode: signing.SignMode_SIGN_MODE_DIRECT}}},
		}}})
		require.NoError(t, err)
		return bz
	}
	// authInfo appends fee, already encoded, to the signer infos.
	authInfo := func(fee []byte) []byte {
		bz := signerInfos()
		bz = protowire.AppendTag(bz, 2, protowire.BytesType)
		return protowire.AppendBytes(bz, fee)
	}
	encodeFee := func(fee sdktx.Fee) []byte {
		bz, err := cdc.Marshal(&fee)
		require.NoError(t, err)
		return bz
	}
	// decodeClaim decodes a claim with one signature per signer: the
	// broadcaster, and a fee payer if it is another account.
	decodeClaim := func(authInfoBz []byte, signatures int) sdk.Tx {
		anyMsg, err := codectypes.NewAnyWithValue(&types.MsgClaimWithProof{
			Claimer: broadcaster.String(), Broadcaster: broadcaster.String(), Utxos: make([]types.UTXORef, 1),
		})
		require.NoError(t, err)
		bodyBz, err := cdc.Marshal(&sdktx.TxBody{Messages: []*codectypes.Any{anyMsg}})
		require.NoError(t, err)
		raw, err := cdc.Marshal(&sdktx.TxRaw{BodyBytes: bodyBz, AuthInfoBytes: authInfoBz, Signatures: make([][]byte, signatures)})
		require.NoError(t, err)
		tx, err := decode(raw)
		require.NoError(t, err)
		return tx
	}

	// a fee coin whose amount is absent on the wire decodes to a nil Int
	var coinWithoutAmount []byte
	coinWithoutAmount = protowire.AppendTag(coinWithoutAmount, 1, protowire.BytesType)
	coinWithoutAmount = protowire.AppendString(coinWithoutAmount, "qbtc")
	var feeWithoutAmount []byte
	feeWithoutAmount = protowire.AppendTag(feeWithoutAmount, 1, protowire.BytesType)
	feeWithoutAmount = protowire.AppendBytes(feeWithoutAmount, coinWithoutAmount)

	tests := []struct {
		name     string
		authInfo []byte
		// a second signer, for the fee payer
		payerSigns bool
		wantErr    error
	}{
		{name: "no fee", authInfo: authInfo(encodeFee(sdktx.Fee{GasLimit: 300_000}))},
		{name: "the broadcaster named as payer", authInfo: authInfo(encodeFee(sdktx.Fee{Payer: broadcaster.String()}))},
		{name: "a fee", authInfo: authInfo(encodeFee(sdktx.Fee{Amount: sdk.NewCoins(sdk.NewInt64Coin("qbtc", 1))})), wantErr: sdkerrors.ErrInvalidRequest},
		{name: "another payer", authInfo: authInfo(encodeFee(sdktx.Fee{Payer: other.String()})), payerSigns: true, wantErr: sdkerrors.ErrInvalidRequest},
		{name: "another payer that does not sign", authInfo: authInfo(encodeFee(sdktx.Fee{Payer: other.String()})), wantErr: sdkerrors.ErrUnauthorized},
		{name: "a granter", authInfo: authInfo(encodeFee(sdktx.Fee{Granter: other.String()})), wantErr: sdkerrors.ErrInvalidRequest},
		{name: "a fee coin without an amount", authInfo: authInfo(feeWithoutAmount), wantErr: sdkerrors.ErrInsufficientFee},
		{name: "a payer that is not an address", authInfo: authInfo(encodeFee(sdktx.Fee{Payer: "not-an-address"})), wantErr: sdkerrors.ErrInvalidAddress},
		{name: "a granter that is not an address", authInfo: authInfo(encodeFee(sdktx.Fee{Granter: "not-an-address"})), wantErr: sdkerrors.ErrInvalidRequest},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			signatures := 1
			if tc.payerSigns {
				signatures = 2
			}
			tx := decodeClaim(tc.authInfo, signatures)
			called := false
			var err error
			require.NotPanics(t, func() {
				_, err = btcreader.NewFreeClaimDecorator().AnteHandle(sdk.Context{}, tx, false, func(ctx sdk.Context, _ sdk.Tx, _ bool) (sdk.Context, error) {
					called = true
					return ctx, nil
				})
			})
			if tc.wantErr == nil {
				require.NoError(t, err)
				require.True(t, called)
				return
			}
			require.ErrorIs(t, err, tc.wantErr)
			require.False(t, called)
		})
	}
}
