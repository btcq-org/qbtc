package app

import (
	"errors"

	"github.com/btcq-org/qbtc/app/signmode"
	"github.com/btcq-org/qbtc/x/qbtc/btcreader"
	"github.com/btcq-org/qbtc/x/qbtc/keeper"
	"github.com/cosmos/cosmos-sdk/client"

	sdk "github.com/cosmos/cosmos-sdk/types"
	"github.com/cosmos/cosmos-sdk/x/auth/ante"
)

// HandlerOptions are the options required for constructing a default SDK AnteHandler.
type HandlerOptions struct {
	ante.HandlerOptions
	QbtcKeeper *keeper.Keeper
}

// NewAnteHandler returns an AnteHandler that checks and increments sequence
// numbers, checks signatures & account numbers, and deducts fees from the first
// signer.
func NewAnteHandler(options HandlerOptions) (sdk.AnteHandler, error) {
	if options.AccountKeeper == nil {
		return nil, errors.New("account keeper is required for ante builder")
	}
	if options.BankKeeper == nil {
		return nil, errors.New("bank keeper is required for ante builder")
	}
	if options.SignModeHandler == nil {
		return nil, errors.New("sign mode handler is required for ante builder")
	}
	if options.QbtcKeeper == nil {
		return nil, errors.New("qbtc keeper is required for ante builder")
	}

	anteDecorators := []sdk.AnteDecorator{
		// the injected MsgBtcBlock decorator must be the first decorator to avoid handled messages to be submitted
		btcreader.NewInjectedTxDecorator(),
		// outermost AnteDecorator. SetUpContext must be called first
		ante.NewSetUpContextDecorator(),
		// free gas for MsgClaimWithProof txs — must be after SetUpContext
		btcreader.NewFreeClaimDecorator(),
		ante.NewExtensionOptionsDecorator(options.ExtensionOptionChecker),
		ante.NewValidateBasicDecorator(),
		// the validator key policy: no update of validator.pub_key_types
		// other than ["ml_dsa_65"], see validatorKeyTypesDecorator
		validatorKeyTypesDecorator{},
		ante.NewTxTimeoutHeightDecorator(),
		ante.NewValidateMemoDecorator(options.AccountKeeper),
		ante.NewConsumeGasForTxSizeDecorator(options.AccountKeeper),
		ante.NewDeductFeeDecorator(options.AccountKeeper, options.BankKeeper, options.FeegrantKeeper, options.TxFeeChecker),
		ante.NewSetPubKeyDecorator(options.AccountKeeper), // SetPubKeyDecorator must be called before all signature verification decorators
		ante.NewValidateSigCountDecorator(options.AccountKeeper),
		// SigGasConsumer is the account key policy: only ML-DSA-65 keys pass.
		ante.NewSigGasConsumeDecorator(options.AccountKeeper, options.SigGasConsumer),
		// verifies the signatures of a tx with a vultisig sign mode signer,
		// which SigVerificationDecorator does not accept. It runs after the
		// signature count, signature gas and key policy checks, so a tx
		// they reject costs no signature verification.
		signmode.NewVultisigSigVerificationDecorator(options.AccountKeeper, options.SignModeHandler),
		ante.NewSigVerificationDecorator(options.AccountKeeper, options.SignModeHandler),
		ante.NewIncrementSequenceDecorator(options.AccountKeeper),
		// verifies a free claim's proof, after its signature: an invalid
		// claim never enters the mempool, and its ante writes roll back.
		// It must stay last: its mempool dry run gives the message handler
		// the gas the transaction has left at this point.
		keeper.NewClaimProofDecorator(options.QbtcKeeper),
	}

	return sdk.ChainAnteDecorators(anteDecorators...), nil
}

func (app *App) setAnteHandler(txConfig client.TxConfig) {
	anteHandler, err := NewAnteHandler(
		HandlerOptions{
			HandlerOptions: ante.HandlerOptions{
				AccountKeeper:   app.AuthKeeper,
				BankKeeper:      app.BankKeeper,
				SignModeHandler: txConfig.SignModeHandler(),
				FeegrantKeeper:  app.FeeGrantKeeper,
				SigGasConsumer:  MlDsa65OnlySigGasConsumer,
			},
			QbtcKeeper: app.QbtcKeeper,
		},
	)
	if err != nil {
		panic(err)
	}

	// Set the AnteHandler for the app
	app.SetAnteHandler(anteHandler)
}
