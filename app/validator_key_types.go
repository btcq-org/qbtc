package app

import (
	"errors"
	"slices"
	"strings"

	abci "github.com/cometbft/cometbft/abci/types"
	cmtmldsa65 "github.com/cometbft/cometbft/crypto/mldsa65"
	cmtproto "github.com/cometbft/cometbft/proto/tendermint/types"

	"cosmossdk.io/collections"
	errorsmod "cosmossdk.io/errors"

	sdk "github.com/cosmos/cosmos-sdk/types"
	sdkerrors "github.com/cosmos/cosmos-sdk/types/errors"
	"github.com/cosmos/cosmos-sdk/x/authz"
	consensustypes "github.com/cosmos/cosmos-sdk/x/consensus/types"
	govv1 "github.com/cosmos/cosmos-sdk/x/gov/types/v1"
)

// EventTypeValidatorKeyTypesRestored is emitted when a block ends with a
// validator.pub_key_types other than ml_dsa_65 and the app writes it back.
const EventTypeValidatorKeyTypesRestored = "validator_key_types_restored"

// endBlocker runs the modules' EndBlockers and then enforces the chain's
// validator key policy on the stored consensus params.
//
// validateGenesisValidatorKeyTypes checks the policy at InitChain only, and
// the consensus module's MsgUpdateParams lets governance set any list of key
// types CometBFT knows. A list without ml_dsa_65 halts the chain: at the next
// change of a validator's power staking returns that validator's ML-DSA-65
// key, and CometBFT rejects the update after the block is stored, again on
// every restart. A list with ml_dsa_65 and another type lets validators join
// with keys that are not post-quantum. MsgUpdateParams must name every
// section, so a proposal that only changes block.max_gas can carry either by
// mistake.
//
// The consensus params CometBFT gets for the next block are read from the
// store after EndBlock, so a list restored here never takes effect. The rest
// of such an update, for example a new block.max_gas, is kept.
func (app *App) endBlocker(ctx sdk.Context) (sdk.EndBlock, error) {
	res, err := app.EndBlocker(ctx)
	if err != nil {
		return res, err
	}
	rejected, restored, err := restoreValidatorKeyTypes(ctx, app.ConsensusParamsKeeper.ParamsStore)
	if err != nil {
		return res, err
	}
	if restored {
		ctx.Logger().Error("validator.pub_key_types was changed; the chain accepts ML-DSA-65 validator keys only and the list is restored",
			"rejected", rejected, "restored", []string{cmtmldsa65.KeyType}, "height", ctx.BlockHeight())
		res.Events = append(res.Events, abci.Event(sdk.NewEvent(
			EventTypeValidatorKeyTypesRestored,
			sdk.NewAttribute("rejected", strings.Join(rejected, ",")),
			sdk.NewAttribute("restored", cmtmldsa65.KeyType),
		)))
	}
	return res, nil
}

// restoreValidatorKeyTypes writes validator.pub_key_types back to ml_dsa_65
// alone if the stored consensus params have anything else. It returns the list
// it replaced. Params that were never stored are left alone: InitChain stores
// them, after validateGenesisValidatorKeyTypes has checked them.
func restoreValidatorKeyTypes(ctx sdk.Context, store collections.Item[cmtproto.ConsensusParams]) (rejected []string, restored bool, err error) {
	params, err := store.Get(ctx)
	if errors.Is(err, collections.ErrNotFound) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	want := []string{cmtmldsa65.KeyType}
	if params.Validator != nil && slices.Equal(params.Validator.PubKeyTypes, want) {
		return nil, false, nil
	}
	if params.Validator != nil {
		rejected = params.Validator.PubKeyTypes
	}
	params.Validator = &cmtproto.ValidatorParams{PubKeyTypes: want}
	if err := store.Set(ctx, params); err != nil {
		return nil, false, err
	}
	return rejected, true, nil
}

// validatorKeyTypesDecorator refuses a transaction that would set
// validator.pub_key_types to anything but ["ml_dsa_65"]: a
// cosmos.consensus.v1.MsgUpdateParams sent directly, nested in an authz
// MsgExec, or in a governance proposal.
//
// endBlocker restores the list at the end of the block, which is enough for
// CometBFT and for an update executed by governance, whose EndBlocker runs
// after every transaction of the block. It is not enough when the consensus
// params authority is an ordinary account (an SDK v0.55 setting that genesis
// or governance can choose): its update is a transaction, and every later
// transaction of the same block reads the changed list from the store. A
// MsgCreateValidator there could add a validator with a key CometBFT then
// refuses, which halts the chain once that validator gets voting power. A
// proposal with such an update is also refused when it is submitted, instead
// of passing and being undone.
type validatorKeyTypesDecorator struct{}

func (validatorKeyTypesDecorator) AnteHandle(ctx sdk.Context, tx sdk.Tx, simulate bool, next sdk.AnteHandler) (sdk.Context, error) {
	if err := checkValidatorKeyTypeUpdates(tx.GetMsgs()); err != nil {
		return ctx, err
	}
	return next(ctx, tx, simulate)
}

// checkValidatorKeyTypeUpdates returns an error if msgs, or a message they
// carry, sets validator.pub_key_types to anything but ["ml_dsa_65"].
func checkValidatorKeyTypeUpdates(msgs []sdk.Msg) error {
	for _, msg := range msgs {
		var inner []sdk.Msg
		switch m := msg.(type) {
		case *consensustypes.MsgUpdateParams:
			if m.Validator == nil || !slices.Equal(m.Validator.PubKeyTypes, []string{cmtmldsa65.KeyType}) {
				var keyTypes []string
				if m.Validator != nil {
					keyTypes = m.Validator.PubKeyTypes
				}
				return errorsmod.Wrapf(sdkerrors.ErrInvalidRequest,
					"validator.pub_key_types is %v; the chain accepts only [%q]", keyTypes, cmtmldsa65.KeyType)
			}
			continue
		case *authz.MsgExec:
			msgs, err := m.GetMessages()
			if err != nil {
				return err
			}
			inner = msgs
		case *govv1.MsgSubmitProposal:
			msgs, err := m.GetMsgs()
			if err != nil {
				return err
			}
			inner = msgs
		default:
			continue
		}
		if err := checkValidatorKeyTypeUpdates(inner); err != nil {
			return err
		}
	}
	return nil
}
