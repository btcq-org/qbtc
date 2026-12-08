package keeper

import (
	"context"
	"strconv"

	"github.com/btcq-org/qbtc/constants"
	"github.com/btcq-org/qbtc/x/qbtc/types"
	sdk "github.com/cosmos/cosmos-sdk/types"
	sdkerrors "github.com/cosmos/cosmos-sdk/types/errors"
)

func (s *msgServer) UpdateParam(ctx context.Context, msg *types.MsgUpdateParam) (*types.MsgEmpty, error) {
	if err := msg.ValidateBasic(); err != nil {
		return nil, err
	}
	if msg.Authority != s.k.GetAuthority() {
		return nil, sdkerrors.ErrUnauthorized.Wrap("unauthorized")
	}

	sdkCtx := sdk.UnwrapSDKContext(ctx)
	cacheCtx, write := sdkCtx.CacheContext()

	// String-valued governance parameters (e.g. fund addresses)
	if msg.Key == types.DevFundAddressKey || msg.Key == types.MarketingFundAddressKey {
		if err := s.k.checkFundAddress(msg.Key, msg.StringValue); err != nil {
			return nil, sdkerrors.ErrInvalidAddress.Wrap(err.Error())
		}
		if err := s.k.StringParams.Set(cacheCtx, msg.Key, msg.StringValue); err != nil {
			return nil, err
		}
		write()
		sdkCtx.EventManager().EmitEvent(
			sdk.NewEvent(
				types.EventTypeUpdateParam,
				sdk.NewAttribute(types.AttributeKeyParamKey, msg.Key),
				sdk.NewAttribute(types.AttributeKeyParamValue, msg.StringValue),
			),
		)
		sdkCtx.Logger().Info("string parameter updated", "key", msg.Key, "value", msg.StringValue)
		return &types.MsgEmpty{}, nil
	}

	// Int64-valued governance parameters
	constName, ok := constants.FromString(msg.Key)
	if !ok {
		return nil, sdkerrors.ErrUnknownRequest.Wrapf("unknown parameter key: %s", msg.Key)
	}
	if constName == constants.ReferrerRewardBps || constName == constants.RefereeRewardBps {
		if msg.Value < 0 || msg.Value > constants.MaxRewardBps {
			return nil, sdkerrors.ErrInvalidRequest.Wrapf("%s must be between 0 and %d, got %d", msg.Key, constants.MaxRewardBps, msg.Value)
		}
	}
	if err := s.k.ConstOverrides.Set(cacheCtx, msg.Key, msg.Value); err != nil {
		return nil, err
	}
	write()
	sdkCtx.EventManager().EmitEvent(
		sdk.NewEvent(
			types.EventTypeUpdateParam,
			sdk.NewAttribute(types.AttributeKeyParamKey, msg.Key),
			sdk.NewAttribute(types.AttributeKeyParamValue, strconv.FormatInt(msg.Value, 10)),
		),
	)
	sdkCtx.Logger().Info("parameter updated", "key", msg.Key, "value", msg.Value)
	return &types.MsgEmpty{}, nil
}
