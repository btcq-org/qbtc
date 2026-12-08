package keeper_test

import (
	"context"
	"fmt"
	"testing"

	"cosmossdk.io/core/address"
	"cosmossdk.io/math"
	"github.com/btcq-org/qbtc/common"
	"github.com/btcq-org/qbtc/x/qbtc/keeper"
	module "github.com/btcq-org/qbtc/x/qbtc/module"
	qbtctestutil "github.com/btcq-org/qbtc/x/qbtc/testutil"
	"github.com/btcq-org/qbtc/x/qbtc/types"
	cryptoenc "github.com/cometbft/cometbft/crypto/encoding"
	"github.com/cometbft/cometbft/crypto/mldsa65"
	cmtprotocrypto "github.com/cometbft/cometbft/proto/tendermint/crypto"
	addresscodec "github.com/cosmos/cosmos-sdk/codec/address"
	"github.com/cosmos/cosmos-sdk/crypto/codec"
	"github.com/cosmos/cosmos-sdk/runtime"
	storetypes "github.com/cosmos/cosmos-sdk/store/v2/types"
	"github.com/cosmos/cosmos-sdk/testutil"
	sdk "github.com/cosmos/cosmos-sdk/types"
	moduletestutil "github.com/cosmos/cosmos-sdk/types/module/testutil"
	govtypes "github.com/cosmos/cosmos-sdk/x/gov/types"
	stakingtypes "github.com/cosmos/cosmos-sdk/x/staking/types"
	"github.com/golang/mock/gomock"
	"github.com/stretchr/testify/assert"
)

type fixture struct {
	ctx                   context.Context
	keeper                *keeper.Keeper
	addressCodec          address.Codec
	validatorAddressCodec address.Codec
	validator             stakingtypes.Validator
	privateKey            mldsa65.PrivKey
	stakingKeeper         *qbtctestutil.MockStakingKeeper
	bankKeeper            *qbtctestutil.MockBankKeeper
	authKeeper            *qbtctestutil.MockAuthKeeper
	storeKey              *storetypes.KVStoreKey
	// consensus public keys GetPubKeyByConsAddr knows, by consensus address
	consPubKeys map[string]cmtprotocrypto.PublicKey
}

func initFixture(t *testing.T) *fixture {
	t.Helper()
	sdk.GetConfig().SetBech32PrefixForAccount(common.AccountAddressPrefix, common.AccountAddressPrefix+sdk.PrefixPublic)
	sdk.GetConfig().SetBech32PrefixForValidator(common.AccountAddressPrefix+sdk.PrefixValidator, common.AccountAddressPrefix+sdk.PrefixValidator+sdk.PrefixPublic)
	encCfg := moduletestutil.MakeTestEncodingConfig(module.AppModule{})
	addressCodec := addresscodec.NewBech32Codec(common.AccountAddressPrefix)
	validatorAddressCodec := addresscodec.NewBech32Codec(common.AccountAddressPrefix + sdk.PrefixValidator)
	storeKey := storetypes.NewKVStoreKey(types.StoreKey)
	transientKey := storetypes.NewTransientStoreKey("transient_test")

	storeService := runtime.NewKVStoreService(storeKey)
	ctx := testutil.DefaultContextWithDB(t, storeKey, transientKey).Ctx
	ctrl := gomock.NewController(t)
	stakingKeeper := qbtctestutil.NewMockStakingKeeper(ctrl)

	privateKey := qbtctestutil.MustGenPrivKey()
	pubKey := privateKey.PubKey()
	pKey, err := codec.FromCmtPubKeyInterface(pubKey)
	assert.NoError(t, err)
	validator, err := stakingtypes.NewValidator("", pKey, stakingtypes.Description{})
	assert.NoError(t, err)
	validator.Status = stakingtypes.Bonded
	validator.Tokens = math.NewInt(1000000000)

	consPubKeys := make(map[string]cmtprotocrypto.PublicKey)
	protoPubKey, err := cryptoenc.PubKeyToProto(pubKey)
	assert.NoError(t, err)
	consPubKeys[string(pubKey.Address())] = protoPubKey
	stakingKeeper.EXPECT().GetPubKeyByConsAddr(gomock.Any(), gomock.Any()).AnyTimes().DoAndReturn(
		func(_ context.Context, addr sdk.ConsAddress) (cmtprotocrypto.PublicKey, error) {
			key, ok := consPubKeys[string(addr)]
			if !ok {
				return cmtprotocrypto.PublicKey{}, fmt.Errorf("validator %s not found", addr)
			}
			return key, nil
		})
	stakingKeeper.EXPECT().GetLastTotalPower(gomock.Any()).AnyTimes().Return(math.NewInt(1000000), nil)
	stakingKeeper.EXPECT().GetValidator(gomock.Any(), gomock.Any()).AnyTimes().Return(validator, nil)
	stakingKeeper.EXPECT().PowerReduction(gomock.Any()).AnyTimes().Return(math.NewInt(1000))
	stakingKeeper.EXPECT().GetBondedValidatorsByPower(gomock.Any()).AnyTimes().Return([]stakingtypes.Validator{validator}, nil)

	bankKeeper := qbtctestutil.NewMockBankKeeper(ctrl)
	authKeeper := qbtctestutil.NewMockAuthKeeper(ctrl)
	// InitGenesis creates the module accounts
	authKeeper.EXPECT().GetModuleAccount(gomock.Any(), gomock.Any()).AnyTimes()
	// fund addresses are checked against the bank's block list; the app test
	// TestFundAddressCannotBeABlockedModuleAccount uses the real one
	bankKeeper.EXPECT().BlockedAddr(gomock.Any()).AnyTimes().Return(false)
	k := keeper.NewKeeper(
		storeService,
		runtime.NewTransientStoreService(transientKey),
		encCfg.Codec,
		addressCodec,
		stakingKeeper,
		bankKeeper,
		authKeeper,
		govtypes.ModuleName,
	)

	return &fixture{
		ctx:                   ctx,
		keeper:                k,
		addressCodec:          addressCodec,
		validator:             validator,
		privateKey:            privateKey,
		validatorAddressCodec: validatorAddressCodec,
		stakingKeeper:         stakingKeeper,
		bankKeeper:            bankKeeper,
		authKeeper:            authKeeper,
		storeKey:              storeKey,
		consPubKeys:           consPubKeys,
	}
}
func (f *fixture) GetAddressFromPubKey(pubKey []byte) (string, error) {
	return f.addressCodec.BytesToString(pubKey)
}
func (f *fixture) GetValidatorAddress(pubKey []byte) (string, error) {
	return f.validatorAddressCodec.BytesToString(pubKey)
}
func (f *fixture) GetRandomQbtcAddress() (string, error) {
	privateKey := qbtctestutil.MustGenPrivKey()
	pubKey := privateKey.PubKey()
	return f.GetAddressFromPubKey(pubKey.Address().Bytes())
}
func (f *fixture) GetConsensusAddress() (string, error) {
	pubKey, err := f.validator.ConsPubKey()
	if err != nil {
		return "", err
	}
	consAddr := sdk.ConsAddress(pubKey.Address())
	return consAddr.String(), nil
}
