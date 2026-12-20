package proofservice

import (
	"github.com/btcq-org/qbtc/common"
	sdk "github.com/cosmos/cosmos-sdk/types"
)

// The SDK parses addresses with the prefixes in its global config, which
// defaults to "cosmos". MsgClaimWithProof.ValidateBasic parses qbtc addresses
// that way, so the service sets the qbtc prefixes, as the app package does
// for qbtcd. A binary that has already set them, or sealed the config, keeps
// its own.
func init() {
	config := sdk.GetConfig()
	if config.GetBech32AccountAddrPrefix() == common.AccountAddressPrefix {
		return
	}
	config.SetBech32PrefixForAccount(common.AccountAddressPrefix, common.AccountAddressPrefix+"pub")
	config.SetBech32PrefixForValidator(common.AccountAddressPrefix+"valoper", common.AccountAddressPrefix+"valoperpub")
	config.SetBech32PrefixForConsensusNode(common.AccountAddressPrefix+"valcons", common.AccountAddressPrefix+"valconspub")
}
