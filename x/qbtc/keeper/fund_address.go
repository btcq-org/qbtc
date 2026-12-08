package keeper

import (
	"fmt"

	sdk "github.com/cosmos/cosmos-sdk/types"
)

// checkFundAddress returns an error if value, the address of a governance
// fund (a string param), is one the bank refuses to send to: a module
// account in the app's block list, such as the fee collector or the qbtc
// reserve. MsgGovClaimUTXO sends each fund its share of the claim, so such an
// address would make every governance claim fail. An empty value, which
// leaves the fund unset, is accepted.
func (k Keeper) checkFundAddress(key, value string) error {
	if value == "" {
		return nil
	}
	addr, err := sdk.AccAddressFromBech32(value)
	if err != nil {
		return fmt.Errorf("string param %s: invalid address: %w", key, err)
	}
	if k.bankKeeper.BlockedAddr(addr) {
		return fmt.Errorf("string param %s: %s is a module account that cannot receive funds", key, value)
	}
	return nil
}
