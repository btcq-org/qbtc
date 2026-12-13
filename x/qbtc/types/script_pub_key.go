package types

import (
	"encoding/hex"

	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/txscript"
)

// DescribeScriptPubKey describes an output script the way Bitcoin Core's
// getblock does: the script hex, its class name, and an address only for the
// classes Core gives one (not bare public keys or multisig, which have no
// address). The chain and the genesis snapshot tool both use it, so a UTXO
// reads the same whether it came from the snapshot or from a reported block.
func DescribeScriptPubKey(params *chaincfg.Params, pkScript []byte) *ScriptPubKeyResult {
	class, addrs, _, err := txscript.ExtractPkScriptAddrs(pkScript, params)
	result := &ScriptPubKeyResult{
		Hex:  hex.EncodeToString(pkScript),
		Type: class.String(),
	}
	if err != nil {
		result.Type = txscript.NonStandardTy.String()
		return result
	}
	switch class {
	case txscript.PubKeyHashTy, txscript.ScriptHashTy, txscript.WitnessV0PubKeyHashTy,
		txscript.WitnessV0ScriptHashTy, txscript.WitnessV1TaprootTy:
		if len(addrs) == 1 {
			result.Address = addrs[0].EncodeAddress()
		}
	}
	return result
}
