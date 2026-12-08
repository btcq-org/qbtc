package keeper

import (
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
)

// signsEveryOutput reports whether every signature of in, which spends an
// output with script prevPkScript, signs every output of its transaction.
//
// A Bitcoin signature need not sign every output: SIGHASH_SINGLE signs only
// the output at the input's index and SIGHASH_NONE none at all. A memo claim
// takes its recipient from an OP_RETURN output, so that output only speaks for
// an input whose signatures sign it; otherwise whoever relays the transaction
// could add or change the memo.
//
// Bitcoin consensus has already verified the signatures; this reads only their
// hash types, which cannot change without invalidating them. It can read them
// only where they are in the scriptSig: a block commit carries each
// transaction without its witness data (types.NewBtcBlockCommit), so in is
// never given the signatures of a SegWit or taproot input. The input must
// therefore have one of the two spend forms below, written the standard way.
// Every other input returns false: P2WPKH, P2WSH and taproot, their P2SH
// wrapped forms, and any non-standard script. A transaction with such an
// input is not a memo claim, and its outputs keep their entitlement.
func signsEveryOutput(in *wire.TxIn, prevPkScript []byte) bool {
	pushes, ok := scriptPushes(in.SignatureScript)
	if !ok {
		return false
	}
	switch txscript.GetScriptClass(prevPkScript) {
	case txscript.PubKeyHashTy:
		// scriptSig: <sig> <pubkey>
		return len(pushes) == 2 && signsAllOutputs(pushes[0])
	case txscript.ScriptHashTy:
		// scriptSig: <empty> <sig>... <redeem script>, the redeem script a
		// standard m-of-n multisig. A redeem script that is a witness program
		// has its signatures in the witness.
		if len(pushes) == 0 {
			return false
		}
		redeemScript := pushes[len(pushes)-1]
		return txscript.GetScriptClass(redeemScript) == txscript.MultiSigTy &&
			multisigSignsAll(redeemScript, pushes[:len(pushes)-1])
	}
	return false
}

// multisigSignsAll checks the items a standard m-of-n multisig script consumes:
// an empty dummy, then exactly m signatures, at least one. A 0-of-n script is
// spent with no signature at all, so nothing signs the memo.
func multisigSignsAll(script []byte, items [][]byte) bool {
	_, required, err := txscript.CalcMultiSigStats(script)
	if err != nil || required < 1 || len(items) != required+1 || len(items[0]) != 0 {
		return false
	}
	for _, sig := range items[1:] {
		if !signsAllOutputs(sig) {
			return false
		}
	}
	return true
}

// signsAllOutputs reports whether a signature's hash-type byte is
// SIGHASH_ALL or SIGHASH_ALL|SIGHASH_ANYONECANPAY. Both sign every output;
// ANYONECANPAY lets others add inputs, which cannot change where the
// outputs' entitlement goes. Other bytes that legacy scripts treat as
// SIGHASH_ALL are not standard and are refused.
func signsAllOutputs(sig []byte) bool {
	if len(sig) == 0 {
		return false
	}
	switch txscript.SigHashType(sig[len(sig)-1]) {
	case txscript.SigHashAll, txscript.SigHashAll | txscript.SigHashAnyOneCanPay:
		return true
	}
	return false
}

// scriptPushes returns the data a script pushes, with OP_0 as an empty item.
// It returns false if the script has any other opcode, including OP_1 to
// OP_16, so the items are exactly what the script leaves on the stack.
func scriptPushes(script []byte) ([][]byte, bool) {
	var pushes [][]byte
	tokenizer := txscript.MakeScriptTokenizer(0, script)
	for tokenizer.Next() {
		op := tokenizer.Opcode()
		if op != txscript.OP_0 && (op < txscript.OP_DATA_1 || op > txscript.OP_PUSHDATA4) {
			return nil, false
		}
		pushes = append(pushes, tokenizer.Data())
	}
	return pushes, tokenizer.Err() == nil
}
