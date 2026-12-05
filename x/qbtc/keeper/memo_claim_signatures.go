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
// hash types, which cannot change without invalidating them. The input must
// have one of the spend forms below, written the standard way; any other
// input, for example a taproot script-path spend or a non-standard script,
// returns false.
func signsEveryOutput(in *wire.TxIn, prevPkScript []byte) bool {
	switch txscript.GetScriptClass(prevPkScript) {
	case txscript.PubKeyHashTy:
		// scriptSig: <sig> <pubkey>
		pushes, ok := scriptPushes(in.SignatureScript)
		return ok && len(pushes) == 2 && len(in.Witness) == 0 && signsAllOutputs(pushes[0])
	case txscript.WitnessV0PubKeyHashTy:
		return len(in.SignatureScript) == 0 && witnessPubKeyHashSignsAll(in.Witness)
	case txscript.WitnessV0ScriptHashTy:
		return len(in.SignatureScript) == 0 && witnessMultisigSignsAll(in.Witness)
	case txscript.WitnessV1TaprootTy:
		return len(in.SignatureScript) == 0 && taprootKeyPathSignsAll(in.Witness)
	case txscript.ScriptHashTy:
		// scriptSig: <items...> <redeem script>
		pushes, ok := scriptPushes(in.SignatureScript)
		if !ok || len(pushes) == 0 {
			return false
		}
		redeemScript := pushes[len(pushes)-1]
		switch txscript.GetScriptClass(redeemScript) {
		case txscript.WitnessV0PubKeyHashTy:
			return len(pushes) == 1 && witnessPubKeyHashSignsAll(in.Witness)
		case txscript.WitnessV0ScriptHashTy:
			return len(pushes) == 1 && witnessMultisigSignsAll(in.Witness)
		case txscript.MultiSigTy:
			return len(in.Witness) == 0 && multisigSignsAll(redeemScript, pushes[:len(pushes)-1])
		}
	}
	return false
}

// witnessPubKeyHashSignsAll checks a P2WPKH witness: <sig> <pubkey>.
func witnessPubKeyHashSignsAll(witness wire.TxWitness) bool {
	return len(witness) == 2 && signsAllOutputs(witness[0])
}

// witnessMultisigSignsAll checks a P2WSH witness spending a standard
// multisig script: <empty> <sig>... <witness script>.
func witnessMultisigSignsAll(witness wire.TxWitness) bool {
	if len(witness) == 0 {
		return false
	}
	script := witness[len(witness)-1]
	return txscript.GetScriptClass(script) == txscript.MultiSigTy && multisigSignsAll(script, witness[:len(witness)-1])
}

// multisigSignsAll checks the items a standard m-of-n multisig script consumes:
// an empty dummy, then exactly m signatures.
func multisigSignsAll(script []byte, items [][]byte) bool {
	_, required, err := txscript.CalcMultiSigStats(script)
	if err != nil || len(items) != required+1 || len(items[0]) != 0 {
		return false
	}
	for _, sig := range items[1:] {
		if !signsAllOutputs(sig) {
			return false
		}
	}
	return true
}

// taprootKeyPathSignsAll checks a taproot key-path witness: one signature,
// optionally followed by an annex. A 64-byte signature uses
// SIGHASH_DEFAULT, which signs every output.
func taprootKeyPathSignsAll(witness wire.TxWitness) bool {
	if len(witness) >= 2 {
		if last := witness[len(witness)-1]; len(last) > 0 && last[0] == txscript.TaprootAnnexTag {
			witness = witness[:len(witness)-1]
		}
	}
	if len(witness) != 1 {
		return false
	}
	sig := witness[0]
	return len(sig) == 64 || (len(sig) == 65 && signsAllOutputs(sig))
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
