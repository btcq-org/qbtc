package keeper

import (
	"bytes"
	"crypto/sha256"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
	"github.com/stretchr/testify/require"
)

// consensusScriptFlags are the script rules Bitcoin enforces in blocks today.
// Standardness rules are left out: a miner can include a non-standard spend.
const consensusScriptFlags = txscript.ScriptBip16 | txscript.ScriptVerifyDERSignatures |
	txscript.ScriptVerifyCheckLockTimeVerify | txscript.ScriptVerifyCheckSequenceVerify |
	txscript.ScriptVerifyWitness | txscript.ScriptStrictMultiSig | txscript.ScriptVerifyTaproot

const spentAmount = 100_000_000

// memoSpend is a one-input transaction that pays back to the input and
// carries a claim memo, as a memo claim does.
type memoSpend struct {
	t        *testing.T
	tx       *wire.MsgTx
	pkScript []byte
	fetcher  txscript.PrevOutputFetcher
	hashes   *txscript.TxSigHashes
}

func newMemoSpend(t *testing.T, pkScript []byte) *memoSpend {
	t.Helper()
	memo, err := txscript.NullDataScript([]byte("claim:qbtc1recipient"))
	require.NoError(t, err)
	tx := wire.NewMsgTx(2)
	tx.AddTxIn(wire.NewTxIn(wire.NewOutPoint(&chainhash.Hash{1}, 0), nil, nil))
	tx.AddTxOut(wire.NewTxOut(spentAmount-1_000, pkScript))
	tx.AddTxOut(wire.NewTxOut(0, memo))
	fetcher := txscript.NewCannedPrevOutputFetcher(pkScript, spentAmount)
	return &memoSpend{t: t, tx: tx, pkScript: pkScript, fetcher: fetcher, hashes: txscript.NewTxSigHashes(tx, fetcher)}
}

func (s *memoSpend) legacySig(subScript []byte, hashType txscript.SigHashType, key *btcec.PrivateKey) []byte {
	sig, err := txscript.RawTxInSignature(s.tx, 0, subScript, hashType, key)
	require.NoError(s.t, err)
	return sig
}

func (s *memoSpend) witnessSig(subScript []byte, hashType txscript.SigHashType, key *btcec.PrivateKey) []byte {
	sig, err := txscript.RawTxInWitnessSignature(s.tx, s.hashes, 0, spentAmount, subScript, hashType, key)
	require.NoError(s.t, err)
	return sig
}

func (s *memoSpend) taprootSig(hashType txscript.SigHashType, key *btcec.PrivateKey) []byte {
	sig, err := txscript.RawTxInTaprootSignature(s.tx, s.hashes, 0, spentAmount, s.pkScript, []byte{}, hashType, key)
	require.NoError(s.t, err)
	return sig
}

// verify runs the input through the script engine under consensus rules.
func (s *memoSpend) verify() error {
	vm, err := txscript.NewEngine(s.pkScript, s.tx, 0, consensusScriptFlags, nil, s.hashes, spentAmount, s.fetcher)
	require.NoError(s.t, err)
	return vm.Execute()
}

func pushes(t *testing.T, items ...[]byte) []byte {
	t.Helper()
	b := txscript.NewScriptBuilder()
	for _, item := range items {
		if len(item) == 0 {
			b.AddOp(txscript.OP_0)
		} else {
			b.AddData(item)
		}
	}
	script, err := b.Script()
	require.NoError(t, err)
	return script
}

func TestSignsEveryOutput(t *testing.T) {
	params := &chaincfg.MainNetParams
	keys := make([]*btcec.PrivateKey, 3)
	pubKeys := make([]*btcutil.AddressPubKey, 3)
	for i := range keys {
		keys[i], _ = btcec.PrivKeyFromBytes(bytes.Repeat([]byte{byte(i + 1)}, 32))
		var err error
		pubKeys[i], err = btcutil.NewAddressPubKey(keys[i].PubKey().SerializeCompressed(), params)
		require.NoError(t, err)
	}
	payTo := func(addr btcutil.Address, err error) []byte {
		require.NoError(t, err)
		script, err := txscript.PayToAddrScript(addr)
		require.NoError(t, err)
		return script
	}
	key, pubKey := keys[0], keys[0].PubKey().SerializeCompressed()
	pkHash := btcutil.Hash160(pubKey)

	p2pkh := payTo(btcutil.NewAddressPubKeyHash(pkHash, params))
	p2wpkh := payTo(btcutil.NewAddressWitnessPubKeyHash(pkHash, params))
	p2shP2wpkh := payTo(btcutil.NewAddressScriptHash(p2wpkh, params))
	p2tr := payTo(btcutil.NewAddressTaproot(schnorrKey(key), params))

	multisig2of2, err := txscript.MultiSigScript(pubKeys[:2], 2)
	require.NoError(t, err)
	multisig2of3, err := txscript.MultiSigScript(pubKeys, 2)
	require.NoError(t, err)
	p2shMultisig := payTo(btcutil.NewAddressScriptHash(multisig2of2, params))
	wsh := sha256.Sum256(multisig2of3)
	p2wshMultisig := payTo(btcutil.NewAddressWitnessScriptHash(wsh[:], params))
	p2shP2wshMultisig := payTo(btcutil.NewAddressScriptHash(p2wshMultisig, params))
	singleKeyScript, err := txscript.NewScriptBuilder().AddData(pubKey).AddOp(txscript.OP_CHECKSIG).Script()
	require.NoError(t, err)
	singleKeyHash := sha256.Sum256(singleKeyScript)
	p2wshSingleKey := payTo(btcutil.NewAddressWitnessScriptHash(singleKeyHash[:], params))

	const (
		all       = txscript.SigHashAll
		allACP    = txscript.SigHashAll | txscript.SigHashAnyOneCanPay
		single    = txscript.SigHashSingle
		singleACP = txscript.SigHashSingle | txscript.SigHashAnyOneCanPay
		none      = txscript.SigHashNone
		noneACP   = txscript.SigHashNone | txscript.SigHashAnyOneCanPay
	)

	type spendCase struct {
		name     string
		pkScript []byte
		fill     func(s *memoSpend)
		// parserOnly marks a spend the test cannot sign, so it is not run
		// through the script engine.
		parserOnly bool
		want       bool
	}
	var cases []spendCase

	hashTypeNames := map[txscript.SigHashType]string{
		all: "SIGHASH_ALL", allACP: "SIGHASH_ALL|ANYONECANPAY", single: "SIGHASH_SINGLE",
		singleACP: "SIGHASH_SINGLE|ANYONECANPAY", none: "SIGHASH_NONE", noneACP: "SIGHASH_NONE|ANYONECANPAY",
	}
	for _, ht := range []txscript.SigHashType{all, allACP, single, singleACP, none, noneACP} {
		want := ht == all || ht == allACP
		name := hashTypeNames[ht]
		cases = append(cases,
			spendCase{name: "p2pkh " + name, pkScript: p2pkh, want: want, fill: func(s *memoSpend) {
				s.tx.TxIn[0].SignatureScript = pushes(t, s.legacySig(p2pkh, ht, key), pubKey)
			}},
			spendCase{name: "p2wpkh " + name, pkScript: p2wpkh, want: want, fill: func(s *memoSpend) {
				s.tx.TxIn[0].Witness = wire.TxWitness{s.witnessSig(p2wpkh, ht, key), pubKey}
			}},
			spendCase{name: "p2sh-p2wpkh " + name, pkScript: p2shP2wpkh, want: want, fill: func(s *memoSpend) {
				s.tx.TxIn[0].SignatureScript = pushes(t, p2wpkh)
				s.tx.TxIn[0].Witness = wire.TxWitness{s.witnessSig(p2wpkh, ht, key), pubKey}
			}},
			spendCase{name: "p2tr key path " + name, pkScript: p2tr, want: want, fill: func(s *memoSpend) {
				s.tx.TxIn[0].Witness = wire.TxWitness{s.taprootSig(ht, key)}
			}},
			spendCase{name: "p2wsh 2-of-3 multisig, second signature " + name, pkScript: p2wshMultisig, want: want, fill: func(s *memoSpend) {
				s.tx.TxIn[0].Witness = wire.TxWitness{nil, s.witnessSig(multisig2of3, all, keys[0]), s.witnessSig(multisig2of3, ht, keys[1]), multisig2of3}
			}},
		)
	}

	cases = append(cases,
		spendCase{name: "p2tr key path SIGHASH_DEFAULT", pkScript: p2tr, want: true, fill: func(s *memoSpend) {
			s.tx.TxIn[0].Witness = wire.TxWitness{s.taprootSig(txscript.SigHashDefault, key)}
		}},
		spendCase{name: "p2tr key path with an annex, SIGHASH_DEFAULT", pkScript: p2tr, parserOnly: true, want: true, fill: func(s *memoSpend) {
			s.tx.TxIn[0].Witness = wire.TxWitness{make([]byte, 64), {txscript.TaprootAnnexTag, 1}}
		}},
		spendCase{name: "p2tr key path with an annex, SIGHASH_SINGLE", pkScript: p2tr, parserOnly: true, want: false, fill: func(s *memoSpend) {
			s.tx.TxIn[0].Witness = wire.TxWitness{append(make([]byte, 64), byte(single)), {txscript.TaprootAnnexTag, 1}}
		}},
		spendCase{name: "p2tr script path", pkScript: p2tr, parserOnly: true, want: false, fill: func(s *memoSpend) {
			s.tx.TxIn[0].Witness = wire.TxWitness{append(make([]byte, 64), byte(all)), singleKeyScript, make([]byte, 33)}
		}},
		spendCase{name: "p2sh 2-of-2 multisig, both SIGHASH_ALL", pkScript: p2shMultisig, want: true, fill: func(s *memoSpend) {
			s.tx.TxIn[0].SignatureScript = pushes(t, nil, s.legacySig(multisig2of2, all, keys[0]), s.legacySig(multisig2of2, all, keys[1]), multisig2of2)
		}},
		spendCase{name: "p2sh 2-of-2 multisig, one SIGHASH_SINGLE", pkScript: p2shMultisig, want: false, fill: func(s *memoSpend) {
			s.tx.TxIn[0].SignatureScript = pushes(t, nil, s.legacySig(multisig2of2, all, keys[0]), s.legacySig(multisig2of2, single, keys[1]), multisig2of2)
		}},
		spendCase{name: "p2sh-p2wsh 2-of-3 multisig, both SIGHASH_ALL", pkScript: p2shP2wshMultisig, want: true, fill: func(s *memoSpend) {
			s.tx.TxIn[0].SignatureScript = pushes(t, p2wshMultisig)
			s.tx.TxIn[0].Witness = wire.TxWitness{nil, s.witnessSig(multisig2of3, all, keys[1]), s.witnessSig(multisig2of3, all, keys[2]), multisig2of3}
		}},
		spendCase{name: "p2sh-p2wsh 2-of-3 multisig, one SIGHASH_NONE", pkScript: p2shP2wshMultisig, want: false, fill: func(s *memoSpend) {
			s.tx.TxIn[0].SignatureScript = pushes(t, p2wshMultisig)
			s.tx.TxIn[0].Witness = wire.TxWitness{nil, s.witnessSig(multisig2of3, none, keys[1]), s.witnessSig(multisig2of3, all, keys[2]), multisig2of3}
		}},
		// Legacy consensus allows extra items and non-push opcodes in a
		// scriptSig; the stack is then not what the two pushes suggest.
		spendCase{name: "p2pkh scriptSig with an extra push", pkScript: p2pkh, want: false, fill: func(s *memoSpend) {
			s.tx.TxIn[0].SignatureScript = pushes(t, []byte{1}, s.legacySig(p2pkh, all, key), pubKey)
		}},
		spendCase{name: "p2pkh scriptSig with a non-push opcode", pkScript: p2pkh, want: false, fill: func(s *memoSpend) {
			s.tx.TxIn[0].SignatureScript = append(pushes(t, s.legacySig(p2pkh, all, key), pubKey), txscript.OP_NOP)
		}},
		spendCase{name: "p2wsh single-key script", pkScript: p2wshSingleKey, want: false, fill: func(s *memoSpend) {
			s.tx.TxIn[0].Witness = wire.TxWitness{s.witnessSig(singleKeyScript, all, key), singleKeyScript}
		}},
		spendCase{name: "bare public key", pkScript: singleKeyScript, want: false, fill: func(s *memoSpend) {
			s.tx.TxIn[0].SignatureScript = pushes(t, s.legacySig(singleKeyScript, all, key))
		}},
	)

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := newMemoSpend(t, tc.pkScript)
			tc.fill(s)
			if !tc.parserOnly {
				require.NoError(t, s.verify(), "the test spend must be valid in a block")
			}
			require.Equal(t, tc.want, signsEveryOutput(s.tx.TxIn[0], tc.pkScript))
		})
	}
}

// schnorrKey returns the BIP-86 output key of key, as a key-path-only
// taproot output commits to it.
func schnorrKey(key *btcec.PrivateKey) []byte {
	return txscript.ComputeTaprootKeyNoScript(key.PubKey()).SerializeCompressed()[1:]
}
