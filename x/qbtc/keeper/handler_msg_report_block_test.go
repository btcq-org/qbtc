package keeper_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"slices"
	"testing"

	"cosmossdk.io/collections"
	sdkmath "cosmossdk.io/math"
	"github.com/btcsuite/btcd/blockchain"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
	sdk "github.com/cosmos/cosmos-sdk/types"
	"github.com/golang/mock/gomock"
	"github.com/stretchr/testify/require"

	"github.com/btcq-org/qbtc/constants"
	"github.com/btcq-org/qbtc/x/qbtc/types"
)

// Real mainnet blocks, rebuilt from their getblock JSON and checked against the
// real header of the previous block.
func TestSetMsgReportBlock_MainnetBlocks(t *testing.T) {
	setUtxo := func(t *testing.T, f *fixture, txid string, vout uint32, amount, entitled uint64) {
		utxo := types.UTXO{
			Txid:           txid,
			Vout:           vout,
			Amount:         amount,
			EntitledAmount: entitled,
			ScriptPubKey: &types.ScriptPubKeyResult{
				Hex:     "76a91488ac",
				Type:    "pubkeyhash",
				Address: "1J6QsrCXRTZusGEeyg44BcoqgM4SZXTXhC",
			},
		}
		require.NoError(t, f.keeper.Utxoes.Set(f.ctx, utxo.GetKey(), utxo))
	}
	inputs := []struct {
		name       string
		fileName   string
		prevHeader string
		setup      func(st *testing.T, f *fixture)
		checkFunc  func(st *testing.T, f *fixture)
	}{
		{
			name:       "block 923828",
			fileName:   "../../../testdata/block/923828.json",
			prevHeader: mainnetHeader923827,
			setup: func(st *testing.T, f *fixture) {
				setUtxo(st, f, "714e0124f36a99799ab034629d1a3abe248dc492b7f1404467d50921d617d6f8", 279, 2748504, 2748504)
				setUtxo(st, f, "da31e2e6b9b8fd8c34d944d79ccf92d69bfb28823c6ec36a9118d7280cd4d315", 0, 5433643000, 5433643000)
			},
			checkFunc: func(st *testing.T, f *fixture) {
				_, err := f.keeper.Utxoes.Get(f.ctx, "8eb9d5922df115ccea20adf84f2b1e6664fd9a2c196a3f863303283353d52a33-0")
				require.Error(st, err)
				// The coinbase pays the 3.125 BTC subsidy plus the block's fees. The
				// transaction that spends the preloaded inputs pays no fee, so no
				// entitlement moves to the coinbase: its claimable total is the
				// subsidy, split across the outputs.
				require.Equal(st, uint64(312499455), getTestEntitlement(st, f, "7025015c9a362d21ac2731bcad2f0ef6c7bb9a1a7bf297c443eb53e952beb8dd", 1))
			},
		},
		{
			name:       "block 300003",
			fileName:   "../../../testdata/block/300003.json",
			prevHeader: mainnetHeader300002,
			checkFunc: func(st *testing.T, f *fixture) {
				// no inputs are preloaded, so every input counts as already spent,
				// no fee carries entitlement, and the coinbase is capped at the 25
				// BTC subsidy
				require.Equal(st, uint64(2500000000), getTestEntitlement(st, f, "effbacb359a68252c25d349cea55eaff68ef549aef6aef0faa30e38ab48080a3", 0))
				require.Equal(st, uint64(0), getTestEntitlement(st, f, "e8bd07a2b2a68965ef732d6dad74d3af16ac384aff1c92a42e1707f5bc8fb714", 0))
			},
		},
		{
			name:       "block 300003 with preload utxos",
			fileName:   "../../../testdata/block/300003.json",
			prevHeader: mainnetHeader300002,
			setup: func(st *testing.T, f *fixture) {
				setUtxo(st, f, "c99a1454100bc1a57ff5206dcfcaf196907f5724417d9e0a496741949fe0d20d", 963, 53048210, 53048210)
			},
			checkFunc: func(st *testing.T, f *fixture) {
				// the subsidy plus the 10000 sat fee of the preloaded, unclaimed input
				require.Equal(st, uint64(2500010000), getTestEntitlement(st, f, "effbacb359a68252c25d349cea55eaff68ef549aef6aef0faa30e38ab48080a3", 0))
				require.Equal(st, uint64(20000000), getTestEntitlement(st, f, "2bda3732778da19cbf8799aceed3a6ab270948aeac85678bee013ddf3070687e", 0))
				require.Equal(st, uint64(33038210), getTestEntitlement(st, f, "2bda3732778da19cbf8799aceed3a6ab270948aeac85678bee013ddf3070687e", 1))
			},
		},
		{
			name:       "block 300003 with partial claimed utxos",
			fileName:   "../../../testdata/block/300003.json",
			prevHeader: mainnetHeader300002,
			setup: func(st *testing.T, f *fixture) {
				setUtxo(st, f, "d510799f177184922edfb98adcc023b1f13d087c2bad700798972f0defcffdca", 1, 9494012, 9494012)
				setUtxo(st, f, "b66a7f1e6e9030cecf87a0d450f257857c34de737934fc013be8ebe76982e20c", 1, 13766651, 13766651)
				setUtxo(st, f, "bc84b6ec6473499eb9c5cbd266cc17dfb177efe2a35c9da843b884106be829aa", 0, 11825990, 0)
			},
			checkFunc: func(st *testing.T, f *fixture) {
				// the 10000 sat fee comes out of the entitled inputs first
				require.Equal(st, uint64(2500010000), getTestEntitlement(st, f, "effbacb359a68252c25d349cea55eaff68ef549aef6aef0faa30e38ab48080a3", 0))
				require.Equal(st, uint64(14659050), getTestEntitlement(st, f, "bfa3ed4869f33192946dcc03d7789d6be32aa07f083e9752fcea2a5568a9ea47", 0))
				require.Equal(st, uint64(8591612), getTestEntitlement(st, f, "bfa3ed4869f33192946dcc03d7789d6be32aa07f083e9752fcea2a5568a9ea47", 1))
			},
		},
	}
	for _, tc := range inputs {
		t.Run(tc.name, func(st *testing.T) {
			f := initFixture(st)
			block, height := loadMainnetBlock(st, tc.fileName)
			setBtcAnchor(st, f, height-1, mainnetHeader(st, tc.prevHeader))
			if tc.setup != nil {
				tc.setup(st, f)
			}

			require.NoError(st, submitBlockMsg(f, attestedBlockMsg(st, f, height, block)))
			require.Equal(st, height, getLastProcessed(st, f))
			var tip bytes.Buffer
			require.NoError(st, block.Header.Serialize(&tip))
			stored, err := f.keeper.BtcTipHeader.Get(f.ctx)
			require.NoError(st, err)
			require.Equal(st, tip.Bytes(), stored, "the block becomes the tip")
			tc.checkFunc(st, f)
		})
	}
}

// A self-send with a claim memo claims the outputs to the memo's qbtc address
// in the block that contains it.
func TestSetMsgReportBlock_MemoClaim(t *testing.T) {
	const (
		inputTxid = "dbdd7837a8f7e113f6038b6cf659600538c53b7a742e2b9b1f22de3039e912ba"
		amount    = 88_109_900_000
		fee       = 1_000
	)
	f := initFixture(t)
	// Memo claims are off at genesis on mainnet; enable them as governance would.
	require.NoError(t, f.keeper.ConstOverrides.Set(f.ctx, constants.MemoClaimDisabled.String(), 0))
	minted := sdkmath.ZeroInt()
	f.bankKeeper.EXPECT().MintCoins(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
		func(_ context.Context, _ string, coins sdk.Coins) error {
			minted = minted.Add(coins.AmountOf(sdk.DefaultBondDenom))
			return nil
		}).AnyTimes()
	f.bankKeeper.EXPECT().SendCoinsFromModuleToAccount(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).Return(nil).AnyTimes()
	c := newRegtestChain(t, f, 800000)
	setTestUtxo(t, f, c.params, inputTxid, 0, amount, amount)
	memoAddr, err := f.GetRandomQbtcAddress()
	require.NoError(t, err)

	claim := signTx(t, spendTx([]wire.OutPoint{outpoint(t, inputTxid, 0)}, p2pkhOut(t, amount-fee), claimMemoOut(t, memoAddr)))
	c.mustSubmit(c.nextBlock(c.coinbase(), claim))

	require.Equal(t, uint64(0), getTestEntitlement(t, f, claim.TxHash().String(), 0))
	require.Equal(t, sdkmath.NewInt(amount-fee).String(), minted.String())
}

// A claim memo speaks for the inputs only if their signatures sign it.
// SIGHASH_SINGLE and SIGHASH_NONE leave a later output unsigned, so whoever
// relays a self-payment signed that way can append a memo naming their own
// address. Such a transaction is not a memo claim: it mints nothing and its
// output keeps its entitlement for a later claim.
func TestSetMsgReportBlock_MemoClaimMustBeSigned(t *testing.T) {
	const (
		inputTxid = "dbdd7837a8f7e113f6038b6cf659600538c53b7a742e2b9b1f22de3039e912ba"
		amount    = 100_000_000
		fee       = 1_000
	)
	tests := []struct {
		name string
		// hash type of each input's signature
		hashTypes []txscript.SigHashType
		mints     bool
	}{
		{name: "SIGHASH_SINGLE, memo appended after signing", hashTypes: []txscript.SigHashType{txscript.SigHashSingle}},
		{name: "SIGHASH_SINGLE|ANYONECANPAY, memo appended after signing", hashTypes: []txscript.SigHashType{txscript.SigHashSingle | txscript.SigHashAnyOneCanPay}},
		{name: "SIGHASH_NONE, memo appended after signing", hashTypes: []txscript.SigHashType{txscript.SigHashNone}},
		{name: "one of two inputs signs SIGHASH_NONE", hashTypes: []txscript.SigHashType{txscript.SigHashAll, txscript.SigHashNone}},
		{name: "SIGHASH_ALL", hashTypes: []txscript.SigHashType{txscript.SigHashAll}, mints: true},
		{name: "SIGHASH_ALL|ANYONECANPAY", hashTypes: []txscript.SigHashType{txscript.SigHashAll | txscript.SigHashAnyOneCanPay}, mints: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := initFixture(t)
			require.NoError(t, f.keeper.ConstOverrides.Set(f.ctx, constants.MemoClaimDisabled.String(), 0))
			minted := sdkmath.ZeroInt()
			f.bankKeeper.EXPECT().MintCoins(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
				func(_ context.Context, _ string, coins sdk.Coins) error {
					minted = minted.Add(coins.AmountOf(sdk.DefaultBondDenom))
					return nil
				}).AnyTimes()
			f.bankKeeper.EXPECT().SendCoinsFromModuleToAccount(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).Return(nil).AnyTimes()
			c := newRegtestChain(t, f, 800000)
			ins := make([]wire.OutPoint, len(tc.hashTypes))
			for i := range ins {
				setTestUtxo(t, f, c.params, inputTxid, uint32(i), amount, amount)
				ins[i] = outpoint(t, inputTxid, uint32(i))
			}
			memoAddr, err := f.GetRandomQbtcAddress()
			require.NoError(t, err)
			value := int64(len(ins))*amount - fee

			tx := spendTx(ins, p2pkhOut(t, value))
			sign := func() {
				for i, ht := range tc.hashTypes {
					signInput(t, tx, i, ht)
				}
			}
			// A SIGHASH_ALL signature covers the memo, so the memo is there
			// when it signs. Without one, the memo is appended afterwards and
			// the signatures stay valid.
			memoIsSigned := slices.ContainsFunc(tc.hashTypes, func(ht txscript.SigHashType) bool {
				return ht&^txscript.SigHashAnyOneCanPay == txscript.SigHashAll
			})
			if memoIsSigned {
				tx.AddTxOut(claimMemoOut(t, memoAddr))
				sign()
			} else {
				sign()
				tx.AddTxOut(claimMemoOut(t, memoAddr))
			}
			requireValidSpends(t, tx, p2pkhOut(t, 0).PkScript, amount)
			c.mustSubmit(c.nextBlock(c.coinbase(), tx))

			if tc.mints {
				require.Equal(t, sdkmath.NewInt(value).String(), minted.String())
				require.Equal(t, uint64(0), getTestEntitlement(t, f, tx.TxHash().String(), 0))
			} else {
				require.True(t, minted.IsZero(), "minted %s", minted)
				require.Equal(t, uint64(value), getTestEntitlement(t, f, tx.TxHash().String(), 0))
			}
		})
	}
}

// A block commit carries transactions without witness data, so the chain
// cannot read the hash type of a SegWit input's signature. A memo claim that
// spends one is not minted, even though it signs the memo with SIGHASH_ALL:
// its output keeps its entitlement, which a P2WPKH holder can claim with a
// proof.
func TestSetMsgReportBlock_SegWitMemoClaimIsNotMinted(t *testing.T) {
	const (
		inputTxid = "dbdd7837a8f7e113f6038b6cf659600538c53b7a742e2b9b1f22de3039e912ba"
		amount    = 100_000_000
		fee       = 1_000
	)
	f := initFixture(t)
	require.NoError(t, f.keeper.ConstOverrides.Set(f.ctx, constants.MemoClaimDisabled.String(), 0))
	f.bankKeeper.EXPECT().MintCoins(gomock.Any(), gomock.Any(), gomock.Any()).Times(0)
	c := newRegtestChain(t, f, 800000)

	addr, err := btcutil.NewAddressWitnessPubKeyHash(testPkHash, c.params)
	require.NoError(t, err)
	pkScript, err := txscript.PayToAddrScript(addr)
	require.NoError(t, err)
	utxo := types.UTXO{
		Txid: inputTxid, Amount: amount, EntitledAmount: amount,
		ScriptPubKey: &types.ScriptPubKeyResult{Hex: hex.EncodeToString(pkScript), Type: "witness_v0_keyhash", Address: addr.EncodeAddress()},
	}
	require.NoError(t, f.keeper.Utxoes.Set(f.ctx, utxo.GetKey(), utxo))
	memoAddr, err := f.GetRandomQbtcAddress()
	require.NoError(t, err)

	tx := spendTx([]wire.OutPoint{outpoint(t, inputTxid, 0)}, wire.NewTxOut(amount-fee, pkScript), claimMemoOut(t, memoAddr))
	fetcher := txscript.NewCannedPrevOutputFetcher(pkScript, amount)
	witness, err := txscript.WitnessSignature(tx, txscript.NewTxSigHashes(tx, fetcher), 0, amount, pkScript, txscript.SigHashAll, testKey, true)
	require.NoError(t, err)
	tx.TxIn[0].Witness = witness
	requireValidSpends(t, tx, pkScript, amount)

	c.mustSubmit(c.nextBlock(c.coinbase(), tx))
	require.Equal(t, uint64(amount-fee), getTestEntitlement(t, f, tx.TxHash().String(), 0))
}

// A P2SH multisig has its signatures in the scriptSig, so the chain can read
// their hash types: a memo claim signed by every required key with SIGHASH_ALL
// is minted, and one where a key signs SIGHASH_NONE is not.
func TestSetMsgReportBlock_P2SHMultisigMemoClaim(t *testing.T) {
	const (
		inputTxid = "dbdd7837a8f7e113f6038b6cf659600538c53b7a742e2b9b1f22de3039e912ba"
		amount    = 100_000_000
		fee       = 1_000
	)
	otherKey, _ := btcec.PrivKeyFromBytes(bytes.Repeat([]byte{0x77}, 32))
	for _, tc := range []struct {
		name       string
		secondSign txscript.SigHashType
		mints      bool
	}{
		{name: "both keys sign SIGHASH_ALL", secondSign: txscript.SigHashAll, mints: true},
		{name: "one key signs SIGHASH_NONE", secondSign: txscript.SigHashNone},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := initFixture(t)
			require.NoError(t, f.keeper.ConstOverrides.Set(f.ctx, constants.MemoClaimDisabled.String(), 0))
			minted := sdkmath.ZeroInt()
			f.bankKeeper.EXPECT().MintCoins(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
				func(_ context.Context, _ string, coins sdk.Coins) error {
					minted = minted.Add(coins.AmountOf(sdk.DefaultBondDenom))
					return nil
				}).AnyTimes()
			f.bankKeeper.EXPECT().SendCoinsFromModuleToAccount(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).Return(nil).AnyTimes()
			c := newRegtestChain(t, f, 800000)

			var pubKeys []*btcutil.AddressPubKey
			for _, key := range []*btcec.PrivateKey{testKey, otherKey} {
				pubKey, err := btcutil.NewAddressPubKey(key.PubKey().SerializeCompressed(), c.params)
				require.NoError(t, err)
				pubKeys = append(pubKeys, pubKey)
			}
			redeemScript, err := txscript.MultiSigScript(pubKeys, 2)
			require.NoError(t, err)
			addr, err := btcutil.NewAddressScriptHash(redeemScript, c.params)
			require.NoError(t, err)
			pkScript, err := txscript.PayToAddrScript(addr)
			require.NoError(t, err)
			utxo := types.UTXO{
				Txid: inputTxid, Amount: amount, EntitledAmount: amount,
				ScriptPubKey: &types.ScriptPubKeyResult{Hex: hex.EncodeToString(pkScript), Type: "scripthash", Address: addr.EncodeAddress()},
			}
			require.NoError(t, f.keeper.Utxoes.Set(f.ctx, utxo.GetKey(), utxo))
			memoAddr, err := f.GetRandomQbtcAddress()
			require.NoError(t, err)

			tx := spendTx([]wire.OutPoint{outpoint(t, inputTxid, 0)}, wire.NewTxOut(amount-fee, pkScript), claimMemoOut(t, memoAddr))
			first, err := txscript.RawTxInSignature(tx, 0, redeemScript, txscript.SigHashAll, testKey)
			require.NoError(t, err)
			second, err := txscript.RawTxInSignature(tx, 0, redeemScript, tc.secondSign, otherKey)
			require.NoError(t, err)
			tx.TxIn[0].SignatureScript, err = txscript.NewScriptBuilder().AddOp(txscript.OP_0).AddData(first).AddData(second).AddData(redeemScript).Script()
			require.NoError(t, err)
			requireValidSpends(t, tx, pkScript, amount)

			c.mustSubmit(c.nextBlock(c.coinbase(), tx))
			if tc.mints {
				require.Equal(t, sdkmath.NewInt(amount-fee).String(), minted.String())
				require.Equal(t, uint64(0), getTestEntitlement(t, f, tx.TxHash().String(), 0))
			} else {
				require.True(t, minted.IsZero(), "minted %s", minted)
				require.Equal(t, uint64(amount-fee), getTestEntitlement(t, f, tx.TxHash().String(), 0))
			}
		})
	}
}

// With MemoClaimDisabled set, a claim memo self-send mints nothing and is
// processed like any other transaction, so its output keeps its entitlement.
// Once the switch is cleared, the next memo claim mints again.
func TestSetMsgReportBlock_MemoClaimDisabled(t *testing.T) {
	const (
		inputTxid = "dbdd7837a8f7e113f6038b6cf659600538c53b7a742e2b9b1f22de3039e912ba"
		amount    = 88_109_900_000
		fee       = 1_000
	)
	f := initFixture(t)
	c := newRegtestChain(t, f, 800000)
	setTestUtxo(t, f, c.params, inputTxid, 0, amount, amount)
	memoAddr, err := f.GetRandomQbtcAddress()
	require.NoError(t, err)

	require.NoError(t, f.keeper.ConstOverrides.Set(f.ctx, constants.MemoClaimDisabled.String(), 1))
	f.bankKeeper.EXPECT().MintCoins(gomock.Any(), gomock.Any(), gomock.Any()).Times(0)
	first := signTx(t, spendTx([]wire.OutPoint{outpoint(t, inputTxid, 0)}, p2pkhOut(t, amount-fee), claimMemoOut(t, memoAddr)))
	c.mustSubmit(c.nextBlock(c.coinbase(), first))
	require.Equal(t, uint64(amount-fee), getTestEntitlement(t, f, first.TxHash().String(), 0))

	require.NoError(t, f.keeper.ConstOverrides.Set(f.ctx, constants.MemoClaimDisabled.String(), 0))
	minted := sdkmath.ZeroInt()
	f.bankKeeper.EXPECT().MintCoins(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
		func(_ context.Context, _ string, coins sdk.Coins) error {
			minted = minted.Add(coins.AmountOf(sdk.DefaultBondDenom))
			return nil
		}).AnyTimes()
	f.bankKeeper.EXPECT().SendCoinsFromModuleToAccount(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).Return(nil).AnyTimes()
	second := signTx(t, spendTx([]wire.OutPoint{outpoint(t, first.TxHash().String(), 0)}, p2pkhOut(t, amount-2*fee), claimMemoOut(t, memoAddr)))
	c.mustSubmit(c.nextBlock(c.coinbase(), second))
	require.Equal(t, uint64(0), getTestEntitlement(t, f, second.TxHash().String(), 0))
	require.Equal(t, sdkmath.NewInt(amount-2*fee).String(), minted.String())
}

// A claimed UTXO spent together with a small unclaimed one gives a partially entitled output.
// Spending that output again must not reset its entitlement to its full value.
func TestSetMsgReportBlock_PartialEntitlementIsNotReset(t *testing.T) {
	const (
		claimedTxid = "1111111111111111111111111111111111111111111111111111111111111111"
		dustTxid    = "2222222222222222222222222222222222222222222222222222222222222222"
		claimedSats = 10 * btcutil.SatoshiPerBitcoin
		dustSats    = 10_000
		fee         = 2_000
	)
	// tx A spends the claimed UTXO plus the dust; its output is entitled to the dust minus the fee
	txA := spendTx([]wire.OutPoint{outpoint(t, claimedTxid, 0), outpoint(t, dustTxid, 0)}, p2pkhOut(t, claimedSats+dustSats-fee))
	// tx B spends that output alone
	txB := spendTx([]wire.OutPoint{outpoint(t, txA.TxHash().String(), 0)}, p2pkhOut(t, claimedSats+dustSats-2*fee))

	for _, sameBlock := range []bool{true, false} {
		t.Run(fmt.Sprintf("same block %v", sameBlock), func(st *testing.T) {
			f := initFixture(st)
			c := newRegtestChain(st, f, 800000)
			setTestUtxo(st, f, c.params, claimedTxid, 0, claimedSats, 0)
			setTestUtxo(st, f, c.params, dustTxid, 0, dustSats, dustSats)

			if sameBlock {
				c.mustSubmit(c.nextBlock(c.coinbase(), txA, txB))
			} else {
				c.mustSubmit(c.nextBlock(c.coinbase(), txA))
				require.Equal(st, uint64(dustSats-fee), getTestEntitlement(st, f, txA.TxHash().String(), 0))
				c.mustSubmit(c.nextBlock(c.coinbase(), txB))
			}
			require.Equal(st, uint64(dustSats-2*fee), getTestEntitlement(st, f, txB.TxHash().String(), 0))
		})
	}
}

// The same loop, but tx B is a memo claim, which mints in the block that contains it.
func TestSetMsgReportBlock_PartialEntitlementMemoClaim(t *testing.T) {
	const (
		claimedTxid = "1111111111111111111111111111111111111111111111111111111111111111"
		dustTxid    = "2222222222222222222222222222222222222222222222222222222222222222"
		claimedSats = 10 * btcutil.SatoshiPerBitcoin
		dustSats    = 10_000
		fee         = 2_000
	)
	f := initFixture(t)
	// Memo claims are off at genesis on mainnet; enable them as governance would.
	require.NoError(t, f.keeper.ConstOverrides.Set(f.ctx, constants.MemoClaimDisabled.String(), 0))
	minted := sdkmath.ZeroInt()
	f.bankKeeper.EXPECT().MintCoins(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
		func(_ context.Context, _ string, coins sdk.Coins) error {
			minted = minted.Add(coins.AmountOf(sdk.DefaultBondDenom))
			return nil
		}).AnyTimes()
	f.bankKeeper.EXPECT().SendCoinsFromModuleToAccount(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).Return(nil).AnyTimes()
	c := newRegtestChain(t, f, 800000)
	setTestUtxo(t, f, c.params, claimedTxid, 0, claimedSats, 0)
	setTestUtxo(t, f, c.params, dustTxid, 0, dustSats, dustSats)
	memoAddr, err := f.GetRandomQbtcAddress()
	require.NoError(t, err)

	txA := spendTx([]wire.OutPoint{outpoint(t, claimedTxid, 0), outpoint(t, dustTxid, 0)}, p2pkhOut(t, claimedSats+dustSats-fee))
	txB := signTx(t, spendTx([]wire.OutPoint{outpoint(t, txA.TxHash().String(), 0)}, p2pkhOut(t, claimedSats+dustSats-2*fee), claimMemoOut(t, memoAddr)))
	c.mustSubmit(c.nextBlock(c.coinbase(), txA, txB))

	require.Equal(t, sdkmath.NewInt(dustSats-2*fee).String(), minted.String())
	require.Equal(t, uint64(0), getTestEntitlement(t, f, txB.TxHash().String(), 0))
}

// claimable * amount does not fit in uint64 here (5e9 * 5e9 = 2.5e19).
func TestSetMsgReportBlock_EntitlementDoesNotOverflow(t *testing.T) {
	const (
		claimedTxid = "1111111111111111111111111111111111111111111111111111111111111111"
		openTxid    = "2222222222222222222222222222222222222222222222222222222222222222"
		fiftyBTC    = 50 * btcutil.SatoshiPerBitcoin
	)
	f := initFixture(t)
	c := newRegtestChain(t, f, 800000)
	setTestUtxo(t, f, c.params, claimedTxid, 0, fiftyBTC, 0)
	setTestUtxo(t, f, c.params, openTxid, 0, fiftyBTC, fiftyBTC)

	txA := spendTx([]wire.OutPoint{outpoint(t, claimedTxid, 0), outpoint(t, openTxid, 0)}, p2pkhOut(t, fiftyBTC), p2pkhOut(t, fiftyBTC))
	c.mustSubmit(c.nextBlock(c.coinbase(), txA))
	require.Equal(t, uint64(fiftyBTC/2), getTestEntitlement(t, f, txA.TxHash().String(), 0))
	require.Equal(t, uint64(fiftyBTC/2), getTestEntitlement(t, f, txA.TxHash().String(), 1))
}

// When every input is fully entitled, each output keeps its full value.
func TestSetMsgReportBlock_UnclaimedInputsKeepFullEntitlement(t *testing.T) {
	const inTxid = "1111111111111111111111111111111111111111111111111111111111111111"
	f := initFixture(t)
	c := newRegtestChain(t, f, 800000)
	setTestUtxo(t, f, c.params, inTxid, 0, 100_000_003, 100_000_003)
	setTestUtxo(t, f, c.params, inTxid, 1, 7, 7)

	txA := spendTx([]wire.OutPoint{outpoint(t, inTxid, 0), outpoint(t, inTxid, 1)},
		p2pkhOut(t, 33_333_333), p2pkhOut(t, 66_666_667), p2pkhOut(t, 1))
	c.mustSubmit(c.nextBlock(c.coinbase(), txA))
	txid := txA.TxHash().String()
	require.Equal(t, uint64(33_333_333), getTestEntitlement(t, f, txid, 0))
	require.Equal(t, uint64(66_666_667), getTestEntitlement(t, f, txid, 1))
	require.Equal(t, uint64(1), getTestEntitlement(t, f, txid, 2))
}

// The coinbase is entitled to the subsidy plus the entitlement the block's
// transactions gave up by paying their fees. A fee moves entitlement to the
// coinbase and never creates any: the entitlement of the spent input plus the
// subsidy is an upper bound on that of the outputs and the coinbase together.
func TestSetMsgReportBlock_CoinbaseGetsFeeEntitlement(t *testing.T) {
	const (
		inTxid  = "1111111111111111111111111111111111111111111111111111111111111111"
		inSats  = 100_000_000
		feeSats = 30_000_000
		subsidy = 625_000_000
	)
	tests := []struct {
		name string
		// entitlement of the spent input, which pays the fee
		inEntitled uint64
		coinbase   []int64
		// entitlement of the spending transaction's output and of each
		// coinbase output
		outEntitled uint64
		entitled    []uint64
	}{
		{
			name:        "a fee paid with unclaimed coins moves its entitlement to the coinbase",
			inEntitled:  inSats,
			coinbase:    []int64{subsidy + feeSats},
			outEntitled: inSats - feeSats,
			entitled:    []uint64{subsidy + feeSats},
		},
		{
			name:        "a fee paid with claimed coins carries no entitlement",
			inEntitled:  0,
			coinbase:    []int64{subsidy + feeSats},
			outEntitled: 0,
			entitled:    []uint64{subsidy},
		},
		{
			name:        "an input entitled to less than the fee passes on what it has",
			inEntitled:  10_000_000,
			coinbase:    []int64{subsidy + feeSats},
			outEntitled: 0,
			entitled:    []uint64{subsidy + 10_000_000},
		},
		{
			name:        "the fee comes out of the entitled part first",
			inEntitled:  50_000_000,
			coinbase:    []int64{subsidy + feeSats},
			outEntitled: 20_000_000,
			entitled:    []uint64{subsidy + feeSats},
		},
		{
			name:        "uneven outputs, fully entitled",
			inEntitled:  inSats,
			coinbase:    []int64{524_000_000, 131_000_000},
			outEntitled: inSats - feeSats,
			entitled:    []uint64{524_000_000, 131_000_000},
		},
		{
			// 625/655 of each output
			name:        "uneven outputs share the subsidy when the fee carries nothing",
			inEntitled:  0,
			coinbase:    []int64{524_000_000, 131_000_000},
			outEntitled: 0,
			entitled:    []uint64{500_000_000, 125_000_000},
		},
		{
			// A pool paying its miners directly in the coinbase.
			name:        "many equal outputs",
			inEntitled:  0,
			coinbase:    slices.Repeat([]int64{65_500_000}, 10),
			outEntitled: 0,
			entitled:    slices.Repeat([]uint64{62_500_000}, 10),
		},
		{
			name:        "zero-value output, such as the witness commitment",
			inEntitled:  inSats,
			coinbase:    []int64{subsidy + feeSats, 0},
			outEntitled: inSats - feeSats,
			entitled:    []uint64{subsidy + feeSats},
		},
		{
			name:        "coinbase pays less than the subsidy plus the fees",
			inEntitled:  inSats,
			coinbase:    []int64{300_000_000},
			outEntitled: inSats - feeSats,
			entitled:    []uint64{300_000_000},
		},
		{
			// Bitcoin rejects this block; the excess gets no entitlement.
			name:        "coinbase pays more than the subsidy plus the fees",
			inEntitled:  inSats,
			coinbase:    []int64{subsidy + feeSats + 1_000_000},
			outEntitled: inSats - feeSats,
			entitled:    []uint64{subsidy + feeSats},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := initFixture(t)
			c := newRegtestChain(t, f, 800000)
			require.Equal(t, int64(subsidy), blockchain.CalcBlockSubsidy(int32(c.height+1), c.params))
			setTestUtxo(t, f, c.params, inTxid, 0, inSats, tc.inEntitled)

			spend := spendTx([]wire.OutPoint{outpoint(t, inTxid, 0)}, p2pkhOut(t, inSats-feeSats))
			cb := c.coinbase(tc.coinbase...)
			c.mustSubmit(c.nextBlock(cb, spend))

			require.Equal(t, tc.outEntitled, getTestEntitlement(t, f, spend.TxHash().String(), 0))
			total := tc.outEntitled
			for n, want := range tc.entitled {
				require.Equal(t, want, getTestEntitlement(t, f, cb.TxHash().String(), uint32(n)), "coinbase output %d", n)
				total += want
			}
			require.LessOrEqual(t, total, tc.inEntitled+subsidy, "a fee creates no entitlement")
		})
	}
}

// The coinbase gets the fee entitlement of every transaction in the block.
func TestSetMsgReportBlock_CoinbaseGetsEveryFeeEntitlement(t *testing.T) {
	const (
		unclaimedTxid = "1111111111111111111111111111111111111111111111111111111111111111"
		claimedTxid   = "2222222222222222222222222222222222222222222222222222222222222222"
		partialTxid   = "3333333333333333333333333333333333333333333333333333333333333333"
		inSats        = 100_000_000
		feeSats       = 1_000_000
		subsidy       = 625_000_000
	)
	f := initFixture(t)
	c := newRegtestChain(t, f, 800000)
	setTestUtxo(t, f, c.params, unclaimedTxid, 0, inSats, inSats)
	setTestUtxo(t, f, c.params, claimedTxid, 0, inSats, 0)
	setTestUtxo(t, f, c.params, partialTxid, 0, inSats, 400_000)

	spends := make([]*wire.MsgTx, 0, 3)
	for _, txid := range []string{unclaimedTxid, claimedTxid, partialTxid} {
		spends = append(spends, spendTx([]wire.OutPoint{outpoint(t, txid, 0)}, p2pkhOut(t, inSats-feeSats)))
	}
	cb := c.coinbase(subsidy + 3*feeSats)
	c.mustSubmit(c.nextBlock(append([]*wire.MsgTx{cb}, spends...)...))

	// 1,000,000 from the unclaimed input, nothing from the claimed one, and
	// the partial input's whole 400,000
	require.Equal(t, uint64(subsidy+1_400_000), getTestEntitlement(t, f, cb.TxHash().String(), 0))
	require.Equal(t, uint64(inSats-feeSats), getTestEntitlement(t, f, spends[0].TxHash().String(), 0))
	require.Equal(t, uint64(0), getTestEntitlement(t, f, spends[1].TxHash().String(), 0))
	require.Equal(t, uint64(0), getTestEntitlement(t, f, spends[2].TxHash().String(), 0))
}

// A coinbase that pays more than the subsidy breaks Bitcoin's rules when the
// block has no fees. Its entitlement is capped at the subsidy anyway.
func TestSetMsgReportBlock_CoinbaseCappedAtSubsidy(t *testing.T) {
	f := initFixture(t)
	c := newRegtestChain(t, f, 800000)
	subsidy := blockchain.CalcBlockSubsidy(int32(c.height+1), c.params)
	require.Equal(t, int64(625_000_000), subsidy)

	cb := c.coinbase(subsidy + 1)
	c.mustSubmit(c.nextBlock(cb))
	require.Equal(t, uint64(subsidy), getTestEntitlement(t, f, cb.TxHash().String(), 0))
}

// Bitcoin caps a transaction's output total at 21 million BTC; a block that
// breaks the cap is rejected, so the output sums cannot overflow.
func TestSetMsgReportBlock_OutputTotalAboveMaxSatoshi(t *testing.T) {
	const inTxid = "1111111111111111111111111111111111111111111111111111111111111111"
	t.Run("coinbase", func(t *testing.T) {
		f := initFixture(t)
		c := newRegtestChain(t, f, 800000)
		err := c.submit(c.nextBlock(c.coinbase(btcutil.MaxSatoshi, 1)))
		require.ErrorContains(t, err, "output total exceeds")
		require.Equal(t, uint64(800000), getLastProcessed(t, f))
	})
	t.Run("transaction", func(t *testing.T) {
		f := initFixture(t)
		c := newRegtestChain(t, f, 800000)
		setTestUtxo(t, f, c.params, inTxid, 0, 100_000_000, 100_000_000)
		spend := spendTx([]wire.OutPoint{outpoint(t, inTxid, 0)}, p2pkhOut(t, btcutil.MaxSatoshi+1))
		err := c.submit(c.nextBlock(c.coinbase(), spend))
		require.ErrorContains(t, err, "output total exceeds")
		require.Equal(t, uint64(800000), getLastProcessed(t, f))
	})
}

// An input that is not in the store contributes nothing to the claimable or
// input totals. The outputs share the known claimable total pro rata, so they
// never get more than the known inputs had.
func TestSetMsgReportBlock_MissingInput(t *testing.T) {
	const (
		missingTxid = "1111111111111111111111111111111111111111111111111111111111111111"
		knownTxid   = "2222222222222222222222222222222222222222222222222222222222222222"
	)
	cases := []struct {
		name        string
		outputs     []int64
		entitlement []uint64
	}{
		// known input 100,000 < outputs 150,000: no fee can be computed, so the
		// full known 100,000 is split pro rata
		{"outputs above known inputs", []int64{90_000, 60_000}, []uint64{60_000, 40_000}},
		// known input 100,000 > outputs 80,000: the 20,000 fee comes off the
		// claimable total, and each output gets its full value
		{"outputs below known inputs", []int64{50_000, 30_000}, []uint64{50_000, 30_000}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(st *testing.T) {
			f := initFixture(st)
			c := newRegtestChain(st, f, 800000)
			setTestUtxo(st, f, c.params, knownTxid, 0, 100_000, 100_000)
			outs := make([]*wire.TxOut, len(tc.outputs))
			for i, sats := range tc.outputs {
				outs[i] = p2pkhOut(st, sats)
			}
			txA := spendTx([]wire.OutPoint{outpoint(st, missingTxid, 0), outpoint(st, knownTxid, 0)}, outs...)
			c.mustSubmit(c.nextBlock(c.coinbase(), txA))
			for i, want := range tc.entitlement {
				require.Equal(st, want, getTestEntitlement(st, f, txA.TxHash().String(), uint32(i)))
			}
		})
	}
}

// A UTXO record that cannot be read (here: bytes that do not decode) fails the
// block instead of being skipped as if the input did not exist.
func TestSetMsgReportBlock_UnreadableInputFailsBlock(t *testing.T) {
	const badTxid = "3333333333333333333333333333333333333333333333333333333333333333"
	f := initFixture(t)
	c := newRegtestChain(t, f, 800000)
	badKey := fmt.Sprintf("%s-0", badTxid)
	rawKey, err := collections.EncodeKeyWithPrefix(types.UTXOKeys.Bytes(), collections.StringKey, badKey)
	require.NoError(t, err)
	sdk.UnwrapSDKContext(f.ctx).KVStore(f.storeKey).Set(rawKey, []byte{0xff, 0xff, 0xff})
	_, err = f.keeper.Utxoes.Get(f.ctx, badKey)
	require.Error(t, err)
	require.NotErrorIs(t, err, collections.ErrNotFound)

	txA := spendTx([]wire.OutPoint{outpoint(t, badTxid, 0)}, p2pkhOut(t, 90_000))
	err = c.submit(c.nextBlock(c.coinbase(), txA))
	require.ErrorContains(t, err, "fail to get UTXO")

	require.Equal(t, uint64(800000), getLastProcessed(t, f), "the block must not be applied")
	_, err = f.keeper.Utxoes.Get(f.ctx, fmt.Sprintf("%s-0", txA.TxHash()))
	require.ErrorIs(t, err, collections.ErrNotFound)
}

// Outputs record their script, its class and (for address types) the address
// on the chain's network.
func TestSetMsgReportBlock_RecordsOutputScript(t *testing.T) {
	f := initFixture(t)
	c := newRegtestChain(t, f, 800000)
	coinbase := c.coinbase(5_000_000_000)
	c.mustSubmit(c.nextBlock(coinbase))

	utxo, err := f.keeper.Utxoes.Get(f.ctx, fmt.Sprintf("%s-0", coinbase.TxHash()))
	require.NoError(t, err)
	require.Equal(t, uint64(5_000_000_000), utxo.Amount)
	require.Equal(t, uint64(800001), utxo.BlockHeight)
	require.Equal(t, "pubkeyhash", utxo.ScriptPubKey.Type)
	require.Equal(t, testAddress(t, &chaincfg.RegressionNetParams), utxo.ScriptPubKey.Address)
}

// A memo claim settles with its own transaction, so spending the claimed output
// later in the same Bitcoin block changes nothing: the memo's address is paid
// and the spender inherits no entitlement, exactly as when the spend confirms
// in the next block.
//
// The owner claims to their qbtc address in the parent, then pays the claimed
// output to someone else, who sends it to themselves with their own claim memo.
func TestSetMsgReportBlock_MemoClaimSpentInItsBlock(t *testing.T) {
	const (
		inputTxid = "dbdd7837a8f7e113f6038b6cf659600538c53b7a742e2b9b1f22de3039e912ba"
		amount    = 100_000
		fee       = 1_000
		subsidy   = 625_000_000
	)
	payeeKey, _ := btcec.PrivKeyFromBytes(bytes.Repeat([]byte{0x99}, 32))
	payeePkHash := btcutil.Hash160(payeeKey.PubKey().SerializeCompressed())

	for _, sameBlock := range []bool{true, false} {
		t.Run(fmt.Sprintf("same block %v", sameBlock), func(st *testing.T) {
			f := initFixture(st)
			require.NoError(st, f.keeper.ConstOverrides.Set(f.ctx, constants.MemoClaimDisabled.String(), 0))
			credited := map[string]sdkmath.Int{}
			f.bankKeeper.EXPECT().MintCoins(gomock.Any(), gomock.Any(), gomock.Any()).Return(nil).AnyTimes()
			f.bankKeeper.EXPECT().SendCoinsFromModuleToAccount(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
				func(_ context.Context, _ string, recipient sdk.AccAddress, coins sdk.Coins) error {
					paid, ok := credited[recipient.String()]
					if !ok {
						paid = sdkmath.ZeroInt()
					}
					credited[recipient.String()] = paid.Add(coins.AmountOf(sdk.DefaultBondDenom))
					return nil
				}).AnyTimes()
			c := newRegtestChain(st, f, 800000)
			require.Equal(st, int64(subsidy), blockchain.CalcBlockSubsidy(int32(c.height+1), c.params))
			setTestUtxo(st, f, c.params, inputTxid, 0, amount, amount)
			ownerQbtcAddr, err := f.GetRandomQbtcAddress()
			require.NoError(st, err)
			payeeQbtcAddr, err := f.GetRandomQbtcAddress()
			require.NoError(st, err)

			parent := spendTx([]wire.OutPoint{outpoint(st, inputTxid, 0)}, p2pkhOut(st, amount-fee), claimMemoOut(st, ownerQbtcAddr))
			signInput(st, parent, 0, txscript.SigHashAll)
			payment := spendTx([]wire.OutPoint{outpoint(st, parent.TxHash().String(), 0)}, p2pkhOutTo(st, payeePkHash, amount-2*fee))
			signInput(st, payment, 0, txscript.SigHashAll)
			payeeClaim := spendTx([]wire.OutPoint{outpoint(st, payment.TxHash().String(), 0)},
				p2pkhOutTo(st, payeePkHash, amount-3*fee), claimMemoOut(st, payeeQbtcAddr))
			// the payee signs their own claim, so it is a memo claim that finds no entitlement
			payeeScript := p2pkhOutTo(st, payeePkHash, 0).PkScript
			sigScript, err := txscript.SignatureScript(payeeClaim, 0, payeeScript, txscript.SigHashAll, payeeKey, true)
			require.NoError(st, err)
			payeeClaim.TxIn[0].SignatureScript = sigScript
			requireValidSpends(st, payeeClaim, payeeScript, amount-2*fee)

			// Only the parent's fee is paid with unclaimed coins, so only it
			// moves entitlement to a coinbase.
			var coinbases []*wire.MsgTx
			var coinbaseEntitled []uint64
			if sameBlock {
				cb := c.coinbase(subsidy + 3*fee)
				c.mustSubmit(c.nextBlock(cb, parent, payment, payeeClaim))
				coinbases, coinbaseEntitled = []*wire.MsgTx{cb}, []uint64{subsidy + fee}
			} else {
				first := c.coinbase(subsidy + fee)
				c.mustSubmit(c.nextBlock(first, parent))
				second := c.coinbase(subsidy + 2*fee)
				c.mustSubmit(c.nextBlock(second, payment, payeeClaim))
				coinbases, coinbaseEntitled = []*wire.MsgTx{first, second}, []uint64{subsidy + fee, subsidy}
			}

			require.Equal(st, map[string]sdkmath.Int{ownerQbtcAddr: sdkmath.NewInt(amount - fee)}, credited)
			require.Equal(st, uint64(0), getTestEntitlement(st, f, payeeClaim.TxHash().String(), 0))
			for n, cb := range coinbases {
				require.Equal(st, coinbaseEntitled[n], getTestEntitlement(st, f, cb.TxHash().String(), 0), "coinbase %d", n)
			}
		})
	}
}

// A memo claim that cannot be paid leaves the entitlement on its output, and
// the block is still accepted. A later spend in the block carries it on.
func TestSetMsgReportBlock_FailedMemoClaimKeepsEntitlement(t *testing.T) {
	const (
		inputTxid = "dbdd7837a8f7e113f6038b6cf659600538c53b7a742e2b9b1f22de3039e912ba"
		amount    = 100_000
		fee       = 1_000
	)
	f := initFixture(t)
	require.NoError(t, f.keeper.ConstOverrides.Set(f.ctx, constants.MemoClaimDisabled.String(), 0))
	f.bankKeeper.EXPECT().MintCoins(gomock.Any(), gomock.Any(), gomock.Any()).Return(nil).AnyTimes()
	f.bankKeeper.EXPECT().SendCoinsFromModuleToAccount(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).
		Return(fmt.Errorf("the recipient cannot receive funds")).AnyTimes()
	c := newRegtestChain(t, f, 800000)
	setTestUtxo(t, f, c.params, inputTxid, 0, amount, amount)
	memoAddr, err := f.GetRandomQbtcAddress()
	require.NoError(t, err)

	claim := spendTx([]wire.OutPoint{outpoint(t, inputTxid, 0)}, p2pkhOut(t, amount-fee), claimMemoOut(t, memoAddr))
	signInput(t, claim, 0, txscript.SigHashAll)
	spend := spendTx([]wire.OutPoint{outpoint(t, claim.TxHash().String(), 0)}, p2pkhOut(t, amount-2*fee))
	c.mustSubmit(c.nextBlock(c.coinbase(), claim, spend))

	require.Equal(t, uint64(amount-2*fee), getTestEntitlement(t, f, spend.TxHash().String(), 0))
}
