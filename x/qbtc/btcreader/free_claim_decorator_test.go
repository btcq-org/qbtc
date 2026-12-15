package btcreader_test

import (
	"testing"
	"time"

	sdkmath "cosmossdk.io/math"

	"github.com/btcq-org/qbtc/x/qbtc/btcreader"
	"github.com/btcq-org/qbtc/x/qbtc/types"
	cryptotypes "github.com/cosmos/cosmos-sdk/crypto/types"
	sdk "github.com/cosmos/cosmos-sdk/types"
	sdkerrors "github.com/cosmos/cosmos-sdk/types/errors"
	txsigning "github.com/cosmos/cosmos-sdk/types/tx/signing"
	banktypes "github.com/cosmos/cosmos-sdk/x/bank/types"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

// fakeTx implements the minimum subset of sdk.Tx, authsigning.SigVerifiableTx,
// sdk.FeeTx, sdk.TxWithTimeoutHeight and sdk.TxWithUnordered exercised by
// FreeClaimDecorator.
type fakeTx struct {
	msgs             []sdk.Msg
	signers          [][]byte
	payer            []byte
	gas              uint64
	fee              sdk.Coins
	granter          []byte
	timeoutHeight    uint64
	timeoutTimestamp time.Time
	unordered        bool
}

func (t fakeTx) GetMsgs() []sdk.Msg                                { return t.msgs }
func (t fakeTx) GetMsgsV2() ([]proto.Message, error)               { return nil, nil }
func (t fakeTx) GetSigners() ([][]byte, error)                     { return t.signers, nil }
func (t fakeTx) GetPubKeys() ([]cryptotypes.PubKey, error)         { return nil, nil }
func (t fakeTx) GetSignaturesV2() ([]txsigning.SignatureV2, error) { return nil, nil }
func (t fakeTx) GetGas() uint64                                    { return t.gas }
func (t fakeTx) GetFee() sdk.Coins                                 { return t.fee }
func (t fakeTx) FeePayer() []byte                                  { return t.payer }
func (t fakeTx) FeeGranter() []byte                                { return t.granter }
func (t fakeTx) GetTimeoutHeight() uint64                          { return t.timeoutHeight }
func (t fakeTx) GetTimeoutTimeStamp() time.Time                    { return t.timeoutTimestamp }
func (t fakeTx) GetUnordered() bool                                { return t.unordered }

// freeClaim is a free claim of numUTXOs UTXOs that broadcaster signs and pays
// for, with no fee.
func freeClaim(broadcaster sdk.AccAddress, numUTXOs int) fakeTx {
	return fakeTx{
		msgs:    []sdk.Msg{&types.MsgClaimWithProof{Claimer: broadcaster.String(), Broadcaster: broadcaster.String(), Utxos: make([]types.UTXORef, numUTXOs)}},
		signers: [][]byte{broadcaster},
		payer:   broadcaster,
	}
}

// A free claim runs with a gas limit computed from its UTXO count, whatever it
// declares, in simulation too. The meter's limit is the gas the tx reports to
// CometBFT, so it must be finite.
func TestFreeClaimDecorator_GasLimit(t *testing.T) {
	claimer := sdk.AccAddress([]byte("gas-limit-claimer-addr-01"))
	decorator := btcreader.NewFreeClaimDecorator()
	limit := func(numUTXOs int, declared uint64, simulate bool) uint64 {
		t.Helper()
		tx := freeClaim(claimer, numUTXOs)
		tx.gas = declared
		var got uint64
		_, err := decorator.AnteHandle(sdk.Context{}, tx, simulate, func(ctx sdk.Context, _ sdk.Tx, _ bool) (sdk.Context, error) {
			got = ctx.GasMeter().Limit()
			return ctx, nil
		})
		require.NoError(t, err)
		return got
	}

	for _, declared := range []uint64{0, 200_000, 1 << 62} {
		for _, simulate := range []bool{false, true} {
			require.Equal(t, types.FreeClaimBaseGas, limit(1, declared, simulate))
			require.Equal(t, types.FreeClaimGasLimit(10), limit(10, declared, simulate))
			require.Equal(t, types.FreeClaimMaxGas, limit(types.MaxBatchClaimUTXOs, declared, simulate))
		}
	}
}

// A free claim padded past FreeClaimMaxTxBytes is rejected: the ante handler
// charges for every byte, out of the gas its message handler needs.
func TestFreeClaimDecorator_RejectsOversizedTx(t *testing.T) {
	claimer := sdk.AccAddress([]byte("oversized-claimer-addr-01"))
	decorator := btcreader.NewFreeClaimDecorator()
	tx := freeClaim(claimer, 1)
	next := func(ctx sdk.Context, _ sdk.Tx, _ bool) (sdk.Context, error) { return ctx, nil }

	ctx := sdk.Context{}.WithTxBytes(make([]byte, types.FreeClaimMaxTxBytes))
	_, err := decorator.AnteHandle(ctx, tx, false, next)
	require.NoError(t, err)

	ctx = sdk.Context{}.WithTxBytes(make([]byte, types.FreeClaimMaxTxBytes+1))
	_, err = decorator.AnteHandle(ctx, tx, false, next)
	require.ErrorIs(t, err, sdkerrors.ErrTxTooLarge)
}

func TestFreeClaimDecorator_RejectsMultiMsgClaimTx(t *testing.T) {
	claimerA := sdk.AccAddress([]byte("multi-claimer-addr-aaaaaaa"))
	claimerB := sdk.AccAddress([]byte("multi-claimer-addr-bbbbbbb"))

	decorator := btcreader.NewFreeClaimDecorator()

	tx := fakeTx{
		msgs: []sdk.Msg{
			&types.MsgClaimWithProof{Claimer: claimerA.String()},
			&types.MsgClaimWithProof{Claimer: claimerB.String()},
		},
		signers: [][]byte{claimerA, claimerB},
		payer:   claimerA,
	}

	nextCalled := false
	_, err := decorator.AnteHandle(sdk.Context{}, tx, false, func(ctx sdk.Context, _ sdk.Tx, _ bool) (sdk.Context, error) {
		nextCalled = true
		return ctx, nil
	})

	require.Error(t, err, "multi-msg claim tx must be rejected")
	require.False(t, nextCalled, "next decorator must not run when ante rejects")
}

// A free claim that can time out is rejected in every mode: one that times out
// at the height or time CheckTx runs at would pass CheckTx, fail in any later
// block, and hold its Bitcoin address's place in the mempool meanwhile.
func TestFreeClaimDecorator_RejectsTimeouts(t *testing.T) {
	claimer := sdk.AccAddress([]byte("timeout-claimer-addr-0001"))
	decorator := btcreader.NewFreeClaimDecorator()
	blockTime := time.Unix(1_800_000_000, 0).UTC()
	claimTx := func() fakeTx {
		return fakeTx{
			msgs:    []sdk.Msg{&types.MsgClaimWithProof{Claimer: claimer.String(), Broadcaster: claimer.String(), Utxos: make([]types.UTXORef, 1)}},
			signers: [][]byte{claimer},
			payer:   claimer,
		}
	}

	tests := []struct {
		name    string
		mutate  func(*fakeTx)
		wantErr string
	}{
		{name: "no timeout", mutate: func(*fakeTx) {}},
		{
			name:    "timeout height equal to the height CheckTx runs at",
			mutate:  func(tx *fakeTx) { tx.timeoutHeight = 10 },
			wantErr: "must not set a timeout height",
		},
		{
			name:    "timeout height far ahead",
			mutate:  func(tx *fakeTx) { tx.timeoutHeight = 1_000_000 },
			wantErr: "must not set a timeout height",
		},
		{
			name:    "timeout timestamp just after the block time",
			mutate:  func(tx *fakeTx) { tx.timeoutTimestamp = blockTime.Add(time.Second) },
			wantErr: "must not set a timeout timestamp",
		},
		{
			name:    "timeout timestamp at the Unix epoch",
			mutate:  func(tx *fakeTx) { tx.timeoutTimestamp = time.Unix(0, 0).UTC() },
			wantErr: "must not set a timeout timestamp",
		},
		{
			name:    "unordered",
			mutate:  func(tx *fakeTx) { tx.unordered = true },
			wantErr: "must not be unordered",
		},
		{
			name: "unordered with a timeout timestamp",
			mutate: func(tx *fakeTx) {
				tx.unordered = true
				tx.timeoutTimestamp = blockTime.Add(time.Minute)
			},
			wantErr: "must not set a timeout timestamp",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tx := claimTx()
			tc.mutate(&tx)
			for _, mode := range []struct {
				name string
				ctx  sdk.Context
			}{
				{"CheckTx", sdk.Context{}.WithIsCheckTx(true)},
				{"ReCheckTx", sdk.Context{}.WithIsReCheckTx(true)},
				{"block", sdk.Context{}},
			} {
				nextCalled := false
				ctx := mode.ctx.WithBlockHeight(10).WithBlockTime(blockTime)
				_, err := decorator.AnteHandle(ctx, tx, false, func(ctx sdk.Context, _ sdk.Tx, _ bool) (sdk.Context, error) {
					nextCalled = true
					return ctx, nil
				})
				if tc.wantErr == "" {
					require.NoError(t, err, mode.name)
					require.True(t, nextCalled, mode.name)
					continue
				}
				require.ErrorIs(t, err, sdkerrors.ErrInvalidRequest, mode.name)
				require.ErrorContains(t, err, tc.wantErr, mode.name)
				require.False(t, nextCalled, mode.name)
			}
		})
	}
}

// The timeout rule is a free claim's only: any other tx keeps its timeout.
func TestFreeClaimDecorator_NonClaimTxKeepsTimeout(t *testing.T) {
	sender := sdk.AccAddress([]byte("bank-sender-addr-1234567890"))
	tx := fakeTx{
		msgs: []sdk.Msg{&banktypes.MsgSend{
			FromAddress: sender.String(),
			ToAddress:   sender.String(),
			Amount:      sdk.NewCoins(sdk.NewInt64Coin("uqbtc", 1)),
		}},
		signers:          [][]byte{sender},
		payer:            sender,
		timeoutHeight:    10,
		timeoutTimestamp: time.Unix(1_800_000_000, 0).UTC(),
		unordered:        true,
	}
	nextCalled := false
	_, err := btcreader.NewFreeClaimDecorator().AnteHandle(sdk.Context{}, tx, false, func(ctx sdk.Context, _ sdk.Tx, _ bool) (sdk.Context, error) {
		nextCalled = true
		return ctx, nil
	})
	require.NoError(t, err)
	require.True(t, nextCalled)
}

func TestFreeClaimDecorator_SkipsNonClaimTx(t *testing.T) {
	sender := sdk.AccAddress([]byte("bank-sender-addr-1234567890"))

	decorator := btcreader.NewFreeClaimDecorator()

	tx := fakeTx{
		msgs: []sdk.Msg{&banktypes.MsgSend{
			FromAddress: sender.String(),
			ToAddress:   sender.String(),
			Amount:      sdk.NewCoins(sdk.NewInt64Coin("uqbtc", 1)),
		}},
		signers: [][]byte{sender},
		payer:   sender,
	}

	minGasPrices := sdk.NewDecCoins(sdk.NewDecCoinFromDec("qbtc", sdkmath.LegacyNewDecWithPrec(25, 4)))
	var got sdk.DecCoins
	_, err := decorator.AnteHandle(sdk.Context{}.WithMinGasPrices(minGasPrices), tx, false, func(ctx sdk.Context, _ sdk.Tx, _ bool) (sdk.Context, error) {
		got = ctx.MinGasPrices()
		return ctx, nil
	})
	require.NoError(t, err)
	require.Equal(t, minGasPrices, got, "a non-claim tx keeps the minimum gas price")
}

// A free claim must pay no fee, name no fee granter, and have its broadcaster
// as fee payer: each of these would spend the claim's gas limit in the ante
// handler, out of the gas its message handler needs.
func TestFreeClaimDecorator_FeeFields(t *testing.T) {
	broadcaster := sdk.AccAddress([]byte("fee-fields-broadcaster-01"))
	other := sdk.AccAddress([]byte("fee-fields-other-account-1"))
	decorator := btcreader.NewFreeClaimDecorator()
	run := func(tx fakeTx) (bool, error) {
		t.Helper()
		called := false
		_, err := decorator.AnteHandle(sdk.Context{}, tx, false, func(ctx sdk.Context, _ sdk.Tx, _ bool) (sdk.Context, error) {
			called = true
			return ctx, nil
		})
		return called, err
	}

	t.Run("no fee, no granter, the broadcaster pays", func(t *testing.T) {
		called, err := run(freeClaim(broadcaster, 1))
		require.NoError(t, err)
		require.True(t, called)
	})

	t.Run("a zero-amount fee coin counts as no fee", func(t *testing.T) {
		tx := freeClaim(broadcaster, 1)
		tx.fee = sdk.Coins{sdk.NewInt64Coin("qbtc", 0)}
		_, err := run(tx)
		require.NoError(t, err)
	})

	rejected := map[string]func(*fakeTx){
		"a fee":                         func(tx *fakeTx) { tx.fee = sdk.NewCoins(sdk.NewInt64Coin("qbtc", 1)) },
		"a fee granter":                 func(tx *fakeTx) { tx.granter = other },
		"a fee payer other than itself": func(tx *fakeTx) { tx.payer = other; tx.signers = append(tx.signers, other) },
		"an invalid broadcaster": func(tx *fakeTx) {
			tx.msgs[0].(*types.MsgClaimWithProof).Broadcaster = "not-an-address"
		},
	}
	for name, edit := range rejected {
		t.Run("rejects "+name, func(t *testing.T) {
			tx := freeClaim(broadcaster, 1)
			edit(&tx)
			called, err := run(tx)
			require.Error(t, err)
			require.False(t, called)
		})
	}
}
