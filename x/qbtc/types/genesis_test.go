package types_test

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/btcq-org/qbtc/common"
	"github.com/btcq-org/qbtc/x/qbtc/types"
	sdk "github.com/cosmos/cosmos-sdk/types"

	"github.com/stretchr/testify/require"
)

func TestGenesisState_Validate(t *testing.T) {
	// verifying key set up from the Hermez Powers of Tau with the claim circuit's
	// number of public inputs; see x/qbtc/zk/vk_origin_test.go
	hermezVK, err := os.ReadFile("../zk/testdata/hermez08_64public.vk")
	require.NoError(t, err)

	tests := []struct {
		desc     string
		genState *types.GenesisState
		valid    bool
		errMsg   string
	}{
		{
			desc:     "default is valid",
			genState: types.DefaultGenesis(),
			valid:    true,
		},
		{
			desc:     "valid genesis state",
			genState: &types.GenesisState{},
			valid:    true,
		},
		{
			desc: "invalid VK - too small",
			genState: &types.GenesisState{
				ZkVerifyingKey: make([]byte, types.MinVerifyingKeySize-1),
			},
			valid:  false,
			errMsg: "verifying key too small",
		},
		{
			desc: "invalid VK - malformed",
			genState: &types.GenesisState{
				ZkVerifyingKey: make([]byte, types.MinVerifyingKeySize+100), // valid size but garbage data
			},
			valid:  false,
			errMsg: "failed to deserialize verifying key",
		},
		{
			desc: "valid VK from the Hermez Powers of Tau",
			genState: &types.GenesisState{
				ZkVerifyingKey: hermezVK,
			},
			valid: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.desc, func(t *testing.T) {
			err := tc.genState.Validate()
			if tc.valid {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
				if tc.errMsg != "" {
					require.Contains(t, err.Error(), tc.errMsg)
				}
			}
		})
	}
}

func TestGenesisState_ValidateUtxos(t *testing.T) {
	txid := strings.Repeat("ab", 32)
	utxo := func(txid string, vout uint32) *types.UTXO {
		return &types.UTXO{Txid: txid, Vout: vout, Amount: 1, EntitledAmount: 1}
	}
	valid := types.GenesisState{Utxos: []*types.UTXO{utxo(txid, 0), utxo(txid, 1)}}
	require.NoError(t, valid.Validate())

	for name, gs := range map[string]types.GenesisState{
		"uppercase txid":            {Utxos: []*types.UTXO{utxo(strings.ToUpper(txid), 0)}},
		"short txid":                {Utxos: []*types.UTXO{utxo("ab", 0)}},
		"two spellings of one txid": {Utxos: []*types.UTXO{utxo(txid, 0), utxo(strings.ToUpper(txid), 0)}},
		"the same outpoint twice":   {Utxos: []*types.UTXO{utxo(txid, 0), utxo(txid, 0)}},
		"empty entry":               {Utxos: []*types.UTXO{nil}},
	} {
		require.Error(t, gs.Validate(), name)
	}
}

func TestGenesisState_ValidateReferralStats(t *testing.T) {
	sdk.GetConfig().SetBech32PrefixForAccount(common.AccountAddressPrefix, common.AccountAddressPrefix+sdk.PrefixPublic)
	addr := sdk.AccAddress(make([]byte, 20)).String()

	valid := types.GenesisState{ReferralStats: []types.ReferralStats{{Address: addr, ReferredClaims: 1, ReferredAmount: 10}}}
	require.NoError(t, valid.Validate())

	bad := types.GenesisState{ReferralStats: []types.ReferralStats{{Address: "nope"}}}
	require.ErrorContains(t, bad.Validate(), "invalid address")

	dup := types.GenesisState{ReferralStats: []types.ReferralStats{{Address: addr}, {Address: addr}}}
	require.ErrorContains(t, dup.Validate(), "duplicate address")
}

func TestGenesisState_ValidateUtxoChunkHashes(t *testing.T) {
	hash := bytes.Repeat([]byte{0xab}, 32)
	valid := types.GenesisState{UtxoChunkHashes: [][]byte{hash, hash}}
	require.NoError(t, valid.Validate())
	short := types.GenesisState{UtxoChunkHashes: [][]byte{hash, hash[:31]}}
	require.ErrorContains(t, short.Validate(), "utxo_chunk_hashes[1] is 31 bytes")
}

// A genesis takes its UTXOs inline or from a snapshot. Both together is an
// exported state given the snapshot its chain started from.
func TestGenesisState_ValidateUtxoSource(t *testing.T) {
	hash := bytes.Repeat([]byte{0xab}, 32)
	utxo := &types.UTXO{Txid: strings.Repeat("ab", 32), Amount: 10}

	inline := types.GenesisState{Utxos: []*types.UTXO{utxo}}
	require.NoError(t, inline.Validate())
	snapshot := types.GenesisState{UtxoChunkHashes: [][]byte{hash}}
	require.NoError(t, snapshot.Validate())
	require.NoError(t, types.GenesisState{}.Validate())

	both := types.GenesisState{Utxos: []*types.UTXO{utxo}, UtxoChunkHashes: [][]byte{hash}}
	require.ErrorContains(t, both.Validate(), "1 inline utxos and 1 utxo_chunk_hashes")
	require.ErrorContains(t, both.ValidateUtxoSource(), "exported state")
}

func TestGenesisState_ValidateStringParams(t *testing.T) {
	addr := sdk.AccAddress(bytes.Repeat([]byte{0x01}, 20)).String()
	tests := []struct {
		desc   string
		params []types.StringParam
		errMsg string
	}{
		{
			desc: "fund addresses, one left unset",
			params: []types.StringParam{
				{Key: types.DevFundAddressKey, Value: addr},
				{Key: types.MarketingFundAddressKey, Value: ""},
			},
		},
		{
			desc:   "unknown string param",
			params: []types.StringParam{{Key: "Other", Value: addr}},
			errMsg: "unknown string param",
		},
		{
			desc: "string param set twice",
			params: []types.StringParam{
				{Key: types.DevFundAddressKey, Value: addr},
				{Key: types.DevFundAddressKey, Value: addr},
			},
			errMsg: "set twice",
		},
		{
			desc:   "invalid fund address",
			params: []types.StringParam{{Key: types.DevFundAddressKey, Value: "nope"}},
			errMsg: "invalid address",
		},
	}
	for _, tc := range tests {
		t.Run(tc.desc, func(t *testing.T) {
			err := types.GenesisState{StringParams: tc.params}.Validate()
			if tc.errMsg == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tc.errMsg)
		})
	}
}
