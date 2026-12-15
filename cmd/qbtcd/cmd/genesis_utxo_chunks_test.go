package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	cmttypes "github.com/cometbft/cometbft/types"
	"github.com/cosmos/cosmos-sdk/client"
	moduletestutil "github.com/cosmos/cosmos-sdk/types/module/testutil"
	genutiltypes "github.com/cosmos/cosmos-sdk/x/genutil/types"
	protoio "github.com/cosmos/gogoproto/io"
	"github.com/stretchr/testify/require"

	"github.com/btcq-org/qbtc/x/qbtc/module"
	"github.com/btcq-org/qbtc/x/qbtc/types"
)

func TestSetUtxoChunkHashesCmd(t *testing.T) {
	home := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(home, "config"), 0o755))

	var utxoFile bytes.Buffer
	w := protoio.NewDelimitedWriter(&utxoFile)
	for _, txid := range []string{strings.Repeat("aa", 32), strings.Repeat("bb", 32), strings.Repeat("cc", 32)} {
		require.NoError(t, w.WriteMsg(&types.UTXO{Txid: txid, Amount: 10, EntitledAmount: 10}))
	}
	binPath := filepath.Join(home, "config", "genesis.bin")
	require.NoError(t, os.WriteFile(binPath, utxoFile.Bytes(), 0o644))
	want, err := types.UtxoChunkHashes(bytes.NewReader(utxoFile.Bytes()))
	require.NoError(t, err)

	encCfg := moduletestutil.MakeTestEncodingConfig(module.AppModule{})
	appState, err := json.Marshal(map[string]json.RawMessage{
		types.ModuleName: encCfg.Codec.MustMarshalJSON(&types.GenesisState{BtcInitialHeight: 7}),
		"bank":           json.RawMessage(`{}`),
	})
	require.NoError(t, err)
	appGenesis := genutiltypes.NewAppGenesisWithVersion("qbtc-test-1", appState)
	appGenesis.Consensus = &genutiltypes.ConsensusGenesis{Params: cmttypes.DefaultConsensusParams()}
	genFile := filepath.Join(home, "config", "genesis.json")
	require.NoError(t, appGenesis.SaveAs(genFile))

	cmd := NewSetUtxoChunkHashesCmd(home)
	clientCtx := client.Context{}.WithCodec(encCfg.Codec).WithHomeDir(home)
	ctx := context.WithValue(context.Background(), client.ClientContextKey, &clientCtx)
	cmd.SetContext(ctx)
	cmd.SetArgs(nil)
	cmd.SetOut(&bytes.Buffer{})
	require.NoError(t, cmd.Execute())

	written, err := genutiltypes.AppGenesisFromFile(genFile)
	require.NoError(t, err)
	var state map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(written.AppState, &state))
	var qbtcGenesis types.GenesisState
	require.NoError(t, encCfg.Codec.UnmarshalJSON(state[types.ModuleName], &qbtcGenesis))
	require.Equal(t, want, qbtcGenesis.UtxoChunkHashes)
	require.Equal(t, uint64(7), qbtcGenesis.BtcInitialHeight, "the rest of the qbtc genesis is kept")
	require.JSONEq(t, `{}`, string(state["bank"]), "other modules are kept")
}

// An exported state lists its UTXOs inline. The command refuses to give it
// the original snapshot's hashes and leaves genesis.json as it was: the
// snapshot loaded over the export would bring back claimed and spent UTXOs.
func TestSetUtxoChunkHashesCmd_RefusesExportedGenesis(t *testing.T) {
	home := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(home, "config"), 0o755))

	var utxoFile bytes.Buffer
	w := protoio.NewDelimitedWriter(&utxoFile)
	require.NoError(t, w.WriteMsg(&types.UTXO{Txid: "aa", Amount: 10, EntitledAmount: 10}))
	require.NoError(t, os.WriteFile(filepath.Join(home, "config", "genesis.bin"), utxoFile.Bytes(), 0o644))

	encCfg := moduletestutil.MakeTestEncodingConfig(module.AppModule{})
	exported := types.GenesisState{
		BtcInitialHeight: 7,
		// the snapshot's UTXO after its claim
		Utxos: []*types.UTXO{{Txid: "aa", Amount: 10, EntitledAmount: 0}},
	}
	appState, err := json.Marshal(map[string]json.RawMessage{
		types.ModuleName: encCfg.Codec.MustMarshalJSON(&exported),
	})
	require.NoError(t, err)
	appGenesis := genutiltypes.NewAppGenesisWithVersion("qbtc-test-1", appState)
	appGenesis.Consensus = &genutiltypes.ConsensusGenesis{Params: cmttypes.DefaultConsensusParams()}
	genFile := filepath.Join(home, "config", "genesis.json")
	require.NoError(t, appGenesis.SaveAs(genFile))
	before, err := os.ReadFile(genFile)
	require.NoError(t, err)

	cmd := NewSetUtxoChunkHashesCmd(home)
	clientCtx := client.Context{}.WithCodec(encCfg.Codec).WithHomeDir(home)
	cmd.SetContext(context.WithValue(context.Background(), client.ClientContextKey, &clientCtx))
	cmd.SetArgs(nil)
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetErr(&bytes.Buffer{})
	cmd.SilenceUsage = true
	err = cmd.Execute()
	require.ErrorContains(t, err, "already has 1 UTXOs inline")
	require.ErrorContains(t, err, "exported state")

	after, err := os.ReadFile(genFile)
	require.NoError(t, err)
	require.Equal(t, before, after, "genesis.json is not rewritten")

	// The refusal does not depend on the snapshot file, which is not read.
	require.NoError(t, os.Remove(filepath.Join(home, "config", "genesis.bin")))
	err = cmd.Execute()
	require.ErrorContains(t, err, "already has 1 UTXOs inline")
}
