package cmd

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"

	"github.com/cosmos/cosmos-sdk/client"
	"github.com/cosmos/cosmos-sdk/client/flags"
	addresscodec "github.com/cosmos/cosmos-sdk/codec/address"
	"github.com/cosmos/cosmos-sdk/crypto"
	"github.com/cosmos/cosmos-sdk/crypto/keyring"
	"github.com/cosmos/cosmos-sdk/crypto/keys/mldsa65"
	"github.com/cosmos/cosmos-sdk/crypto/keys/multisig"
	"github.com/cosmos/cosmos-sdk/crypto/keys/secp256k1"
	cryptotypes "github.com/cosmos/cosmos-sdk/crypto/types"
	sdk "github.com/cosmos/cosmos-sdk/types"
	moduletestutil "github.com/cosmos/cosmos-sdk/types/module/testutil"
	genutilcli "github.com/cosmos/cosmos-sdk/x/genutil/client/cli"

	"github.com/btcq-org/qbtc/common"
)

// cliKeyring is a node home with a test keyring, and runs commands against it
// the way the root command does.
type cliKeyring struct {
	t         *testing.T
	home      string
	clientCtx client.Context
}

func newCLIKeyring(t *testing.T) cliKeyring {
	t.Helper()
	home := t.TempDir()
	encCfg := moduletestutil.MakeTestEncodingConfig()
	kr, err := keyring.New(sdk.KeyringServiceName(), keyring.BackendTest, home, nil, encCfg.Codec, mlDsa65OnlyKeyring)
	require.NoError(t, err)
	clientCtx := client.Context{}.
		WithCodec(encCfg.Codec).
		WithHomeDir(home).
		WithKeyringDir(home).
		WithKeyring(kr).
		WithKeyringOptions(mlDsa65OnlyKeyring)
	return cliKeyring{t: t, home: home, clientCtx: clientCtx}
}

func (k cliKeyring) run(cmd *cobra.Command, stdin string, args ...string) (string, error) {
	k.t.Helper()
	clientCtx := k.clientCtx.WithInput(strings.NewReader(stdin))
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetIn(strings.NewReader(stdin))
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true
	cmd.SetArgs(args)
	err := cmd.ExecuteContext(context.WithValue(context.Background(), client.ClientContextKey, &clientCtx))
	return out.String(), err
}

func (k cliKeyring) keys(stdin string, args ...string) (string, error) {
	k.t.Helper()
	return k.run(keysCommands(), stdin, append(args, "--"+flags.FlagKeyringBackend, keyring.BackendTest, "--"+flags.FlagKeyringDir, k.home)...)
}

func (k cliKeyring) hasKey(name string) bool {
	_, err := k.clientCtx.Keyring.Key(name)
	return err == nil
}

func (k cliKeyring) pubKeyJSON(pk cryptotypes.PubKey) string {
	k.t.Helper()
	bz, err := k.clientCtx.Codec.MarshalInterfaceJSON(pk)
	require.NoError(k.t, err)
	return string(bz)
}

func newMlDsa65PrivKey(t *testing.T) *mldsa65.PrivKey {
	t.Helper()
	priv, err := mldsa65.GenPrivKey()
	require.NoError(t, err)
	return &priv
}

// The chain accepts transactions from single ML-DSA-65 keys only, so the CLI
// must not hand out an address for any other key: coins sent there are lost.
func TestKeysCommands_RefuseKeysTheChainRejects(t *testing.T) {
	k := newCLIKeyring(t)
	for _, name := range []string{"member1", "member2"} {
		_, err := k.keys("", "add", name)
		require.NoError(t, err)
		require.True(t, k.hasKey(name))
	}

	t.Run("keys add --multisig", func(t *testing.T) {
		_, err := k.keys("", "add", "vault", "--multisig", "member1,member2", "--multisig-threshold", "2")
		require.ErrorIs(t, err, errMultisigNotSupported)
		require.False(t, k.hasKey("vault"))
	})

	t.Run("keys add --pubkey", func(t *testing.T) {
		_, err := k.keys("", "add", "offline", "--pubkey", k.pubKeyJSON(secp256k1.GenPrivKey().PubKey()))
		require.ErrorContains(t, err, "only ml_dsa_65 account keys are accepted, got *secp256k1.PubKey")
		require.False(t, k.hasKey("offline"))

		members := []cryptotypes.PubKey{newMlDsa65PrivKey(t).PubKey(), newMlDsa65PrivKey(t).PubKey()}
		_, err = k.keys("", "add", "offline", "--pubkey", k.pubKeyJSON(multisig.NewLegacyAminoPubKey(2, members)))
		require.ErrorContains(t, err, "only ml_dsa_65 account keys are accepted, got *multisig.LegacyAminoPubKey")
		require.False(t, k.hasKey("offline"))

		_, err = k.keys("", "add", "watch", "--pubkey", k.pubKeyJSON(newMlDsa65PrivKey(t).PubKey()))
		require.NoError(t, err)
		require.True(t, k.hasKey("watch"))
	})

	t.Run("keys show with several keys", func(t *testing.T) {
		out, err := k.keys("", "show", "member1", "member2", "--multisig-threshold", "2")
		require.ErrorIs(t, err, errMultisigNotSupported)
		require.NotContains(t, out, common.AccountAddressPrefix+"1")

		out, err = k.keys("", "show", "member1", "--address")
		require.NoError(t, err)
		require.Contains(t, out, common.AccountAddressPrefix+"1")
	})

	t.Run("keys import", func(t *testing.T) {
		const passphrase = "passphrase"
		armored := func(priv cryptotypes.PrivKey) string {
			path := filepath.Join(t.TempDir(), "key.armor")
			require.NoError(t, os.WriteFile(path, []byte(crypto.EncryptArmorPrivKey(priv, passphrase, priv.Type())), 0o600))
			return path
		}

		_, err := k.keys(passphrase+"\n", "import", "legacy", armored(secp256k1.GenPrivKey()))
		require.ErrorContains(t, err, "key legacy was not imported")
		require.ErrorContains(t, err, "only ml_dsa_65 account keys are accepted")
		require.False(t, k.hasKey("legacy"))

		_, err = k.keys(passphrase+"\n", "import", "imported", armored(newMlDsa65PrivKey(t)))
		require.NoError(t, err)
		require.True(t, k.hasKey("imported"))

		_, err = k.keys("wrong passphrase\n", "import", "wrongpass", armored(newMlDsa65PrivKey(t)))
		require.ErrorContains(t, err, "failed to decrypt private key")
		require.False(t, k.hasKey("wrongpass"))

		_, err = k.keys(passphrase+"\n", "import", "imported", armored(newMlDsa65PrivKey(t)))
		require.ErrorContains(t, err, "imported")
		require.ErrorIs(t, err, keyring.ErrOverwriteKey)

		// The check and the import use one keyring: with the memory backend
		// each lookup of the client context builds a new, empty one.
		memory := keysCommands()
		_, err = k.run(memory, passphrase+"\n", "import", "inmemory", armored(newMlDsa65PrivKey(t)),
			"--"+flags.FlagKeyringBackend, keyring.BackendMemory)
		require.NoError(t, err)
		_, err = k.run(keysCommands(), passphrase+"\n", "import", "inmemory", armored(secp256k1.GenPrivKey()),
			"--"+flags.FlagKeyringBackend, keyring.BackendMemory)
		require.ErrorContains(t, err, "only ml_dsa_65 account keys are accepted")
	})

	t.Run("no migrate command, no multisig in the help", func(t *testing.T) {
		for _, sub := range keysCommands().Commands() {
			require.NotEqual(t, "migrate", sub.Name())
			if sub.Name() == "add" || sub.Name() == "show" {
				require.NotContains(t, sub.Long+sub.Flags().FlagUsages(), "multisig", sub.Name())
			}
		}
	})
}

func TestTxCommand_NoMultisigSigning(t *testing.T) {
	var names []string
	for _, sub := range txCommand().Commands() {
		names = append(names, sub.Name())
		if sub.Name() == "sign" || sub.Name() == "sign-batch" {
			require.NotContains(t, sub.Long+sub.Flags().FlagUsages(), "multisig", sub.Name())
		}
	}
	require.Contains(t, names, "sign")
	require.Contains(t, names, "sign-batch")
	require.NotContains(t, names, "multi-sign")
	require.NotContains(t, names, "multisign-batch")

	k := newCLIKeyring(t)
	txFile := filepath.Join(t.TempDir(), "tx.json")
	require.NoError(t, os.WriteFile(txFile, []byte("{}"), 0o600))
	for _, sub := range []string{"sign", "sign-batch"} {
		_, err := k.run(txCommand(), "", sub, txFile, "--multisig", "vault", "--from", "member1")
		require.ErrorIs(t, err, errMultisigNotSupported, sub)
	}
}

// `genesis add-genesis-account <key name>` refuses a key the chain rejects: a
// genesis allocation to its address could never be spent.
func TestAddGenesisAccount_RefusesKeysTheChainRejects(t *testing.T) {
	k := newCLIKeyring(t)
	_, err := k.clientCtx.Keyring.SaveOfflineKey("legacy", secp256k1.GenPrivKey().PubKey())
	require.NoError(t, err)
	members := []cryptotypes.PubKey{newMlDsa65PrivKey(t).PubKey(), newMlDsa65PrivKey(t).PubKey()}
	_, err = k.clientCtx.Keyring.SaveMultisig("vault", multisig.NewLegacyAminoPubKey(2, members))
	require.NoError(t, err)
	_, err = k.clientCtx.Keyring.SaveOfflineKey("holder", newMlDsa65PrivKey(t).PubKey())
	require.NoError(t, err)

	addressCodec := addresscodec.NewBech32Codec(common.AccountAddressPrefix)
	// add-genesis-account with the SDK's own work replaced: it needs a node's
	// server context and genesis file, and the check runs before it.
	addAccount := func(arg string) (ran bool, err error) {
		account := genutilcli.AddGenesisAccountCmd(k.home, addressCodec)
		account.RunE = func(*cobra.Command, []string) error {
			ran = true
			return nil
		}
		cmd := &cobra.Command{Use: "genesis"}
		cmd.AddCommand(account)
		requireMlDsa65GenesisAccounts(cmd, addressCodec)
		_, err = k.run(cmd, "", "add-genesis-account", arg, "1000qbtc")
		return ran, err
	}

	for _, name := range []string{"legacy", "vault"} {
		ran, err := addAccount(name)
		require.ErrorContains(t, err, "key "+name+": only ml_dsa_65 account keys are accepted")
		require.False(t, ran)
	}
	ran, err := addAccount("nobody")
	require.ErrorContains(t, err, "failed to get address from Keyring")
	require.False(t, ran)

	// An ML-DSA-65 key passes, and so does an address: the command cannot
	// know the key behind it.
	address, err := addressCodec.BytesToString(newMlDsa65PrivKey(t).PubKey().Address())
	require.NoError(t, err)
	for _, arg := range []string{"holder", address} {
		ran, err := addAccount(arg)
		require.NoError(t, err, arg)
		require.True(t, ran, arg)
	}
}
