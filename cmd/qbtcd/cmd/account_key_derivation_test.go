package cmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/cosmos/cosmos-sdk/client/flags"
	"github.com/cosmos/cosmos-sdk/client/keys"
	"github.com/cosmos/cosmos-sdk/crypto/hd"
	"github.com/cosmos/cosmos-sdk/crypto/keyring"
	"github.com/cosmos/cosmos-sdk/crypto/keys/mldsa65"
	sdk "github.com/cosmos/cosmos-sdk/types"

	"github.com/btcq-org/qbtc/crypto/pqhd"
)

var (
	words12 = strings.Repeat("abandon ", 11) + "about"
	words24 = strings.Repeat("abandon ", 23) + "art"
)

const (
	bip44Path = "m/44'/118'/0'/0/0"
	pqhdPath  = "m/83696968'/505153'/118'/201'/0'/0'"

	// the address qbtcd gave words12 before PQHD was added
	legacyWords12Address = "qbtc1lvscj0p3939wz8es7z3n9n566ugpcan7e8hptt"
)

func (k cliKeyring) address(name string) sdk.AccAddress {
	k.t.Helper()
	record, err := k.clientCtx.Keyring.Key(name)
	require.NoError(k.t, err)
	addr, err := record.GetAddress()
	require.NoError(k.t, err)
	return addr
}

func addressOfSeed(t *testing.T, seed []byte, err error) sdk.AccAddress {
	t.Helper()
	require.NoError(t, err)
	priv, err := mldsa65.GenPrivKeyFromSeed(seed)
	require.NoError(t, err)
	return sdk.AccAddress(priv.PubKey().Address())
}

func pqhdAddress(t *testing.T, mnemonic, passphrase, path string) sdk.AccAddress {
	t.Helper()
	seed, err := pqhd.DeriveSeed(mnemonic, passphrase, path)
	return addressOfSeed(t, seed, err)
}

// legacyAddress is the address qbtcd gave a mnemonic before PQHD was added.
func legacyAddress(t *testing.T, mnemonic, passphrase, path string) sdk.AccAddress {
	t.Helper()
	seed, err := hd.MlDsa65.Derive()(mnemonic, passphrase, path)
	return addressOfSeed(t, seed, err)
}

func TestKeysAdd_NewKeyIsPQHD(t *testing.T) {
	k := newCLIKeyring(t)
	k.clientCtx = k.clientCtx.WithOutputFormat(flags.OutputFormatJSON)
	for name, tc := range map[string]struct {
		args []string
		path string
	}{
		"default":           {nil, pqhdPath},
		"explicit":          {[]string{"--pqhd"}, pqhdPath},
		"account and index": {[]string{"--account", "3", "--index", "4"}, "m/83696968'/505153'/118'/201'/3'/4'"},
		"path":              {[]string{"--hd-path", "m/83696968'/505153'/118'/201'/5'/6'"}, "m/83696968'/505153'/118'/201'/5'/6'"},
	} {
		t.Run(name, func(t *testing.T) {
			out, err := k.keys("", append([]string{"add", name}, tc.args...)...)
			require.NoError(t, err)
			// the output is the key's JSON and nothing else, as scripts expect
			var created keys.KeyOutput
			require.NoError(t, json.Unmarshal([]byte(out), &created), out)
			require.Len(t, strings.Fields(created.Mnemonic), pqhd.MnemonicWords)
			require.Equal(t, pqhdAddress(t, created.Mnemonic, "", tc.path), k.address(name))
			require.NotEqual(t, legacyAddress(t, created.Mnemonic, "", bip44Path), k.address(name))

			_, err = k.keys("y\n", "delete", name, "--yes")
			require.NoError(t, err)
			_, err = k.keys(created.Mnemonic+"\n", append([]string{"add", name, "--recover", "--pqhd"}, tc.args...)...)
			require.NoError(t, err)
			require.Equal(t, pqhdAddress(t, created.Mnemonic, "", tc.path), k.address(name))
		})
	}
}

func TestKeysAdd_NewKeyIsNeverLegacy(t *testing.T) {
	k := newCLIKeyring(t)
	for _, args := range [][]string{
		{"--legacy-bip44"},
		{"--hd-path", bip44Path},
		{"--interactive", "--legacy-bip44"},
	} {
		_, err := k.keys("", append([]string{"add", "new"}, args...)...)
		require.ErrorIs(t, err, errLegacyNewKey, args)
		require.False(t, k.hasKey("new"))
	}
}

// Every account made before PQHD was added must stay recoverable at the same
// address.
func TestKeysAdd_RecoverLegacyKey(t *testing.T) {
	source := filepath.Join(t.TempDir(), "mnemonic.txt")
	require.NoError(t, os.WriteFile(source, []byte(words24), 0o600))

	for name, tc := range map[string]struct {
		stdin string
		args  []string
		want  sdk.AccAddress
	}{
		"12 words":          {words12 + "\n", []string{"--legacy-bip44"}, sdk.MustAccAddressFromBech32(legacyWords12Address)},
		"24 words":          {words24 + "\n", []string{"--legacy-bip44"}, legacyAddress(t, words24, "", bip44Path)},
		"path only":         {words24 + "\n", []string{"--hd-path", bip44Path}, legacyAddress(t, words24, "", bip44Path)},
		"custom path":       {words24 + "\n", []string{"--legacy-bip44", "--hd-path", "m/44'/118'/1'/0/2"}, legacyAddress(t, words24, "", "m/44'/118'/1'/0/2")},
		"account and index": {words24 + "\n", []string{"--legacy-bip44", "--account", "1", "--index", "2"}, legacyAddress(t, words24, "", "m/44'/118'/1'/0/2")},
		"source":            {"", []string{"--legacy-bip44", "--source", source}, legacyAddress(t, words24, "", bip44Path)},
		"passphrase":        {words24 + "\npass\npass\n", []string{"--legacy-bip44", "-i"}, legacyAddress(t, words24, "pass", bip44Path)},
	} {
		t.Run(name, func(t *testing.T) {
			k := newCLIKeyring(t)
			out, err := k.keys(tc.stdin, append([]string{"add", "old", "--recover"}, tc.args...)...)
			require.NoError(t, err)
			require.Contains(t, out, "not quantum-safe")
			require.Equal(t, tc.want, k.address("old"))
		})
	}
}

func TestKeysAdd_RecoverPQHDKey(t *testing.T) {
	k := newCLIKeyring(t)
	_, err := k.keys(words24+"\npass\npass\n", "add", "key", "--recover", "--pqhd", "-i")
	require.NoError(t, err)
	require.Equal(t, pqhdAddress(t, words24, "pass", pqhdPath), k.address("key"))

	_, err = k.keys(words12+"\n", "add", "short", "--recover", "--pqhd")
	require.ErrorContains(t, err, "needs a 24-word mnemonic")
	require.False(t, k.hasKey("short"))
}

// The two derivations give different addresses and nothing in a mnemonic says
// which one a key used, so --recover does not guess.
func TestKeysAdd_RecoverNeedsDerivation(t *testing.T) {
	k := newCLIKeyring(t)
	for name, args := range map[string][]string{
		"not chosen":             nil,
		"both":                   {"--pqhd", "--legacy-bip44"},
		"pqhd, legacy path":      {"--pqhd", "--hd-path", bip44Path},
		"legacy, pqhd path":      {"--legacy-bip44", "--hd-path", pqhdPath},
		"incomplete pqhd path":   {"--hd-path", "m/83696968'/505153'/118'"},
		"pqhd path without m/":   {"--hd-path", strings.TrimPrefix(pqhdPath, "m/")},
		"index out of range":     {"--pqhd", "--index", "2147483648"},
		"other pqhd algorithm":   {"--hd-path", "m/83696968'/505153'/118'/202'/0'/0'"},
		"not chosen, dry run":    {"--dry-run"},
		"not chosen, passphrase": {"-i"},
	} {
		_, err := k.keys(words24+"\n", append([]string{"add", "key", "--recover"}, args...)...)
		require.Error(t, err, name)
		require.False(t, k.hasKey("key"), name)
	}
	_, err := k.keys(words24+"\n", "add", "key", "--recover")
	require.ErrorIs(t, err, errDerivationNotChosen)
}

// A refused command must leave the key it would have replaced in place.
func TestKeysAdd_RefusalKeepsExistingKey(t *testing.T) {
	k := newCLIKeyring(t)
	_, err := k.keys("", "add", "validator")
	require.NoError(t, err)
	want := k.address("validator")
	for _, args := range [][]string{{"--recover"}, {"--legacy-bip44"}, {"--hd-path", "m/83696968'/0'"}} {
		_, err := k.keys("y\n"+words24+"\n", append([]string{"add", "validator"}, args...)...)
		require.Error(t, err, args)
		require.Equal(t, want, k.address("validator"))
	}
}

// The advice errDerivationNotChosen gives.
func TestKeysAdd_DryRunShowsBothAddresses(t *testing.T) {
	k := newCLIKeyring(t)
	for flag, want := range map[string]sdk.AccAddress{
		"--pqhd":         pqhdAddress(t, words24, "", pqhdPath),
		"--legacy-bip44": legacyAddress(t, words24, "", bip44Path),
	} {
		out, err := k.keys(words24+"\n", "add", "key", "--recover", "--dry-run", flag)
		require.NoError(t, err)
		require.Contains(t, out, want.String())
		require.False(t, k.hasKey("key"))
	}
}

func TestKeysAdd_InteractiveNewKey(t *testing.T) {
	k := newCLIKeyring(t)
	out, err := k.keys(words24+"\n\n", "add", "typed", "-i")
	require.NoError(t, err)
	require.Contains(t, out, "--recover --legacy-bip44")
	require.Equal(t, pqhdAddress(t, words24, "", pqhdPath), k.address("typed"))
}

func TestCreateValidatorAccountKey(t *testing.T) {
	k := newCLIKeyring(t)
	kb := k.clientCtx.Keyring
	algos, _ := kb.SupportedAlgorithms()
	algo, err := keyring.NewSigningAlgoFromString(string(hd.MlDsa65Type), algos)
	require.NoError(t, err)
	var last sdk.AccAddress
	for range 2 { // the second replaces the first
		addr, mnemonic, err := createValidatorAccountKey(kb, "node0", algo)
		require.NoError(t, err)
		require.Equal(t, pqhdAddress(t, mnemonic, "", pqhdPath), addr)
		require.Equal(t, addr, k.address("node0"))
		require.NotEqual(t, last, addr)
		last = addr
	}
}
