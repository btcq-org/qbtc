package cmd

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"cosmossdk.io/core/address"
	"github.com/cosmos/cosmos-sdk/client"
	"github.com/cosmos/cosmos-sdk/client/flags"
	"github.com/cosmos/cosmos-sdk/client/input"
	"github.com/cosmos/cosmos-sdk/client/keys"
	"github.com/cosmos/cosmos-sdk/crypto"
	"github.com/cosmos/cosmos-sdk/crypto/hd"
	"github.com/cosmos/cosmos-sdk/crypto/keyring"
	"github.com/cosmos/cosmos-sdk/crypto/keys/mldsa65"
	cryptotypes "github.com/cosmos/cosmos-sdk/crypto/types"
	sdk "github.com/cosmos/cosmos-sdk/types"
)

// The chain accepts a transaction only from a single ML-DSA-65 key
// (app.MlDsa65OnlySigGasConsumer). An address made from any other key, a
// multisig of ML-DSA-65 members included, can be paid but can never sign, so
// coins sent to it are lost. The keyring refuses to generate or import-hex
// other key types; the commands below close the paths that do not ask it.

const (
	flagMultisig          = "multisig"
	flagMultisigThreshold = "multisig-threshold"
	flagNoSort            = "nosort"
)

// keysAddHelp is the SDK's `keys add` help without its multisig parts.
const keysAddHelp = `Derive a new private key and encrypt to disk.
The key will be stored under the given name and encrypted with the given password.
The only input that is required is the encryption password.

New keys are derived from a 24-word BIP39 mnemonic with PQHD. Use --account and --index
to derive a specific account.

If run with -i, it will prompt the user for a BIP39 mnemonic and passphrase.
The flag --recover allows one to recover a key from its mnemonic. It needs to know how the
key was derived, because the two ways give different addresses:

	--pqhd          keys created by this or a later version of qbtcd
	--legacy-bip44  keys created by earlier versions, which did not have the --pqhd flag

If you do not know, run both with --dry-run and compare the addresses.
If run with --dry-run, a key would be generated (or recovered) but not stored to the
local keystore.
Use the --pubkey flag to add an ML-DSA-65 public key to the keystore without its private key.

Use the --source flag to import mnemonic from a file in recover or interactive mode.
Example:

	keys add testing --recover --pqhd --source ./mnemonic.txt
`

var errMultisigNotSupported = errors.New("multisig keys are not supported: the chain accepts transactions from single ML-DSA-65 keys only, " +
	"and coins sent to a multisig address could never be spent")

// requireMlDsa65AccountKey returns an error unless pk can sign transactions on
// the chain.
func requireMlDsa65AccountKey(pk cryptotypes.PubKey) error {
	if _, ok := pk.(*mldsa65.PubKey); !ok {
		return fmt.Errorf("only ml_dsa_65 account keys are accepted, got %T: coins sent to its address could never be spent", pk)
	}
	return nil
}

// keysCommands returns the SDK's keys commands without the ways to store a
// key the chain does not accept:
//   - `keys add` defaults to ml_dsa_65, refuses --multisig, and takes --pubkey
//     only for an ML-DSA-65 key (--pubkey-base64 is read as the --key-type
//     key, which the keyring limits to ml_dsa_65). See chooseKeyDerivation
//     for how it derives a key;
//   - `keys import` stores an armored key only if it is ML-DSA-65;
//   - `keys show` does not build a multisig address from several keys;
//   - `keys migrate`, for amino keyrings older than this chain, is removed.
func keysCommands() *cobra.Command {
	cmd := keys.Commands()
	for _, sub := range cmd.Commands() {
		switch sub.Name() {
		case "add":
			setFlagDefault(sub, flags.FlagKeyType, string(hd.MlDsa65Type))
			hideFlags(sub, flagMultisig, flagMultisigThreshold, flagNoSort)
			sub.Long = keysAddHelp
			addKeyDerivationFlags(sub)
			wrapRunE(sub, chooseKeyDerivation)
			wrapRunE(sub, refuseUnusableNewKey)
		case "import":
			sub.RunE = importMlDsa65Key
		case "show":
			hideFlags(sub, flagMultisigThreshold)
			sub.Use = "show [name_or_address]"
			sub.Long = "Display keys details."
			wrapRunE(sub, func(_ *cobra.Command, args []string) error {
				if len(args) > 1 {
					return errMultisigNotSupported
				}
				return nil
			})
		case "migrate":
			cmd.RemoveCommand(sub)
		}
	}
	return cmd
}

// refuseUnusableNewKey is the check `keys add` runs first.
func refuseUnusableNewKey(cmd *cobra.Command, _ []string) error {
	if members, _ := cmd.Flags().GetStringSlice(flagMultisig); len(members) != 0 {
		return errMultisigNotSupported
	}
	pubKeyJSON, _ := cmd.Flags().GetString(keys.FlagPublicKey)
	if pubKeyJSON == "" {
		return nil
	}
	clientCtx, err := client.GetClientQueryContext(cmd)
	if err != nil {
		return err
	}
	var pk cryptotypes.PubKey
	if err := clientCtx.Codec.UnmarshalInterfaceJSON([]byte(pubKeyJSON), &pk); err != nil {
		return err
	}
	return requireMlDsa65AccountKey(pk)
}

// importMlDsa65Key is `keys import` with the key's type checked before it is
// stored. An armored key names its own algorithm, and the keyring stores it
// without checking, so the SDK's command would import any key type.
func importMlDsa65Key(cmd *cobra.Command, args []string) error {
	clientCtx, err := client.GetClientQueryContext(cmd)
	if err != nil {
		return err
	}
	name := args[0]
	if strings.TrimSpace(name) == "" {
		return errors.New("the provided name is invalid or empty after trimming whitespace")
	}
	armor, err := os.ReadFile(args[1])
	if err != nil {
		return err
	}
	passphrase, err := input.GetPassword("Enter passphrase to decrypt your key:", bufio.NewReader(clientCtx.Input))
	if err != nil {
		return err
	}
	privKey, _, err := crypto.UnarmorDecryptPrivKey(string(armor), passphrase)
	if err != nil {
		return fmt.Errorf("failed to decrypt private key: %w", err)
	}
	if err := requireMlDsa65AccountKey(privKey.PubKey()); err != nil {
		return fmt.Errorf("key %s was not imported: %w", name, err)
	}
	return clientCtx.Keyring.ImportPrivKey(name, string(armor), passphrase)
}

// refuseMultisigSigning makes a signing command refuse --multisig.
func refuseMultisigSigning(cmd *cobra.Command) *cobra.Command {
	hideFlags(cmd, flagMultisig)
	cmd.Long, _, _ = strings.Cut(cmd.Long, "\nThe --multisig=")
	wrapRunE(cmd, func(cmd *cobra.Command, _ []string) error {
		if multisig, _ := cmd.Flags().GetString(flagMultisig); multisig != "" {
			return errMultisigNotSupported
		}
		return nil
	})
	return cmd
}

// requireMlDsa65GenesisAccounts makes `genesis add-genesis-account` refuse a
// key name whose key the chain does not accept. Given an address the command
// cannot know the key behind it.
func requireMlDsa65GenesisAccounts(genesisCmd *cobra.Command, addressCodec address.Codec) {
	for _, sub := range genesisCmd.Commands() {
		if sub.Name() != "add-genesis-account" {
			continue
		}
		wrapRunE(sub, func(cmd *cobra.Command, args []string) error {
			if _, err := addressCodec.StringToBytes(args[0]); err == nil {
				return nil
			}
			// args[0] is a key name: look it up the way the command does
			clientCtx := client.GetClientContextFromCmd(cmd)
			kr := clientCtx.Keyring
			if backend, _ := cmd.Flags().GetString(flags.FlagKeyringBackend); backend != "" && kr == nil {
				var err error
				kr, err = keyring.New(sdk.KeyringServiceName(), backend, clientCtx.HomeDir, bufio.NewReader(cmd.InOrStdin()), clientCtx.Codec)
				if err != nil {
					return err
				}
			}
			record, err := kr.Key(args[0])
			if err != nil {
				return fmt.Errorf("failed to get address from Keyring: %w", err)
			}
			pk, err := record.GetPubKey()
			if err != nil {
				return err
			}
			if err := requireMlDsa65AccountKey(pk); err != nil {
				return fmt.Errorf("key %s: %w", args[0], err)
			}
			return nil
		})
		return
	}
	panic("genesis command has no add-genesis-account subcommand")
}

// wrapRunE runs check before cmd's own RunE.
func wrapRunE(cmd *cobra.Command, check func(cmd *cobra.Command, args []string) error) {
	run := cmd.RunE
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		if err := check(cmd, args); err != nil {
			return err
		}
		return run(cmd, args)
	}
}

func hideFlags(cmd *cobra.Command, names ...string) {
	for _, name := range names {
		if err := cmd.Flags().MarkHidden(name); err != nil {
			panic(err)
		}
	}
}
