package cmd

import (
	"errors"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/cosmos/cosmos-sdk/client/flags"
	"github.com/cosmos/cosmos-sdk/client/keys"
	"github.com/cosmos/cosmos-sdk/crypto/hd"
	"github.com/cosmos/cosmos-sdk/crypto/keyring"
	sdk "github.com/cosmos/cosmos-sdk/types"

	"github.com/btcq-org/qbtc/crypto/pqhd"
)

const (
	flagPQHD         = "pqhd"
	flagLegacyBIP44  = "legacy-bip44"
	flagRecover      = "recover"
	flagInteractive  = "interactive"
	flagHDPath       = "hd-path"
	flagCoinType     = "coin-type"
	flagAccount      = "account"
	flagIndex        = "index"
	flagPubKeyBase64 = "pubkey-base64"
)

const legacyDerivationWarning = `WARNING: this key uses the legacy BIP44 derivation and is not quantum-safe.
Its ML-DSA-65 seed is the private key of the secp256k1 account that the same mnemonic has
on Cosmos chains. If that account's public key is known, a quantum computer can compute the
seed from it. Create a key from a fresh mnemonic with "keys add" and move your coins to it.`

const interactiveNewKeyNote = `NOTE: this creates a PQHD key, also from a mnemonic you enter. To get back an account that
an earlier version of qbtcd created, use --recover --legacy-bip44.`

var (
	errDerivationNotChosen = errors.New("--recover needs to know how the key was derived: " +
		"add --legacy-bip44 for a key created by a qbtcd version without the --pqhd flag, or --pqhd for a newer one. " +
		"The two give different addresses; if you do not know, run both with --dry-run and compare them")
	errLegacyNewKey = errors.New("new keys are derived with PQHD: the BIP44 derivation is not quantum-safe, " +
		"and is only available with --recover, for a key that already exists")
)

// accountKeyAlgo is ML-DSA-65 with the seed derivation chosen by the HD path:
// PQHD for a PQHD path, and the SDK's derivation for any other.
//
// The SDK uses the secp256k1 private key at the path as the seed, so it is no
// safer against a quantum computer than that key. It stays available because
// every account created before PQHD was added can only be recovered with it.
type accountKeyAlgo struct {
	keyring.SignatureAlgo
}

func (a accountKeyAlgo) Derive() hd.DeriveFn {
	return func(mnemonic, bip39Passphrase, hdPath string) ([]byte, error) {
		if pqhd.IsPath(hdPath) {
			return pqhd.DeriveSeed(mnemonic, bip39Passphrase, hdPath)
		}
		return a.SignatureAlgo.Derive()(mnemonic, bip39Passphrase, hdPath)
	}
}

func addKeyDerivationFlags(cmd *cobra.Command) {
	cmd.Flags().Bool(flagPQHD, false, "Derive the key with PQHD. New keys always are; with --recover, for keys created by this or a later version")
	cmd.Flags().Bool(flagLegacyBIP44, false, "With --recover: derive the key as versions without PQHD did (not quantum-safe)")
	cmd.MarkFlagsMutuallyExclusive(flagPQHD, flagLegacyBIP44)
	cmd.Flags().Lookup(flagHDPath).Usage = "Manual HD path (overrides --coin-type, --account and --index)"
}

// chooseKeyDerivation sets the HD path `keys add` derives a key at. A new key
// always gets a PQHD path. A recovered key can be of either kind, and the wrong
// one is a valid but different address, so the user has to say which it is.
func chooseKeyDerivation(cmd *cobra.Command, _ []string) error {
	f := cmd.Flags()
	pubKey, _ := f.GetString(keys.FlagPublicKey)
	pubKeyBase64, _ := f.GetString(flagPubKeyBase64)
	useLedger, _ := f.GetBool(flags.FlagUseLedger)
	if pubKey != "" || pubKeyBase64 != "" || useLedger {
		return nil // no key is derived
	}

	recoverKey, _ := f.GetBool(flagRecover)
	wantPQHD, _ := f.GetBool(flagPQHD)
	wantLegacy, _ := f.GetBool(flagLegacyBIP44)
	hdPath, _ := f.GetString(flagHDPath)
	if hdPath != "" {
		isPQHD := pqhd.IsPath(hdPath)
		if wantPQHD && !isPQHD || wantLegacy && isPQHD {
			return fmt.Errorf("--%s %s contradicts the chosen derivation", flagHDPath, hdPath)
		}
		wantPQHD, wantLegacy = isPQHD, !isPQHD
	}

	switch {
	case wantLegacy && !recoverKey:
		return errLegacyNewKey
	case wantLegacy:
		cmd.PrintErrln(legacyDerivationWarning)
		return nil // the SDK's own default is the BIP44 path
	case recoverKey && !wantPQHD:
		return errDerivationNotChosen
	case hdPath != "":
		return pqhd.ValidatePath(hdPath)
	}

	if interactive, _ := f.GetBool(flagInteractive); interactive && !recoverKey && !wantPQHD {
		cmd.PrintErrln(interactiveNewKeyNote)
	}
	coinType, _ := f.GetUint32(flagCoinType)
	account, _ := f.GetUint32(flagAccount)
	index, _ := f.GetUint32(flagIndex)
	path, err := pqhd.Path(coinType, account, index)
	if err != nil {
		return err
	}
	return f.Set(flagHDPath, path)
}

// createValidatorAccountKey stores a new PQHD key under name, replacing any
// key of that name, and returns its address and mnemonic.
func createValidatorAccountKey(kb keyring.Keyring, name string, algo keyring.SignatureAlgo) (sdk.AccAddress, string, error) {
	path, err := pqhd.Path(sdk.GetConfig().GetCoinType(), 0, 0)
	if err != nil {
		return nil, "", err
	}
	if _, err := kb.Key(name); err == nil {
		if err := kb.Delete(name); err != nil {
			return nil, "", err
		}
	}
	record, mnemonic, err := kb.NewMnemonic(name, keyring.English, path, keyring.DefaultBIP39Passphrase, algo)
	if err != nil {
		return nil, "", err
	}
	addr, err := record.GetAddress()
	return addr, mnemonic, err
}
