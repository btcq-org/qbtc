package pqhd_test

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/cosmos/cosmos-sdk/crypto/hd"
	"github.com/cosmos/cosmos-sdk/crypto/keys/mldsa65"

	"github.com/btcq-org/qbtc/crypto/pqhd"
)

var (
	mnemonicA = strings.Repeat("abandon ", 23) + "art"
	mnemonicB = "abandon amount liar amount expire adjust cage candy arch gather drum bullet absurd math era live bid rhythm alien crouch range attend journey unaware"
)

// The ML-DSA-65 test vectors of the PQHD specification.
func TestDeriveSeed_SpecVectors(t *testing.T) {
	for _, v := range []struct {
		mnemonic, passphrase     string
		coinType, account, index uint32
		seed, pubKeySHA256       string
	}{
		{mnemonicA, "", 0, 0, 0, "697e4b5b98e2895499e18d47cfa0b3c22d3511572d5cc2cb09a4a11a58aa0f3b", "5081640742ee9dbd3d277b107a642979fb8d251e0ceb23419901c08a8bd0710e"},
		{mnemonicA, "", 133, 0, 0, "6ec23681af7d459a2f32d163ca6cdb54796e778aa1fc529315c1c28283d13154", "481323fde2c4cf65f148856184ba915ee87b135b5c14dc02d1cfa3222f60a4b6"},
		{mnemonicA, "", 60, 1, 7, "e6e89f0dbd34647352164f8b6275f06219a78f27ff361b9ed6c3cc6ce61c5d44", "e18897fc498f18b9ceb794f2a7a3b973a15c11875cb1f302defc8ad21b1fe2ca"},
		{mnemonicB, "TREZOR", 0, 0, 0, "421fffa578cc9df36ca2c3f2207ae77a0640f278929a23b508ead6e0cb1eb945", "a79ff03daf6e6a61413d96ad40f6699a7aa728857fb97b481565f7827a244112"},
		{mnemonicB, "TREZOR", 133, 0, 0, "6080f388689258575a759958868580bc7f911eaa4f8253dfded17e4e07a6f56c", "63bfb7f23b161a83c380b19e6aa789567f56f4549c30001a2a4c364ad278a474"},
		{mnemonicB, "TREZOR", 60, 1, 7, "d685ea180d39eb8f1701290867c977b3971adedb95ff3642f34c5ecf55bda58f", "cdfa38cc205b34dd8d2c4319157035b31eec9454634afb5e76ac4c732c6ea050"},
		{mnemonicB, "caf\u00e9", 0, 0, 0, "1286d01164e55bae854a71755c3120fbafee9e6a5a67f218206368bca58fd58f", "bb820376bd9a3673ad92b46fa475c8d0dac2bd6bae6773ba5d9d26e18d0e8126"},
		{mnemonicB, "caf\u00e9", 133, 0, 0, "7be622c1a061122d52799d68824ff5ab32f810d890ab482ea1d0d6164cc3e3ac", "cb5d2ea1f276fc7823a69b7fcbf81cd0aae0edfdb710de8532b2f47f00290b52"},
		// the same passphrase, typed in decomposed form
		{mnemonicB, "cafe\u0301", 60, 1, 7, "773160f08f19df822b3bd24ceba7be090ab892e38f24c36efaf49353fa1c4c2c", "9153ccc293ba1816810512c02eabd51003b2b5a0d719f04cda39d746d5593d4b"},
	} {
		path, err := pqhd.Path(v.coinType, v.account, v.index)
		require.NoError(t, err)
		seed, err := pqhd.DeriveSeed(v.mnemonic, v.passphrase, path)
		require.NoError(t, err)
		require.Equal(t, v.seed, hex.EncodeToString(seed), path)
		require.Equal(t, v.pubKeySHA256, pubKeySHA256(t, seed), path)
	}
}

// Values at the coin type qbtc uses, from the tests of the Cosmos SDK's own
// PQHD proposal (cosmos/cosmos-sdk#26872).
func TestDeriveSeed_MatchesCosmosSDKProposal(t *testing.T) {
	seed, err := pqhd.DeriveSeed(mnemonicA, "", "m/83696968'/505153'/118'/201'/0'/0'")
	require.NoError(t, err)
	require.Equal(t, "35d464b10e832cce796da2b2759476363e502576c992a44f621f6b8a367b856a", pubKeySHA256(t, seed))

	seed, err = pqhd.DeriveSeed(mnemonicA, "TREZOR", "m/83696968'/505153'/118'/201'/7'/9'")
	require.NoError(t, err)
	require.Equal(t, "f2419a2b2a1f6cd4a35117e40a039ad549ef7f6086d1a1651c82ba6d547e0730", pubKeySHA256(t, seed))
}

// A quantum computer turns a secp256k1 public key into its private key. That
// key must not be the ML-DSA seed of the same mnemonic.
func TestDeriveSeed_IsNotASecp256k1Key(t *testing.T) {
	const path = "m/83696968'/505153'/118'/201'/0'/0'"
	seed, err := pqhd.DeriveSeed(mnemonicA, "", path)
	require.NoError(t, err)
	for _, secpPath := range []string{"m/44'/118'/0'/0/0", path} {
		secpKey, err := hd.Secp256k1.Derive()(mnemonicA, "", secpPath)
		require.NoError(t, err)
		require.NotEqual(t, secpKey, seed, secpPath)
	}
}

func TestDeriveSeed_Mnemonic(t *testing.T) {
	const path = "m/83696968'/505153'/118'/201'/0'/0'"
	want, err := pqhd.DeriveSeed(mnemonicA, "", path)
	require.NoError(t, err)
	got, err := pqhd.DeriveSeed("  "+strings.ReplaceAll(mnemonicA, " ", " \n")+"\n", "", path)
	require.NoError(t, err)
	require.Equal(t, want, got)

	_, err = pqhd.DeriveSeed(strings.Repeat("abandon ", 11)+"about", "", path)
	require.ErrorContains(t, err, "needs a 24-word mnemonic, got 12 words")
	_, err = pqhd.DeriveSeed(strings.Repeat("abandon ", 24), "", path)
	require.ErrorContains(t, err, "invalid mnemonic")
}

func TestPath(t *testing.T) {
	path, err := pqhd.Path(118, 1, 2)
	require.NoError(t, err)
	require.Equal(t, "m/83696968'/505153'/118'/201'/1'/2'", path)
	require.True(t, pqhd.IsPath(path))
	require.False(t, pqhd.IsPath("m/44'/118'/0'/0/0"))
	require.False(t, pqhd.IsPath("m/836969681'/0'"))
	require.False(t, pqhd.IsPath(""))
	// written another way it is still not taken for a path of another scheme
	require.True(t, pqhd.IsPath("83696968'/505153'/118'/201'/0'/0'"))
	require.True(t, pqhd.IsPath("m/083696968'/505153'/118'/201'/0'/0'"))
	require.True(t, pqhd.IsPath("m/83696968/505153'/118'/201'/0'/0'"))

	for _, v := range [][3]uint32{{1 << 31, 0, 0}, {0, 1 << 31, 0}, {0, 0, 1 << 31}} {
		_, err := pqhd.Path(v[0], v[1], v[2])
		require.Error(t, err)
	}

	for _, invalid := range []string{
		"",
		"m/44'/118'/0'/0/0",
		"m/83696968'",
		"83696968'/505153'/118'/201'/0'/0'",
		"m/83696968'/505153'/118'/201'/0'",
		"m/83696968'/505153'/118'/201'/0'/0",
		"m/83696968'/505153'/118'/201'/0'/0'/0'",
		"m/83696968'/505153'/118'/201'/0'/00'",
		"m/83696968'/505153'/118'/201'/0'/+1'",
		"m/83696968'/505153'/118'/201'/0'/2147483648'",
		"m/83696968'/505153'/118'/202'/0'/0'",
		"m/83696968'/39'/118'/201'/0'/0'",
	} {
		require.Error(t, pqhd.ValidatePath(invalid), invalid)
		_, err := pqhd.DeriveSeed(mnemonicA, "", invalid)
		require.ErrorContains(t, err, "invalid PQHD path", invalid)
	}
}

func pubKeySHA256(t *testing.T, seed []byte) string {
	t.Helper()
	priv, err := mldsa65.GenPrivKeyFromSeed(seed)
	require.NoError(t, err)
	hash := sha256.Sum256(priv.PubKey().Bytes())
	return hex.EncodeToString(hash[:])
}
