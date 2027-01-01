package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/btcq-org/qbtc/x/qbtc/zk"
)

// The key 1, whose addresses are published widely.
const testKey = "0000000000000000000000000000000000000000000000000000000000000001"

func TestAddress(t *testing.T) {
	var out bytes.Buffer
	require.NoError(t, run([]string{"address"}, strings.NewReader(testKey+"\n"), &out))

	var got keyAddresses
	require.NoError(t, json.Unmarshal(out.Bytes(), &got))
	require.Equal(t, keyAddresses{
		Hash160: "751e76e8199196d454941c45d1b3a323f1433bd6",
		P2WPKH:  "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
		P2PKH:   "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH",
	}, got)
}

func TestSign_AcceptedAsWalletSignature(t *testing.T) {
	const addr = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
	text := zk.ClaimMessageText("qbtc-1", addr, "qbtc1claimer", "")

	var out bytes.Buffer
	require.NoError(t, run([]string{"sign", text}, strings.NewReader(testKey), &out))

	pub, _, _, err := zk.ParseBIP137Signature(strings.TrimSpace(out.String()), zk.BitcoinSignedMessageDigest(text))
	require.NoError(t, err)
	require.NoError(t, zk.CheckPubKeyOwnsAddress(pub, addr))
}

func TestRun_Rejects(t *testing.T) {
	curveOrder := "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141"
	for _, key := range []string{"", "zz", testKey[2:], strings.Repeat("0", 64), curveOrder} {
		err := run([]string{"address"}, strings.NewReader(key), &bytes.Buffer{})
		require.Error(t, err, key)
	}
	for _, args := range [][]string{nil, {"sign"}, {"address", "extra"}, {"other"}} {
		require.ErrorIs(t, run(args, strings.NewReader(testKey), &bytes.Buffer{}), errUsage)
	}
}
