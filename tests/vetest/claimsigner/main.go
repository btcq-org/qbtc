// Package main signs claim messages for the vetest scripts the way a Bitcoin
// wallet would, so they can use 'zkprover prove --signature'. The private key
// (64 hex characters) is read from stdin, never from the command line, where
// other users could see it. Test use only.
//
//	claimsigner address          prints the key's Hash160 and addresses as JSON
//	claimsigner sign <message>   prints the base64 BIP-137 signature of message
package main

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/btcsuite/btcd/btcec/v2"
	btcecdsa "github.com/btcsuite/btcd/btcec/v2/ecdsa"

	"github.com/btcq-org/qbtc/x/qbtc/zk"
	"github.com/btcq-org/qbtc/x/qbtc/zk/zktest"
)

var errUsage = errors.New("usage: claimsigner address | claimsigner sign <message>   (private key hex on stdin)")

type keyAddresses struct {
	Hash160 string `json:"hash160"`
	P2WPKH  string `json:"p2wpkh"`
	P2PKH   string `json:"p2pkh"`
}

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "claimsigner:", err)
		os.Exit(1)
	}
}

func run(args []string, stdin io.Reader, stdout io.Writer) error {
	switch {
	case len(args) == 1 && args[0] == "address":
		priv, err := readKey(stdin)
		if err != nil {
			return err
		}
		hash, err := zk.PrivateKeyToAddressHash(priv)
		if err != nil {
			return err
		}
		return json.NewEncoder(stdout).Encode(keyAddresses{
			Hash160: hex.EncodeToString(hash[:]),
			P2WPKH:  zktest.P2WPKHAddress(priv.PubKey()),
			P2PKH:   zktest.P2PKHAddress(priv.PubKey()),
		})
	case len(args) == 2 && args[0] == "sign":
		priv, err := readKey(stdin)
		if err != nil {
			return err
		}
		digest := zk.BitcoinSignedMessageDigest(args[1])
		_, err = fmt.Fprintln(stdout, base64.StdEncoding.EncodeToString(btcecdsa.SignCompact(priv, digest[:], true)))
		return err
	default:
		return errUsage
	}
}

// readKey parses a private key in hex. Its errors never include the input.
func readKey(r io.Reader) (*btcec.PrivateKey, error) {
	in, err := io.ReadAll(io.LimitReader(r, 1024))
	if err != nil {
		return nil, fmt.Errorf("read private key: %w", err)
	}
	raw, err := hex.DecodeString(strings.TrimSpace(string(in)))
	if err != nil || len(raw) != 32 {
		return nil, errors.New("private key must be 64 hex characters")
	}
	var scalar btcec.ModNScalar
	if overflow := scalar.SetByteSlice(raw); overflow || scalar.IsZero() {
		return nil, errors.New("private key is out of range")
	}
	return btcec.PrivKeyFromScalar(&scalar), nil
}
