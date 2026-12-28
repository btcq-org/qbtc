// Package pqhd derives ML-DSA-65 key generation seeds from a BIP-39 mnemonic
// with the PQHD scheme (https://pqhd.projecteleven.com, draft v0.1.0, commit
// befdce14cecbb5d485d3239982bfa5b207cdb922).
//
// A PQHD seed is a one-way hash of a BIP-32 key on a path of its own, so it is
// never the private key of a secp256k1 account made from the same mnemonic.
package pqhd

import (
	"crypto/hmac"
	"crypto/sha3"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/cosmos/go-bip39"
	"golang.org/x/text/unicode/norm"
)

const (
	// SeedSize is the size of an ML-DSA-65 key generation seed.
	SeedSize = 32
	// MnemonicWords is the only mnemonic length PQHD accepts.
	MnemonicWords = 24

	hardened = uint32(1) << 31

	purposeBIP85       = 83696968
	applicationPQHD    = 505153
	algorithmMlDsa65   = 201
	pathLevels         = 6
	bip85EntropyKey    = "bip-entropy-from-k"
	bip32MasterHMACKey = "Bitcoin seed"
)

// Path returns the PQHD path of an ML-DSA-65 key. Every level is hardened.
func Path(coinType, account, index uint32) (string, error) {
	for _, v := range []uint32{coinType, account, index} {
		if v >= hardened {
			return "", fmt.Errorf("coin type, account and index must be less than %d, got %d", hardened, v)
		}
	}
	return fmt.Sprintf("m/%d'/%d'/%d'/%d'/%d'/%d'", purposeBIP85, applicationPQHD, coinType, algorithmMlDsa65, account, index), nil
}

// IsPath reports whether path starts at the purpose PQHD uses, however it is
// written. ValidatePath checks the rest of it.
func IsPath(path string) bool {
	purpose, _, _ := strings.Cut(strings.TrimPrefix(path, "m/"), "/")
	v, err := strconv.ParseUint(strings.TrimSuffix(purpose, "'"), 10, 32)
	return err == nil && v == purposeBIP85
}

// ValidatePath returns an error unless path is one that Path builds.
func ValidatePath(path string) error {
	_, err := parsePath(path)
	return err
}

// DeriveSeed returns the ML-DSA-65 key generation seed of a mnemonic at a path
// built by Path.
func DeriveSeed(mnemonic, passphrase, path string) ([]byte, error) {
	levels, err := parsePath(path)
	if err != nil {
		return nil, err
	}
	words := strings.Fields(norm.NFKD.String(mnemonic))
	if len(words) != MnemonicWords {
		return nil, fmt.Errorf("PQHD needs a %d-word mnemonic, got %d words", MnemonicWords, len(words))
	}
	seed, err := bip39.NewSeedWithErrorChecking(strings.Join(words, " "), norm.NFKD.String(passphrase))
	if err != nil {
		return nil, fmt.Errorf("invalid mnemonic: %w", err)
	}
	leaf, err := deriveHardened(seed, levels)
	if err != nil {
		return nil, err
	}
	entropy := hmacSHA512([]byte(bip85EntropyKey), leaf[:])
	return sha3.SumSHAKE256(entropy, SeedSize), nil
}

func parsePath(path string) ([]uint32, error) {
	parts := strings.Split(path, "/")
	if len(parts) != pathLevels+1 || parts[0] != "m" {
		return nil, invalidPath(path)
	}
	levels := make([]uint32, pathLevels)
	for i, part := range parts[1:] {
		digits, ok := strings.CutSuffix(part, "'")
		if !ok {
			return nil, invalidPath(path)
		}
		v, err := strconv.ParseUint(digits, 10, 31)
		if err != nil {
			return nil, invalidPath(path)
		}
		levels[i] = uint32(v)
	}
	// comparing with the canonical form also refuses other purposes,
	// applications and algorithms, and numbers written with leading zeros
	canonical, err := Path(levels[2], levels[4], levels[5])
	if err != nil || canonical != path {
		return nil, invalidPath(path)
	}
	return levels, nil
}

func invalidPath(path string) error {
	return fmt.Errorf("invalid PQHD path %q, want m/%d'/%d'/<coin type>'/%d'/<account>'/<index>'",
		path, purposeBIP85, applicationPQHD, algorithmMlDsa65)
}

// deriveHardened is BIP-32 private derivation over hardened levels. PQHD makes
// a key outside the curve order an error, where other BIP-32 code reduces it.
func deriveHardened(seed []byte, levels []uint32) ([32]byte, error) {
	var key btcec.ModNScalar
	node := hmacSHA512([]byte(bip32MasterHMACKey), seed)
	if overflow := key.SetByteSlice(node[:32]); overflow || key.IsZero() {
		return [32]byte{}, errors.New("the mnemonic has no valid BIP-32 master key")
	}
	chainCode := node[32:]
	for _, level := range levels {
		parent := key.Bytes()
		data := append([]byte{0}, parent[:]...)
		data = binary.BigEndian.AppendUint32(data, level|hardened)
		node = hmacSHA512(chainCode, data)

		var tweak btcec.ModNScalar
		overflow := tweak.SetByteSlice(node[:32])
		key.Add(&tweak)
		if overflow || key.IsZero() {
			return [32]byte{}, fmt.Errorf("no valid BIP-32 key at level %d', use another index", level)
		}
		chainCode = node[32:]
	}
	return key.Bytes(), nil
}

func hmacSHA512(key, data []byte) []byte {
	mac := hmac.New(sha512.New, key)
	mac.Write(data)
	return mac.Sum(nil)
}
