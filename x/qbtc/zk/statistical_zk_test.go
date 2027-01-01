//go:build testing

package zk

import (
	"math/big"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/stretchr/testify/require"
)

// Proofs made with statistical zero knowledge pass the same verifier as proofs
// made without it, so claims proven by an older zkprover stay valid.
func TestStatisticalZeroKnowledgeKeepsProofsCompatible(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping proof generation in short mode")
	}
	setup := sharedTestSetup(t)
	prover := ProverFromSetup(setup)
	verifier := NewVerifier(setup.VerifyingKey)

	privateKeyBytes := make([]byte, 32)
	new(big.Int).SetUint64(0x5a4b3c2d1e0f).FillBytes(privateKeyBytes)
	priv, pub := btcec.PrivKeyFromBytes(privateKeyBytes)
	chainID, address, claimer := "qbtc-1", p2pkhAddressForTest(pub), "qbtc1statisticalzk"
	params, _, pubKeyHash := signClaimForTest(t, priv, chainID, address, claimer)
	claim := VerificationParams{ChainID: chainID, BitcoinAddress: address, QBTCAddress: claimer, PubKeyHashSHA256: pubKeyHash}

	blinded, err := prover.GenerateProof(params)
	require.NoError(t, err)
	w, err := claimWitness(params)
	require.NoError(t, err)
	plain, err := prover.prove(w)
	require.NoError(t, err)

	require.Len(t, blinded, len(plain), "the option must not change the proof's size")
	require.NoError(t, verifier.VerifyProof(blinded, claim))
	require.NoError(t, verifier.VerifyProof(plain, claim))

	other := claim
	other.QBTCAddress = "qbtc1someoneelse"
	require.Error(t, verifier.VerifyProof(blinded, other), "the proof stays bound to its destination")
}
