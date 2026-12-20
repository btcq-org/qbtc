//go:build testing

package proofservice

import (
	"context"
	"encoding/hex"
	"net/http"
	"testing"

	qbtctypes "github.com/btcq-org/qbtc/x/qbtc/types"
	"github.com/btcq-org/qbtc/x/qbtc/zk"
	"github.com/btcq-org/qbtc/x/qbtc/zk/zktest"
	"github.com/btcsuite/btcd/btcec/v2"
)

// TestSubmitClaim_RealProof checks /broadcast's verifier, built from the
// proving key as the service builds it, against a proof made the way
// 'zkprover prove' makes one. The prover runs after the verifier is built, so
// building it must leave the proving key usable.
func TestSubmitClaim_RealProof(t *testing.T) {
	if testing.Short() {
		t.Skip("runs a PLONK setup")
	}
	setup, err := zk.SetupWithOptions(zk.TestSetupOptions())
	if err != nil {
		t.Fatalf("setup: %v", err)
	}
	verifier, err := verifierFromProvingKey(setup.ProvingKey)
	if err != nil {
		t.Fatalf("verifier from proving key: %v", err)
	}

	msg, address := testClaim(t)
	priv, pub := btcec.PrivKeyFromBytes(testPrivKeyBytes)
	params, _, err := zktest.SignClaim(priv, testChainID, address, msg.Destination(), msg.Referrer)
	if err != nil {
		t.Fatalf("sign claim: %v", err)
	}
	proof, err := zk.NewProver(setup.ConstraintSystem, setup.ProvingKey).GenerateProof(params)
	if err != nil {
		t.Fatalf("prove: %v", err)
	}
	pubKeyHash, err := zk.PubKeyHashSHA256(pub.SerializeCompressed())
	if err != nil {
		t.Fatal(err)
	}
	msg.Proof = hex.EncodeToString(proof)
	msg.PubKeyHashSha256 = hex.EncodeToString(pubKeyHash[:])

	submit := func(t *testing.T, msg *qbtctypes.MsgClaimWithProof, chainID string) (*BroadcastResponse, int, *ErrorResponse) {
		t.Helper()
		chain := &stubChain{utxos: map[qbtctypes.UTXORef]qbtctypes.UTXO{msg.Utxos[0]: unspent(address)}}
		svc := testService(verifier, chain)
		svc.cfg.ChainID = chainID
		return svc.submitClaim(context.Background(), msg)
	}

	t.Run("valid", func(t *testing.T) {
		if _, code, errResp := submit(t, msg, testChainID); errResp != nil {
			t.Fatalf("valid proof rejected with %d: %+v", code, errResp)
		}
	})
	t.Run("another destination", func(t *testing.T) {
		other := *msg
		other.Receiver = testAddr(4)
		_, code, errResp := submit(t, &other, testChainID)
		if errResp == nil || code != http.StatusUnprocessableEntity || errResp.Code != "PROOF_INVALID" {
			t.Fatalf("got %d %+v, want PROOF_INVALID", code, errResp)
		}
	})
	t.Run("another referrer", func(t *testing.T) {
		other := *msg
		other.Referrer = ""
		_, code, errResp := submit(t, &other, testChainID)
		if errResp == nil || code != http.StatusUnprocessableEntity || errResp.Code != "PROOF_INVALID" {
			t.Fatalf("got %d %+v, want PROOF_INVALID", code, errResp)
		}
	})
	t.Run("another chain", func(t *testing.T) {
		_, code, errResp := submit(t, msg, "qbtc-2")
		if errResp == nil || code != http.StatusUnprocessableEntity || errResp.Code != "PROOF_INVALID" {
			t.Fatalf("got %d %+v, want PROOF_INVALID", code, errResp)
		}
	})
}
