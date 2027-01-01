package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/btcq-org/qbtc/x/qbtc/types"
	"github.com/btcq-org/qbtc/x/qbtc/zk"
	"github.com/btcsuite/btcd/btcec/v2"
)

// claimTarget is what the user is claiming, where the coins go and who
// referred the claim. The destination of the signed message is the receiver
// when set, else the claimer.
type claimTarget struct {
	chainID        string
	bitcoinAddress string
	claimer        string
	receiver       string
	referrer       string
	utxos          []types.UTXORef
}

func (c claimTarget) destination() string {
	if c.receiver != "" {
		return c.receiver
	}
	return c.claimer
}

func (c claimTarget) messageText() string {
	return zk.ClaimMessageText(c.chainID, c.bitcoinAddress, c.destination(), c.referrer)
}

func (c claimTarget) digest() [32]byte {
	return zk.BitcoinSignedMessageDigest(c.messageText())
}

// parseUTXORef parses "txid:vout".
func parseUTXORef(s string) (types.UTXORef, error) {
	txid, voutStr, ok := strings.Cut(s, ":")
	if !ok || txid == "" {
		return types.UTXORef{}, fmt.Errorf("--utxo must be txid:vout, got %q", s)
	}
	if _, err := hex.DecodeString(txid); err != nil || len(txid) != 64 {
		return types.UTXORef{}, fmt.Errorf("--utxo txid must be 64 hex characters, got %q", txid)
	}
	vout, err := strconv.ParseUint(voutStr, 10, 32)
	if err != nil {
		return types.UTXORef{}, fmt.Errorf("--utxo vout must be a non-negative integer, got %q", voutStr)
	}
	return types.UTXORef{Txid: txid, Vout: uint32(vout)}, nil
}

// signatureFromWallet turns a base64 BIP-137 signature pasted from a wallet
// into prover input.
func signatureFromWallet(target claimTarget, sigBase64 string) (zk.ProofParams, *btcec.PublicKey, error) {
	digest := target.digest()
	pub, r, s, err := zk.ParseBIP137Signature(sigBase64, digest)
	if err != nil {
		return zk.ProofParams{}, nil, err
	}
	return zk.ProofParamsFromSignature(pub, r, s, digest), pub, nil
}

// buildClaimMsg assembles the message `qbtcd tx qbtc claim-with-proof` submits.
// broadcaster is left empty so the CLI fills it from --from.
func buildClaimMsg(target claimTarget, proof []byte, pubKeyHashSHA256 [32]byte) *types.MsgClaimWithProof {
	return &types.MsgClaimWithProof{
		Claimer:          target.claimer,
		BitcoinAddress:   target.bitcoinAddress,
		Receiver:         target.receiver,
		Referrer:         target.referrer,
		Utxos:            target.utxos,
		Proof:            hex.EncodeToString(proof),
		PubKeyHashSha256: hex.EncodeToString(pubKeyHashSHA256[:]),
	}
}

// claimMsgJSON encodes the message exactly as the chain CLI expects to read
// it: proto field names, nothing extra.
func claimMsgJSON(msg *types.MsgClaimWithProof) ([]byte, error) {
	return json.MarshalIndent(msg, "", "  ")
}
