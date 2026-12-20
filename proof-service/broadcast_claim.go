package proofservice

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/btcq-org/qbtc/proof-service/metrics"
	qbtctypes "github.com/btcq-org/qbtc/x/qbtc/types"
	"github.com/btcq-org/qbtc/x/qbtc/zk"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// BroadcastResponse is the JSON response for POST /broadcast.
type BroadcastResponse struct {
	// TxHash is the hash of the claim transaction, accepted into the node's
	// mempool. It is final once included in a block.
	TxHash string `json:"tx_hash"`

	// Broadcaster is the service address that signed and submitted the claim.
	Broadcaster string `json:"broadcaster"`

	// BitcoinAddress is the address being claimed.
	BitcoinAddress string `json:"bitcoin_address"`

	// Destination is the qbtc address the claimed coins go to: the receiver
	// when set, otherwise the claimer.
	Destination string `json:"destination"`

	// ClaimableUTXOs are the listed UTXOs the chain held as unclaimed at the
	// claimed address when the claim was checked.
	ClaimableUTXOs []qbtctypes.UTXORef `json:"claimable_utxos"`
}

// handleBroadcast serves POST /broadcast. The body is a MsgClaimWithProof as
// 'zkprover prove' writes it, with a proof the user made on their own machine.
// The service checks it, verifies the proof, checks its UTXOs against chain
// state and submits it signed by one of its own keys, so the user needs no
// qbtc account and never sends their Bitcoin signature anywhere.
func (s *Service) handleBroadcast(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.writeError(w, http.StatusMethodNotAllowed, "INVALID_REQUEST", "only POST method allowed", "")
		return
	}

	var msg qbtctypes.MsgClaimWithProof
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&msg); err != nil {
		s.writeError(w, http.StatusBadRequest, "INVALID_REQUEST", "body must be the MsgClaimWithProof JSON written by 'zkprover prove'", err.Error())
		return
	}

	resp, httpCode, errResp := s.submitClaim(r.Context(), &msg)
	if errResp != nil {
		s.metrics.IncrCounter(metrics.MetricClaimsBroadcastFailed)
		s.writeErrorStruct(w, httpCode, errResp)
		return
	}
	s.metrics.IncrCounter(metrics.MetricClaimsBroadcast)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if err := json.NewEncoder(w).Encode(resp); err != nil {
		s.logger.Error().Err(err).Msg("failed to encode broadcast response")
	}
}

// submitClaim checks a user-made claim and broadcasts it. Cheap checks run
// first, so a claim the chain would refuse costs the node as little as
// possible:
//
//  1. the message is well formed (ValidateBasic);
//  2. the proof verifies for this chain, the claimed address, the
//     destination and the referrer;
//  3. at least one listed UTXO is on chain, at the claimed address and
//     unclaimed;
//  4. the node simulates the transaction, which runs the chain's own claim
//     checks (confirmations included) and verifies the proof against the
//     verifying key in chain state, and then accepts it into its mempool.
//
// The broadcaster field of the request is ignored: the service names its own
// key, which the proof does not cover.
func (s *Service) submitClaim(ctx context.Context, req *qbtctypes.MsgClaimWithProof) (*BroadcastResponse, int, *ErrorResponse) {
	if s.broadcaster == nil {
		return nil, http.StatusBadRequest, &ErrorResponse{
			Error: "broadcasting is not configured on this service",
			Code:  "BROADCAST_NOT_CONFIGURED",
		}
	}

	msg := *req
	msg.Broadcaster = ""
	logger := s.logger.With().
		Str("bitcoin_address", msg.BitcoinAddress).
		Str("destination", msg.Destination()).
		Int("num_utxos", len(msg.Utxos)).
		Logger()
	logger.Info().Msg("received claim broadcast request")

	// 1. Stateless checks. ValidateBasic requires a broadcaster; the claimer
	// stands in for the service key, which is only chosen at signing.
	check := msg
	check.Broadcaster = msg.Claimer
	if err := check.ValidateBasic(); err != nil {
		return nil, http.StatusBadRequest, &ErrorResponse{
			Error:   "invalid claim",
			Code:    "INVALID_REQUEST",
			Details: err.Error(),
		}
	}
	if err := zk.CheckBitcoinAddressCanonical(msg.BitcoinAddress); err != nil {
		return nil, http.StatusBadRequest, &ErrorResponse{
			Error:   "bitcoin_address must be spelled exactly as stored on the UTXO",
			Code:    "INVALID_REQUEST",
			Details: err.Error(),
		}
	}

	// 2. Verify the proof here, so an invalid one never reaches the node.
	if err := s.verifyClaimProof(&msg); err != nil {
		logger.Info().Err(err).Msg("rejected claim with invalid proof")
		return nil, http.StatusUnprocessableEntity, &ErrorResponse{
			Error: fmt.Sprintf("proof does not verify for chain %s, this bitcoin_address, destination and referrer; "+
				"the claim message must be signed and proven with exactly these values", s.cfg.ChainID),
			Code:    "PROOF_INVALID",
			Details: err.Error(),
		}
	}

	if s.cfg.RequestTimeoutSec > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(s.cfg.RequestTimeoutSec)*time.Second)
		defer cancel()
	}

	// 3. The chain must still hold a claimable UTXO for the claim.
	claimable, rejected, err := s.claimableUTXOs(ctx, &msg)
	if err != nil {
		logger.Error().Err(err).Msg("failed to query UTXOs")
		return nil, http.StatusBadGateway, &ErrorResponse{
			Error:   "failed to query the chain",
			Code:    "CHAIN_UNAVAILABLE",
			Details: err.Error(),
		}
	}
	if len(claimable) == 0 {
		return nil, http.StatusUnprocessableEntity, &ErrorResponse{
			Error:   fmt.Sprintf("no listed UTXO is claimable at %s", msg.BitcoinAddress),
			Code:    "NO_CLAIMABLE_UTXO",
			Details: strings.Join(rejected, "; "),
		}
	}

	// 4. Simulate, sign and broadcast.
	txHash, broadcaster, err := s.broadcaster.BroadcastClaim(ctx, &msg)
	if err != nil {
		if errors.Is(err, ErrClaimRejected) {
			logger.Info().Err(err).Msg("chain rejected claim")
			return nil, http.StatusUnprocessableEntity, &ErrorResponse{
				Error:   "the chain rejected the claim",
				Code:    "CLAIM_REJECTED",
				Details: err.Error(),
			}
		}
		logger.Error().Err(err).Msg("broadcast failed")
		return nil, http.StatusBadGateway, &ErrorResponse{
			Error:   "broadcast failed",
			Code:    "BROADCAST_FAILED",
			Details: err.Error(),
		}
	}
	logger.Info().Str("tx_hash", txHash).Str("broadcaster", broadcaster).Msg("broadcast user claim")

	return &BroadcastResponse{
		TxHash:         txHash,
		Broadcaster:    broadcaster,
		BitcoinAddress: msg.BitcoinAddress,
		Destination:    msg.Destination(),
		ClaimableUTXOs: claimable,
	}, http.StatusOK, nil
}

// verifyClaimProof verifies msg's proof with the inputs the chain uses: this
// service's chain ID, the claimed address, the destination and the referrer.
// msg has passed ValidateBasic.
func (s *Service) verifyClaimProof(msg *qbtctypes.MsgClaimWithProof) error {
	proof, err := hex.DecodeString(msg.Proof)
	if err != nil {
		return fmt.Errorf("proof is not valid hex: %w", err)
	}
	pubKeyHash, err := hex.DecodeString(msg.PubKeyHashSha256)
	if err != nil {
		return fmt.Errorf("pub_key_hash_sha256 is not valid hex: %w", err)
	}
	params := zk.VerificationParams{
		ChainID:        s.cfg.ChainID,
		BitcoinAddress: msg.BitcoinAddress,
		QBTCAddress:    msg.Destination(),
		Referrer:       msg.Referrer,
	}
	copy(params.PubKeyHashSHA256[:], pubKeyHash)
	return s.verifier.VerifyProof(proof, params)
}

// claimableUTXOs splits msg's UTXOs into those the chain holds unclaimed at
// the claimed address and reasons for the rest. Confirmations are left to the
// node's simulation. An error means the chain could not be queried.
func (s *Service) claimableUTXOs(ctx context.Context, msg *qbtctypes.MsgClaimWithProof) ([]qbtctypes.UTXORef, []string, error) {
	var (
		claimable []qbtctypes.UTXORef
		rejected  []string
	)
	for _, ref := range msg.Utxos {
		utxo, err := s.broadcaster.UTXO(ctx, ref)
		switch {
		case status.Code(err) == codes.NotFound:
			rejected = append(rejected, fmt.Sprintf("%s:%d not found", ref.Txid, ref.Vout))
			continue
		case err != nil:
			return nil, nil, fmt.Errorf("query UTXO %s:%d: %w", ref.Txid, ref.Vout, err)
		}
		switch {
		case utxo.ScriptPubKey == nil || utxo.ScriptPubKey.Address != msg.BitcoinAddress:
			rejected = append(rejected, fmt.Sprintf("%s:%d is not at %s", ref.Txid, ref.Vout, msg.BitcoinAddress))
		case utxo.EntitledAmount == 0:
			rejected = append(rejected, fmt.Sprintf("%s:%d is already claimed", ref.Txid, ref.Vout))
		default:
			claimable = append(claimable, ref)
		}
	}
	return claimable, rejected, nil
}
