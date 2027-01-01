package proofservice

import (
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"github.com/btcq-org/qbtc/proof-service/metrics"
	"github.com/btcq-org/qbtc/x/qbtc/types"
	"github.com/labstack/echo/v4"
	echomw "github.com/labstack/echo/v4/middleware"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// ProveRequest is the JSON request body for POST /prove.
type ProveRequest struct {
	// Signature is the base64 BIP-137 signature of the claim message, from a
	// wallet's "Sign message" feature. The public key is recovered from it. A
	// TSS/MPC signer encodes its (r, s, recovery id) in the same 65-byte form.
	Signature string `json:"signature"`

	// BitcoinAddress is the P2PKH or P2WPKH address being claimed, exactly as
	// stored on the UTXOs. It is part of the signed claim message.
	BitcoinAddress string `json:"bitcoin_address"`

	// UTXOs are the UTXOs to claim.
	UTXOs []types.UTXORef `json:"utxos"`

	// ClaimerAddress is the qbtc claimer address.
	ClaimerAddress string `json:"claimer_address"`

	// ReceiverAddress optionally redirects the minted coins. When set, it is
	// the destination named in the signed claim message instead of the claimer.
	ReceiverAddress string `json:"receiver_address,omitempty"`

	// ReferrerAddress optionally names the qbtc address that referred this
	// claim. It is part of the signed claim message, so it must match what the
	// user signed; empty means no referrer.
	ReferrerAddress string `json:"referrer_address,omitempty"`

	// ChainID for message binding (e.g., "qbtc-1").
	// If empty, uses the configured default.
	ChainID string `json:"chain_id,omitempty"`

	// Broadcast, if true, submits the resulting MsgClaimWithProof to the chain
	// after proof generation. Requires broadcast_grpc_addr and
	// broadcast_priv_key_hex_list to be configured in the service config. To
	// submit a proof made elsewhere, use POST /broadcast.
	Broadcast bool `json:"broadcast,omitempty"`
}

// ProveResponse is the JSON response for POST /prove.
// Proof and PubKeyHashSHA256 are the fields MsgClaimWithProof needs.
type ProveResponse struct {
	// Proof is the hex-encoded PLONK proof.
	Proof string `json:"proof"`

	// PubKeyHashSHA256 is the hex-encoded SHA256 of the SEC-compressed pubkey
	// (64 chars, 32 bytes). The chain's verifier natively applies RIPEMD160 to
	// it to recover the address hash, so MsgClaimWithProof must carry this value.
	PubKeyHashSHA256 string `json:"pub_key_hash_sha256"`

	// MessageText is the claim message the signature covers (echoed back).
	MessageText string `json:"message_text"`

	// BitcoinAddress is the address being claimed (echoed back).
	BitcoinAddress string `json:"bitcoin_address"`

	// UTXOs are the UTXOs included in the request (echoed back).
	UTXOs []types.UTXORef `json:"utxos"`

	// ClaimerAddress is the claimer address (echoed back).
	ClaimerAddress string `json:"claimer_address"`

	// ReceiverAddress is the receiver address (echoed back, may be empty).
	ReceiverAddress string `json:"receiver_address,omitempty"`

	// ReferrerAddress is the referrer address (echoed back, may be empty).
	ReferrerAddress string `json:"referrer_address,omitempty"`

	// TxHash is the on-chain transaction hash, populated only when broadcast=true.
	TxHash string `json:"tx_hash,omitempty"`
}

// ErrorResponse is returned for error cases.
type ErrorResponse struct {
	Error   string `json:"error"`
	Code    string `json:"code,omitempty"`
	Details string `json:"details,omitempty"`
}

// HealthResponse is returned by GET /health.
type HealthResponse struct {
	Status      string `json:"status"`
	SetupLoaded bool   `json:"setup_loaded"`
}

// buildHandler builds the echo router with its middleware. Recover, request ID
// and access logging wrap every route; the expensive /prove path additionally
// gets the body-size cap and the concurrency bound, and /broadcast the
// body-size cap: it holds no proving slot, as verifying a proof takes
// milliseconds. /health and /metrics stay cheap so probes and scrapers keep
// working. The existing net/http handlers are mounted unchanged via
// echo.WrapHandler.
func (s *Service) buildHandler() http.Handler {
	e := echo.New()
	e.HideBanner = true
	e.HidePort = true

	e.Use(echomw.Recover())
	e.Use(echomw.RequestID())
	e.Use(requestLogger(s.logger))
	if len(s.cfg.CORSAllowedOrigins) > 0 {
		// Router level, so a preflight is answered before any route
		// middleware and never holds a proving slot.
		e.Use(echomw.CORSWithConfig(echomw.CORSConfig{
			AllowOrigins: s.cfg.CORSAllowedOrigins,
			AllowMethods: []string{http.MethodGet, http.MethodPost, http.MethodOptions},
			AllowHeaders: []string{echo.HeaderContentType},
		}))
	}

	var bodyLimitMW []echo.MiddlewareFunc
	if s.cfg.MaxRequestBytes > 0 {
		bodyLimitMW = append(bodyLimitMW, echomw.BodyLimit(strconv.FormatInt(s.cfg.MaxRequestBytes, 10)))
	}

	// Protective controls for the expensive /prove path, ordered so a proving
	// slot is only ever held once the request has passed the cheaper checks.
	proveMW := append([]echo.MiddlewareFunc{}, bodyLimitMW...)
	if s.provingSem != nil {
		proveMW = append(proveMW, concurrencyMiddleware(s.provingSem, s.metrics))
	}

	e.POST("/prove", echo.WrapHandler(http.HandlerFunc(s.handleProve)), proveMW...)
	e.POST("/broadcast", echo.WrapHandler(http.HandlerFunc(s.handleBroadcast)), bodyLimitMW...)
	e.GET("/health", echo.WrapHandler(http.HandlerFunc(s.handleHealth)))
	e.GET("/metrics", echo.WrapHandler(promhttp.Handler()))

	return e
}

func (s *Service) handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	resp := HealthResponse{
		Status:      "healthy",
		SetupLoaded: s.cs != nil && s.pk != nil,
	}

	w.WriteHeader(http.StatusOK)
	if err := json.NewEncoder(w).Encode(resp); err != nil {
		s.logger.Error().Err(err).Msg("failed to encode health response")
	}
}

func (s *Service) handleProve(w http.ResponseWriter, r *http.Request) {
	startTime := time.Now()

	// Only accept POST
	if r.Method != http.MethodPost {
		s.writeError(w, http.StatusMethodNotAllowed, "INVALID_REQUEST", "only POST method allowed", "")
		return
	}

	// Parse request
	var req ProveRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.writeError(w, http.StatusBadRequest, "INVALID_REQUEST", "invalid JSON body", err.Error())
		return
	}

	// Validate and generate proof
	resp, httpCode, errResp := s.generateProof(r.Context(), req)
	if errResp != nil {
		s.metrics.IncrCounter(metrics.MetricProofsFailed)
		s.writeErrorStruct(w, httpCode, errResp)
		return
	}

	// Success
	s.metrics.IncrCounter(metrics.MetricProofsGenerated)
	s.metrics.ObserveHistogram(metrics.MetricProofDuration, time.Since(startTime).Seconds())

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	s.logger.Info().Str("claimer_address", req.ClaimerAddress).Msg("successfully generated proof")
	if err := json.NewEncoder(w).Encode(resp); err != nil {
		s.logger.Error().Err(err).Msg("failed to encode prove response")
	}
}

func (s *Service) writeError(w http.ResponseWriter, status int, code, msg, details string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(ErrorResponse{
		Error:   msg,
		Code:    code,
		Details: details,
	}); err != nil {
		s.logger.Error().Err(err).Msg("failed to encode error response")
	}
}

func (s *Service) writeErrorStruct(w http.ResponseWriter, status int, resp *ErrorResponse) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(resp); err != nil {
		s.logger.Error().Err(err).Msg("failed to encode error response")
	}
}
