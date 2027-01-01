package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/btcq-org/qbtc/cmd/proof-service/config"
	"github.com/btcq-org/qbtc/cmd/proof-service/metrics"
	qbtctypes "github.com/btcq-org/qbtc/x/qbtc/types"
	"github.com/btcq-org/qbtc/x/qbtc/zk"
	"github.com/consensys/gnark/backend/plonk"
	plonkbn254 "github.com/consensys/gnark/backend/plonk/bn254"
	"github.com/consensys/gnark/constraint"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

// Service represents the proof-service.
type Service struct {
	cfg    config.Config
	logger zerolog.Logger

	// ZK proving components (loaded once at startup)
	cs constraint.ConstraintSystem
	pk plonk.ProvingKey

	// verifier checks proofs submitted to /broadcast before they reach the
	// chain. Its key comes from the proving key, so it is the key the chain
	// holds whenever the proofs this service makes are valid there.
	verifier proofVerifier

	// Optional on-chain broadcaster (nil when not configured)
	broadcaster claimBroadcaster

	// Metrics
	metrics *metrics.Metrics

	// provingSem bounds concurrent proof generations (nil when unlimited).
	provingSem chan struct{}
}

// NewService creates a new proof-service instance.
func NewService(cfg config.Config) (*Service, error) {
	logger := log.With().Str("module", "proof_service").Logger()

	// Load constraint system
	csPath := filepath.Join(cfg.SetupDir, "circuit.cs")
	csBytes, err := os.ReadFile(csPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read constraint system from %s: %w", csPath, err)
	}
	cs, err := zk.DeserializeConstraintSystem(csBytes)
	if err != nil {
		return nil, fmt.Errorf("failed to deserialize constraint system: %w", err)
	}
	logger.Info().Str("path", csPath).Msg("loaded constraint system")

	// Load proving key
	pkPath := filepath.Join(cfg.SetupDir, "proving.key")
	pkBytes, err := os.ReadFile(pkPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read proving key from %s: %w", pkPath, err)
	}
	pk, err := zk.DeserializeProvingKey(pkBytes)
	if err != nil {
		return nil, fmt.Errorf("failed to deserialize proving key: %w", err)
	}
	logger.Info().Str("path", pkPath).Msg("loaded proving key")

	verifier, err := verifierFromProvingKey(pk)
	if err != nil {
		return nil, err
	}

	// Optionally create broadcaster. A nil *Broadcaster must not be stored in
	// the interface, or the nil checks on s.broadcaster would pass.
	var broadcaster claimBroadcaster
	b, err := NewBroadcaster(cfg)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize broadcaster: %w", err)
	}
	if b != nil {
		broadcaster = b
		logger.Info().Strs("from_addrs", b.FromAddresses()).Str("grpc_addr", cfg.BroadcastGRPCAddr).Msg("broadcaster enabled")
	}

	// Create metrics
	m := metrics.NewMetrics()

	// Bound concurrent proving to protect memory/CPU.
	var provingSem chan struct{}
	if cfg.MaxConcurrentProofs > 0 {
		provingSem = make(chan struct{}, cfg.MaxConcurrentProofs)
	}

	return &Service{
		cfg:         cfg,
		logger:      logger,
		cs:          cs,
		pk:          pk,
		verifier:    verifier,
		broadcaster: broadcaster,
		metrics:     m,
		provingSem:  provingSem,
	}, nil
}

// proofVerifier verifies a claim proof; *zk.Verifier implements it.
type proofVerifier interface {
	VerifyProof(proof []byte, params zk.VerificationParams) error
}

// claimBroadcaster submits claims to the chain; *Broadcaster implements it.
type claimBroadcaster interface {
	BroadcastClaim(ctx context.Context, msg *qbtctypes.MsgClaimWithProof) (txHash, broadcaster string, err error)
	UTXO(ctx context.Context, ref qbtctypes.UTXORef) (*qbtctypes.UTXO, error)
	Close()
}

// verifierFromProvingKey builds a verifier from the verifying key embedded in
// pk. It works on a copy: zk.NewVerifier rewrites the key's pairing lines in
// place, and the prover reads pk concurrently.
func verifierFromProvingKey(pk plonk.ProvingKey) (*zk.Verifier, error) {
	key, ok := pk.(*plonkbn254.ProvingKey)
	if !ok || key.Vk == nil {
		return nil, fmt.Errorf("proving key is %T, want a BN254 PLONK key with its verifying key", pk)
	}
	vkBytes, err := zk.SerializeVerifyingKey(key.Vk)
	if err != nil {
		return nil, fmt.Errorf("failed to copy verifying key: %w", err)
	}
	return zk.NewVerifierFromBytes(vkBytes)
}

// Run serves HTTP until ctx is done, then shuts down gracefully. It returns an
// error if the server cannot listen or stops on its own.
func (s *Service) Run(ctx context.Context) error {
	if s.broadcaster != nil {
		defer s.broadcaster.Close()
	}

	hs := &http.Server{
		Addr:         s.cfg.HTTPListenAddr,
		Handler:      s.buildHandler(),
		ReadTimeout:  30 * time.Second,
		WriteTimeout: time.Duration(s.cfg.RequestTimeoutSec+10) * time.Second,
		IdleTimeout:  120 * time.Second,
	}

	serveErr := make(chan error, 1)
	go func() {
		s.logger.Info().Str("addr", hs.Addr).Msg("starting HTTP server")
		serveErr <- hs.ListenAndServe()
	}()

	select {
	case err := <-serveErr:
		return fmt.Errorf("HTTP server: %w", err)
	case <-ctx.Done():
	}

	s.logger.Info().Msg("shutting down proof-service")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := hs.Shutdown(shutdownCtx); err != nil {
		s.logger.Error().Err(err).Msg("failed to shutdown HTTP server gracefully")
	}
	s.logger.Info().Msg("proof-service stopped")
	return nil
}
