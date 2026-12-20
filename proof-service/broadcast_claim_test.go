package proofservice

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/btcq-org/qbtc/common"
	"github.com/btcq-org/qbtc/proof-service/config"
	"github.com/btcq-org/qbtc/proof-service/metrics"
	qbtctypes "github.com/btcq-org/qbtc/x/qbtc/types"
	"github.com/btcq-org/qbtc/x/qbtc/zk"
	"github.com/btcq-org/qbtc/x/qbtc/zk/zktest"
	"github.com/btcsuite/btcd/btcec/v2"
	sdk "github.com/cosmos/cosmos-sdk/types"
	"github.com/rs/zerolog"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const testChainID = "qbtc-1"

// stubVerifier records the inputs it was asked to verify.
type stubVerifier struct {
	err    error
	called bool
	params zk.VerificationParams
}

func (v *stubVerifier) VerifyProof(_ []byte, params zk.VerificationParams) error {
	v.called = true
	v.params = params
	return v.err
}

// stubChain serves UTXOs from a map and records the claim it broadcasts.
type stubChain struct {
	utxos        map[qbtctypes.UTXORef]qbtctypes.UTXO
	queryErr     error
	broadcastErr error
	broadcast    *qbtctypes.MsgClaimWithProof
}

func (c *stubChain) UTXO(_ context.Context, ref qbtctypes.UTXORef) (*qbtctypes.UTXO, error) {
	if c.queryErr != nil {
		return nil, c.queryErr
	}
	utxo, ok := c.utxos[ref]
	if !ok {
		return nil, status.Error(codes.NotFound, "UTXO not found")
	}
	return &utxo, nil
}

func (c *stubChain) BroadcastClaim(_ context.Context, msg *qbtctypes.MsgClaimWithProof) (string, string, error) {
	claim := *msg
	c.broadcast = &claim
	if c.broadcastErr != nil {
		return "", "", c.broadcastErr
	}
	return "ABCDEF", "qbtc1service", nil
}

func (c *stubChain) Close() {}

func testAddr(b byte) string {
	addr, err := sdk.Bech32ifyAddressBytes(common.AccountAddressPrefix, bytesOf(b, 20))
	if err != nil {
		panic(err)
	}
	return addr
}

func bytesOf(b byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
}

func testTxid(b byte) string { return hex.EncodeToString(bytesOf(b, 32)) }

// testClaim returns a well-formed claim for a P2WPKH address, and that address.
func testClaim(t *testing.T) (*qbtctypes.MsgClaimWithProof, string) {
	t.Helper()
	_, pub := btcec.PrivKeyFromBytes(testPrivKeyBytes)
	address := zktest.P2WPKHAddress(pub)
	return &qbtctypes.MsgClaimWithProof{
		Claimer:          testAddr(1),
		Receiver:         testAddr(2),
		Referrer:         testAddr(3),
		BitcoinAddress:   address,
		Utxos:            []qbtctypes.UTXORef{{Txid: testTxid(0xaa), Vout: 0}, {Txid: testTxid(0xbb), Vout: 1}},
		Proof:            hex.EncodeToString(zktest.WellFormedProof(zk.ClaimCircuitNbCommitments)),
		PubKeyHashSha256: hex.EncodeToString(bytesOf(0x11, 32)),
	}, address
}

func testService(v proofVerifier, chain claimBroadcaster) *Service {
	cfg := *config.DefaultConfig()
	cfg.ChainID = testChainID
	return &Service{
		cfg:         cfg,
		logger:      zerolog.Nop(),
		verifier:    v,
		broadcaster: chain,
		metrics:     metrics.NewMetrics(),
	}
}

func unspent(address string) qbtctypes.UTXO {
	return qbtctypes.UTXO{
		Amount:         1000,
		EntitledAmount: 1000,
		ScriptPubKey:   &qbtctypes.ScriptPubKeyResult{Address: address},
	}
}

func TestSubmitClaim_Broadcasts(t *testing.T) {
	msg, address := testClaim(t)
	msg.Broadcaster = testAddr(9) // a caller's broadcaster is not used
	v := &stubVerifier{}
	chain := &stubChain{utxos: map[qbtctypes.UTXORef]qbtctypes.UTXO{
		msg.Utxos[0]: unspent(address),
	}}

	resp, code, errResp := testService(v, chain).submitClaim(context.Background(), msg)
	if errResp != nil {
		t.Fatalf("unexpected error %d: %+v", code, errResp)
	}

	want := zk.VerificationParams{
		ChainID:        testChainID,
		BitcoinAddress: address,
		QBTCAddress:    msg.Receiver,
		Referrer:       msg.Referrer,
	}
	copy(want.PubKeyHashSHA256[:], bytesOf(0x11, 32))
	if v.params != want {
		t.Errorf("verified with %+v, want %+v", v.params, want)
	}
	if chain.broadcast == nil || chain.broadcast.Broadcaster != "" {
		t.Errorf("claim must reach the broadcaster without the caller's broadcaster, got %+v", chain.broadcast)
	}
	if msg.Broadcaster != testAddr(9) {
		t.Errorf("request was modified")
	}
	if resp.TxHash != "ABCDEF" || resp.Broadcaster != "qbtc1service" || resp.Destination != msg.Receiver {
		t.Errorf("unexpected response %+v", resp)
	}
	if len(resp.ClaimableUTXOs) != 1 || resp.ClaimableUTXOs[0] != msg.Utxos[0] {
		t.Errorf("claimable UTXOs = %v, want only %v", resp.ClaimableUTXOs, msg.Utxos[0])
	}
}

func TestSubmitClaim_Rejects(t *testing.T) {
	tests := []struct {
		name       string
		edit       func(msg *qbtctypes.MsgClaimWithProof, address string, v *stubVerifier, chain *stubChain, svc *Service)
		wantStatus int
		wantCode   string
		wantDetail string
		verified   bool
	}{
		{
			name: "broadcasting not configured",
			edit: func(_ *qbtctypes.MsgClaimWithProof, _ string, _ *stubVerifier, _ *stubChain, svc *Service) {
				svc.broadcaster = nil
			},
			wantStatus: http.StatusBadRequest,
			wantCode:   "BROADCAST_NOT_CONFIGURED",
		},
		{
			name: "missing proof",
			edit: func(msg *qbtctypes.MsgClaimWithProof, _ string, _ *stubVerifier, _ *stubChain, _ *Service) {
				msg.Proof = ""
			},
			wantStatus: http.StatusBadRequest,
			wantCode:   "INVALID_REQUEST",
			wantDetail: "proof data is required",
		},
		{
			name: "referrer is the destination",
			edit: func(msg *qbtctypes.MsgClaimWithProof, _ string, _ *stubVerifier, _ *stubChain, _ *Service) {
				msg.Referrer = msg.Receiver
			},
			wantStatus: http.StatusBadRequest,
			wantCode:   "INVALID_REQUEST",
			wantDetail: "referrer cannot be the claim destination",
		},
		{
			name: "non-canonical bitcoin address",
			edit: func(msg *qbtctypes.MsgClaimWithProof, _ string, _ *stubVerifier, _ *stubChain, _ *Service) {
				msg.BitcoinAddress = strings.ToUpper(msg.BitcoinAddress)
			},
			wantStatus: http.StatusBadRequest,
			wantCode:   "INVALID_REQUEST",
			wantDetail: "exactly as stored",
		},
		{
			name: "proof does not verify",
			edit: func(_ *qbtctypes.MsgClaimWithProof, _ string, v *stubVerifier, _ *stubChain, _ *Service) {
				v.err = errors.New("proof verification failed")
			},
			wantStatus: http.StatusUnprocessableEntity,
			wantCode:   "PROOF_INVALID",
			wantDetail: "proof verification failed",
			verified:   true,
		},
		{
			name: "no listed UTXO is claimable",
			edit: func(msg *qbtctypes.MsgClaimWithProof, address string, _ *stubVerifier, chain *stubChain, _ *Service) {
				claimed := unspent(address)
				claimed.EntitledAmount = 0
				chain.utxos[msg.Utxos[0]] = claimed
				chain.utxos[msg.Utxos[1]] = unspent("bc1qother")
			},
			wantStatus: http.StatusUnprocessableEntity,
			wantCode:   "NO_CLAIMABLE_UTXO",
			wantDetail: "is already claimed; ",
			verified:   true,
		},
		{
			name:       "UTXOs not on chain",
			edit:       func(*qbtctypes.MsgClaimWithProof, string, *stubVerifier, *stubChain, *Service) {},
			wantStatus: http.StatusUnprocessableEntity,
			wantCode:   "NO_CLAIMABLE_UTXO",
			wantDetail: "not found",
			verified:   true,
		},
		{
			name: "chain unreachable",
			edit: func(_ *qbtctypes.MsgClaimWithProof, _ string, _ *stubVerifier, chain *stubChain, _ *Service) {
				chain.queryErr = status.Error(codes.Unavailable, "connection refused")
			},
			wantStatus: http.StatusBadGateway,
			wantCode:   "CHAIN_UNAVAILABLE",
			verified:   true,
		},
		{
			name: "chain rejects claim",
			edit: func(msg *qbtctypes.MsgClaimWithProof, address string, _ *stubVerifier, chain *stubChain, _ *Service) {
				chain.utxos[msg.Utxos[0]] = unspent(address)
				chain.broadcastErr = fmt.Errorf("gas simulation failed: %w: not enough confirmations", ErrClaimRejected)
			},
			wantStatus: http.StatusUnprocessableEntity,
			wantCode:   "CLAIM_REJECTED",
			wantDetail: "not enough confirmations",
			verified:   true,
		},
		{
			name: "broadcast fails",
			edit: func(msg *qbtctypes.MsgClaimWithProof, address string, _ *stubVerifier, chain *stubChain, _ *Service) {
				chain.utxos[msg.Utxos[0]] = unspent(address)
				chain.broadcastErr = errors.New("broadcast rpc failed")
			},
			wantStatus: http.StatusBadGateway,
			wantCode:   "BROADCAST_FAILED",
			verified:   true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			msg, address := testClaim(t)
			v := &stubVerifier{}
			chain := &stubChain{utxos: map[qbtctypes.UTXORef]qbtctypes.UTXO{}}
			svc := testService(v, chain)
			tc.edit(msg, address, v, chain, svc)

			resp, code, errResp := svc.submitClaim(context.Background(), msg)
			if resp != nil || errResp == nil {
				t.Fatalf("expected an error, got %+v", resp)
			}
			if code != tc.wantStatus || errResp.Code != tc.wantCode {
				t.Fatalf("got %d %s, want %d %s: %+v", code, errResp.Code, tc.wantStatus, tc.wantCode, errResp)
			}
			if !strings.Contains(errResp.Details, tc.wantDetail) {
				t.Errorf("details %q do not mention %q", errResp.Details, tc.wantDetail)
			}
			if v.called != tc.verified {
				t.Errorf("proof verified = %v, want %v", v.called, tc.verified)
			}
			if tc.wantCode != "CLAIM_REJECTED" && tc.wantCode != "BROADCAST_FAILED" && chain.broadcast != nil {
				t.Errorf("claim was broadcast")
			}
		})
	}
}

func TestHandleBroadcast_HTTP(t *testing.T) {
	msg, address := testClaim(t)
	chain := &stubChain{utxos: map[qbtctypes.UTXORef]qbtctypes.UTXO{msg.Utxos[1]: unspent(address)}}
	svc := testService(&stubVerifier{}, chain)
	handler := svc.buildHandler()

	// Encoded as 'zkprover prove' writes it.
	body, err := json.MarshalIndent(msg, "", "  ")
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name       string
		body       string
		wantStatus int
		wantBody   string
	}{
		{"zkprover output", string(body), http.StatusOK, `"tx_hash":"ABCDEF"`},
		{"unknown field", `{"chain_id":"qbtc-1"}`, http.StatusBadRequest, "zkprover prove"},
		{"not JSON", `proof`, http.StatusBadRequest, "INVALID_REQUEST"},
		{"over the size cap", `{"proof":"` + strings.Repeat("0", int(svc.cfg.MaxRequestBytes)) + `"}`, http.StatusRequestEntityTooLarge, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/broadcast", strings.NewReader(tc.body)))
			if rec.Code != tc.wantStatus {
				t.Fatalf("status %d, want %d: %s", rec.Code, tc.wantStatus, rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), tc.wantBody) {
				t.Errorf("body %s does not contain %s", rec.Body.String(), tc.wantBody)
			}
		})
	}
}
