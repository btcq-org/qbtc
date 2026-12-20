package proofservice

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"sync"
	"sync/atomic"

	"github.com/btcq-org/qbtc/common"
	"github.com/btcq-org/qbtc/proof-service/config"
	qbtctypes "github.com/btcq-org/qbtc/x/qbtc/types"
	cmtmldsa65 "github.com/cometbft/cometbft/crypto/mldsa65"
	"github.com/cosmos/cosmos-sdk/client"
	"github.com/cosmos/cosmos-sdk/codec"
	codectypes "github.com/cosmos/cosmos-sdk/codec/types"
	"github.com/cosmos/cosmos-sdk/crypto/keys/mldsa65"
	cryptotypes "github.com/cosmos/cosmos-sdk/crypto/types"
	"github.com/cosmos/cosmos-sdk/std"
	sdk "github.com/cosmos/cosmos-sdk/types"
	sdktx "github.com/cosmos/cosmos-sdk/types/tx"
	txsigning "github.com/cosmos/cosmos-sdk/types/tx/signing"
	authsigning "github.com/cosmos/cosmos-sdk/x/auth/signing"
	authtx "github.com/cosmos/cosmos-sdk/x/auth/tx"
	authtypes "github.com/cosmos/cosmos-sdk/x/auth/types"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

// gasAdjustment is the multiplier applied to the simulated gas usage.
const gasAdjustment = 1.5

// keyEntry holds a private key and its derived bech32 address.
// mu serializes the fetch/sign/broadcast sequence so concurrent requests
// using the same key cannot read the same account sequence.
type keyEntry struct {
	mu       sync.Mutex
	privKey  cryptotypes.PrivKey
	fromAddr string
}

// Broadcaster signs and broadcasts MsgClaimWithProof transactions to the qbtc chain.
// Multiple signing keys are supported and selected in round-robin order.
type Broadcaster struct {
	keys     []*keyEntry
	counter  atomic.Uint64
	chainID  string
	grpcConn *grpc.ClientConn
	txConfig client.TxConfig
	cdc      codec.Codec
}

// NewBroadcaster creates a Broadcaster from the service config.
// Returns nil, nil when broadcasting is not configured (missing addr or keys).
func NewBroadcaster(cfg config.Config) (*Broadcaster, error) {
	if cfg.BroadcastGRPCAddr == "" || len(cfg.BroadcastPrivKeyHexList) == 0 {
		return nil, nil
	}

	// Decode all private keys (ML-DSA-65, 4032 bytes / 8064 hex chars).
	keys := make([]*keyEntry, 0, len(cfg.BroadcastPrivKeyHexList))
	for i, hexKey := range cfg.BroadcastPrivKeyHexList {
		privKeyBytes, err := hex.DecodeString(hexKey)
		if err != nil {
			return nil, fmt.Errorf("broadcast_priv_key_hex_list[%d]: invalid hex: %w", i, err)
		}
		privKey, err := mldsa65.NewPrivateKeyFromBytes(privKeyBytes)
		if err != nil {
			return nil, fmt.Errorf("broadcast_priv_key_hex_list[%d]: expected %d bytes (%d hex chars) for ml_dsa_65, got %d bytes: %w", i, cmtmldsa65.PrivKeySize, 2*cmtmldsa65.PrivKeySize, len(privKeyBytes), err)
		}
		fromAddr, err := sdk.Bech32ifyAddressBytes(common.AccountAddressPrefix, privKey.PubKey().Address())
		if err != nil {
			return nil, fmt.Errorf("broadcast_priv_key_hex_list[%d]: failed to derive address: %w", i, err)
		}
		keys = append(keys, &keyEntry{
			privKey:  cryptotypes.PrivKey(&privKey),
			fromAddr: fromAddr,
		})
	}

	// Set up codec and tx config
	registry := codectypes.NewInterfaceRegistry()
	std.RegisterInterfaces(registry)
	qbtctypes.RegisterInterfaces(registry)
	cdc := codec.NewProtoCodec(registry)
	txConfig := authtx.NewTxConfig(cdc, authtx.DefaultSignModes)

	// Connect to gRPC node
	conn, err := grpc.NewClient(cfg.BroadcastGRPCAddr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return nil, fmt.Errorf("failed to connect to gRPC node at %s: %w", cfg.BroadcastGRPCAddr, err)
	}

	return &Broadcaster{
		keys:     keys,
		chainID:  cfg.ChainID,
		grpcConn: conn,
		txConfig: txConfig,
		cdc:      cdc,
	}, nil
}

// FromAddresses returns the bech32 addresses of all configured signing keys.
func (b *Broadcaster) FromAddresses() []string {
	addrs := make([]string, len(b.keys))
	for i, k := range b.keys {
		addrs[i] = k.fromAddr
	}
	return addrs
}

// nextKey returns the next signing key in round-robin order.
func (b *Broadcaster) nextKey() *keyEntry {
	idx := b.counter.Add(1) - 1
	return b.keys[idx%uint64(len(b.keys))]
}

// Close releases the underlying gRPC connection.
func (b *Broadcaster) Close() {
	_ = b.grpcConn.Close()
}

// ErrClaimRejected marks a claim the chain refused, in simulation or in
// CheckTx, as opposed to a failure to reach the chain or to sign.
var ErrClaimRejected = errors.New("claim rejected by chain")

// BroadcastClaim signs and broadcasts msg with the next signing key in
// round-robin order, which it names as the claim's broadcaster; the
// broadcaster is not part of the proof, so any key may submit it. msg is not
// modified. Gas is estimated via simulation, which runs the chain's claim
// checks and verifies the proof against the verifying key in chain state. No
// fee is required. Returns the transaction hash and the broadcaster address.
// An error wrapping ErrClaimRejected means the chain refused the claim.
func (b *Broadcaster) BroadcastClaim(ctx context.Context, msg *qbtctypes.MsgClaimWithProof) (txHash, broadcaster string, err error) {
	key := b.nextKey()
	key.mu.Lock()
	defer key.mu.Unlock()

	claim := *msg
	claim.Broadcaster = key.fromAddr

	// Fetch account number and sequence from chain
	accountNum, seq, err := b.fetchAccountInfo(ctx, key.fromAddr)
	if err != nil {
		return "", "", fmt.Errorf("failed to fetch account info for %s: %w", key.fromAddr, err)
	}

	// Build tx with zero gas for simulation
	txBuilder := b.txConfig.NewTxBuilder()
	if err := txBuilder.SetMsgs(&claim); err != nil {
		return "", "", fmt.Errorf("failed to set msgs: %w", err)
	}
	txBuilder.SetGasLimit(0)

	// Sign with zero gas to get valid tx bytes for simulation
	if err := b.signTx(ctx, key, txBuilder, accountNum, seq); err != nil {
		return "", "", fmt.Errorf("failed to sign tx for simulation: %w", err)
	}

	// Simulate to estimate gas
	gasLimit, err := b.simulateGas(ctx, txBuilder)
	if err != nil {
		return "", "", fmt.Errorf("gas simulation failed: %w", err)
	}

	// Rebuild and re-sign with the estimated gas limit
	txBuilder = b.txConfig.NewTxBuilder()
	if err := txBuilder.SetMsgs(&claim); err != nil {
		return "", "", fmt.Errorf("failed to set msgs: %w", err)
	}
	txBuilder.SetGasLimit(gasLimit)

	if err := b.signTx(ctx, key, txBuilder, accountNum, seq); err != nil {
		return "", "", fmt.Errorf("failed to sign tx: %w", err)
	}

	// Encode and broadcast
	txBytes, err := b.txConfig.TxEncoder()(txBuilder.GetTx())
	if err != nil {
		return "", "", fmt.Errorf("failed to encode tx: %w", err)
	}

	txClient := sdktx.NewServiceClient(b.grpcConn)
	broadcastResp, err := txClient.BroadcastTx(ctx, &sdktx.BroadcastTxRequest{
		TxBytes: txBytes,
		Mode:    sdktx.BroadcastMode_BROADCAST_MODE_SYNC,
	})
	if err != nil {
		return "", "", fmt.Errorf("broadcast rpc failed: %w", err)
	}
	if broadcastResp.TxResponse.Code != 0 {
		return "", "", fmt.Errorf("%w (code %d): %s", ErrClaimRejected, broadcastResp.TxResponse.Code, broadcastResp.TxResponse.RawLog)
	}

	return broadcastResp.TxResponse.TxHash, key.fromAddr, nil
}

// UTXO returns the chain's record of the UTXO ref names. A UTXO the chain
// does not hold is reported with a gRPC NotFound status.
func (b *Broadcaster) UTXO(ctx context.Context, ref qbtctypes.UTXORef) (*qbtctypes.UTXO, error) {
	resp, err := qbtctypes.NewQueryClient(b.grpcConn).UTXO(ctx, &qbtctypes.QueryUTXORequest{Txid: ref.Txid, Vout: ref.Vout})
	if err != nil {
		return nil, err
	}
	return &resp.Utxo, nil
}

// simulateGas encodes the current tx and calls the chain's Simulate RPC,
// returning the adjusted gas limit (simulated * gasAdjustment).
func (b *Broadcaster) simulateGas(ctx context.Context, txBuilder client.TxBuilder) (uint64, error) {
	txBytes, err := b.txConfig.TxEncoder()(txBuilder.GetTx())
	if err != nil {
		return 0, fmt.Errorf("failed to encode tx for simulation: %w", err)
	}

	txClient := sdktx.NewServiceClient(b.grpcConn)
	simResp, err := txClient.Simulate(ctx, &sdktx.SimulateRequest{TxBytes: txBytes})
	if err != nil {
		if isTransportError(err) {
			return 0, fmt.Errorf("simulate rpc failed: %w", err)
		}
		// The node ran the transaction and the ante handler or the message
		// handler refused it.
		return 0, fmt.Errorf("%w: %s", ErrClaimRejected, status.Convert(err).Message())
	}

	return uint64(math.Ceil(float64(simResp.GasInfo.GasUsed) * gasAdjustment)), nil
}

// isTransportError reports whether err means the node was not reached or did
// not answer, rather than that it ran the request and refused it.
func isTransportError(err error) bool {
	switch status.Code(err) {
	case codes.Unavailable, codes.DeadlineExceeded, codes.Canceled, codes.ResourceExhausted:
		return true
	}
	return false
}

// fetchAccountInfo retrieves the account number and sequence for the given address.
func (b *Broadcaster) fetchAccountInfo(ctx context.Context, addr string) (accountNum, seq uint64, err error) {
	authClient := authtypes.NewQueryClient(b.grpcConn)
	resp, err := authClient.Account(ctx, &authtypes.QueryAccountRequest{Address: addr})
	if err != nil {
		return 0, 0, err
	}

	var account authtypes.BaseAccount
	if err := b.cdc.Unmarshal(resp.Account.Value, &account); err != nil {
		return 0, 0, fmt.Errorf("failed to unmarshal account: %w", err)
	}
	return account.AccountNumber, account.Sequence, nil
}

// signTx signs the tx builder in-place with the given key.
func (b *Broadcaster) signTx(ctx context.Context, key *keyEntry, txBuilder client.TxBuilder, accountNum, seq uint64) error {
	// Set empty signature first so the tx bytes are well-formed for sign-byte derivation.
	emptySig := txsigning.SignatureV2{
		PubKey: key.privKey.PubKey(),
		Data: &txsigning.SingleSignatureData{
			SignMode:  txsigning.SignMode_SIGN_MODE_DIRECT,
			Signature: nil,
		},
		Sequence: seq,
	}
	if err := txBuilder.SetSignatures(emptySig); err != nil {
		return err
	}

	signerData := authsigning.SignerData{
		Address:       key.fromAddr,
		ChainID:       b.chainID,
		AccountNumber: accountNum,
		Sequence:      seq,
		PubKey:        key.privKey.PubKey(),
	}

	signBytes, err := authsigning.GetSignBytesAdapter(
		ctx,
		b.txConfig.SignModeHandler(),
		txsigning.SignMode_SIGN_MODE_DIRECT,
		signerData,
		txBuilder.GetTx(),
	)
	if err != nil {
		return fmt.Errorf("failed to get sign bytes: %w", err)
	}

	signature, err := key.privKey.Sign(signBytes)
	if err != nil {
		return fmt.Errorf("failed to sign: %w", err)
	}

	realSig := txsigning.SignatureV2{
		PubKey: key.privKey.PubKey(),
		Data: &txsigning.SingleSignatureData{
			SignMode:  txsigning.SignMode_SIGN_MODE_DIRECT,
			Signature: signature,
		},
		Sequence: seq,
	}
	return txBuilder.SetSignatures(realSig)
}
