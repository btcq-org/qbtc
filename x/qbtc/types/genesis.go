package types

import (
	"bytes"
	"crypto/sha256"
	"fmt"

	"github.com/btcq-org/qbtc/x/qbtc/zk"
	"github.com/btcsuite/btcd/blockchain"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/wire"
	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/plonk"
	sdk "github.com/cosmos/cosmos-sdk/types"
)

// MinVerifyingKeySize is the minimum valid verifying key size.
// A valid PLONK verifying key for BN254 is typically tens of kilobytes.
// Empirically, even a minimal circuit (1 constraint) produces a VK of ~34KB.
// We set a conservative lower bound to catch obviously truncated/invalid keys.
const MinVerifyingKeySize = 1024

// MaxVerifyingKeySize is the maximum allowed verifying key size (1MB).
// This prevents DoS via oversized VK in genesis.
const MaxVerifyingKeySize = 1024 * 1024

// DefaultGenesis returns the default genesis state
func DefaultGenesis() *GenesisState {
	return &GenesisState{}
}

// Validate performs basic genesis state validation returning an error upon any
// failure.
func (gs GenesisState) Validate() error {
	// Validate ZK verifying key if present
	if len(gs.ZkVerifyingKey) > 0 {
		if err := ValidateVerifyingKey(gs.ZkVerifyingKey); err != nil {
			return fmt.Errorf("invalid zk_verifying_key: %w", err)
		}
	}

	if err := gs.ValidateStringParams(); err != nil {
		return err
	}
	if err := gs.ValidateUtxos(); err != nil {
		return err
	}
	for i, hash := range gs.UtxoChunkHashes {
		if len(hash) != sha256.Size {
			return fmt.Errorf("utxo_chunk_hashes[%d] is %d bytes, want %d", i, len(hash), sha256.Size)
		}
	}
	if err := gs.ValidateUtxoSource(); err != nil {
		return err
	}

	if err := gs.validateBtcAnchor(); err != nil {
		return err
	}

	if err := gs.validateReferralStats(); err != nil {
		return err
	}

	return nil
}

// ValidateUtxos checks that every inline genesis UTXO has a canonical txid
// and that no two share a key. InitGenesis runs it too, because InitChain
// does not run ValidateGenesis.
func (gs GenesisState) ValidateUtxos() error {
	seen := make(map[string]bool, len(gs.Utxos))
	for i, utxo := range gs.Utxos {
		if utxo == nil {
			return fmt.Errorf("utxos[%d] is empty", i)
		}
		if err := ValidateTxid(utxo.Txid); err != nil {
			return fmt.Errorf("utxos[%d]: %w", i, err)
		}
		key := utxo.GetKey()
		if seen[key] {
			return fmt.Errorf("utxos[%d]: duplicate UTXO %s", i, key)
		}
		seen[key] = true
	}
	return nil
}

// ValidateUtxoSource checks that the genesis has its UTXOs inline or in a
// snapshot file, not both. An exported state lists every UTXO inline: the
// claimed ones with no entitlement left, the spent ones gone. The snapshot the
// chain started from, loaded on top of it, would write the original rows back,
// and each could be claimed a second time.
func (gs GenesisState) ValidateUtxoSource() error {
	if len(gs.Utxos) > 0 && len(gs.UtxoChunkHashes) > 0 {
		return fmt.Errorf("genesis has %d inline utxos and %d utxo_chunk_hashes: a genesis takes its UTXOs from one or the other; "+
			"an exported state is complete and must not be given a snapshot file", len(gs.Utxos), len(gs.UtxoChunkHashes))
	}
	return nil
}

// validateReferralStats checks every entry names a distinct valid address.
func (gs GenesisState) validateReferralStats() error {
	seen := make(map[string]bool, len(gs.ReferralStats))
	for i, stats := range gs.ReferralStats {
		addr, err := sdk.AccAddressFromBech32(stats.Address)
		if err != nil {
			return fmt.Errorf("referral_stats[%d]: invalid address %q: %w", i, stats.Address, err)
		}
		if seen[string(addr)] {
			return fmt.Errorf("referral_stats[%d]: duplicate address %s", i, stats.Address)
		}
		seen[string(addr)] = true
	}
	return nil
}

// ValidateVerifyingKey validates that the verifying key bytes are well-formed.
// This ensures the VK can be deserialized, is within size bounds, was set up
// from the Hermez Powers of Tau, and has the claim circuit's public inputs.
func ValidateVerifyingKey(vkBytes []byte) error {
	// Check size bounds
	if len(vkBytes) < MinVerifyingKeySize {
		return fmt.Errorf("verifying key too small: %d bytes (min %d)", len(vkBytes), MinVerifyingKeySize)
	}
	if len(vkBytes) > MaxVerifyingKeySize {
		return fmt.Errorf("verifying key too large: %d bytes (max %d)", len(vkBytes), MaxVerifyingKeySize)
	}

	// Attempt to deserialize to validate format
	vk := plonk.NewVerifyingKey(ecc.BN254)
	_, err := vk.ReadFrom(bytes.NewReader(vkBytes))
	if err != nil {
		return fmt.Errorf("failed to deserialize verifying key: %w", err)
	}

	// Reject keys from the unsafe test SRS or with the wrong number of public inputs
	return zk.ValidateClaimVerifyingKey(vk)
}

// validateBtcAnchor checks the anchor header against Bitcoin mainnet's
// proof-of-work limit. A chain that processes Bitcoin blocks
// (btc_initial_height > 0) needs an anchor, or the first block could link to
// anything.
func (gs GenesisState) validateBtcAnchor() error {
	if len(gs.BtcAnchorHeader) == 0 {
		if gs.BtcInitialHeight > 0 {
			return fmt.Errorf("btc_anchor_header is required when btc_initial_height is set")
		}
		return nil
	}
	if gs.BtcInitialHeight == 0 {
		return fmt.Errorf("btc_initial_height is required with btc_anchor_header")
	}
	var header wire.BlockHeader
	if len(gs.BtcAnchorHeader) != BtcHeaderSize {
		return fmt.Errorf("btc_anchor_header is %d bytes, want %d", len(gs.BtcAnchorHeader), BtcHeaderSize)
	}
	if err := header.Deserialize(bytes.NewReader(gs.BtcAnchorHeader)); err != nil {
		return fmt.Errorf("invalid btc_anchor_header: %w", err)
	}
	hash := header.BlockHash()
	target := blockchain.CompactToBig(header.Bits)
	if target.Sign() <= 0 || target.Cmp(chaincfg.MainNetParams.PowLimit) > 0 || blockchain.HashToBig(&hash).Cmp(target) > 0 {
		return fmt.Errorf("btc_anchor_header %s does not meet its proof-of-work target", hash)
	}
	// The period start is the timestamp of the first block of the anchor's
	// difficulty period. When the anchor is that block, the two are equal.
	// For any other anchor only zero is refused. The period start can be
	// later than the anchor's timestamp: Bitcoin lets a block's timestamp go
	// back to just above the median of the 11 blocks before it, and the chain
	// exports such a tip as its anchor.
	if gs.BtcAnchorPeriodStartTime == 0 {
		return fmt.Errorf("btc_anchor_period_start_time must be set")
	}
	blocksPerRetarget := uint64(chaincfg.MainNetParams.TargetTimespan / chaincfg.MainNetParams.TargetTimePerBlock)
	if (gs.BtcInitialHeight-1)%blocksPerRetarget == 0 && int64(gs.BtcAnchorPeriodStartTime) != header.Timestamp.Unix() {
		return fmt.Errorf("btc_anchor_period_start_time must be the anchor's timestamp when the anchor starts a difficulty period")
	}
	return nil
}

// ValidateStringParams checks that each string param is a known key, set
// once, with an empty value or a valid address.
func (gs GenesisState) ValidateStringParams() error {
	seen := make(map[string]bool, len(gs.StringParams))
	for _, p := range gs.StringParams {
		if err := ValidateStringParam(p.Key, p.Value); err != nil {
			return err
		}
		if seen[p.Key] {
			return fmt.Errorf("string param %q is set twice", p.Key)
		}
		seen[p.Key] = true
	}
	return nil
}
