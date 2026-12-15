package keeper

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"

	errorsmod "cosmossdk.io/errors"
	"cosmossdk.io/log/v2"
	storetypes "github.com/cosmos/cosmos-sdk/store/v2/types"
	sdk "github.com/cosmos/cosmos-sdk/types"
	sdkerror "github.com/cosmos/cosmos-sdk/types/errors"

	"github.com/btcq-org/qbtc/constants"
	"github.com/btcq-org/qbtc/x/qbtc/types"
	"github.com/btcq-org/qbtc/x/qbtc/zk"
)

// resolvedClaim is what a MsgClaimWithProof is checked against: the Bitcoin
// address it names and the destination the proof must name.
type resolvedClaim struct {
	btcAddress      string
	recipient       sdk.AccAddress
	recipientBech32 string
	referrer        sdk.AccAddress // nil without a referrer
	proof           []byte
	params          zk.VerificationParams
}

// resolveClaim runs the state checks of a claim, without the proof: claims
// are enabled, the verifier is loaded, and one of the referenced UTXOs is at
// the claim's Bitcoin address, unclaimed and has enough confirmations. The
// proof must cover that address. The ante handler and the message handler
// both use it, so they check the same thing.
func (k Keeper) resolveClaim(ctx sdk.Context, msg *types.MsgClaimWithProof) (*resolvedClaim, error) {
	if k.GetConfig(ctx, constants.ClaimWithProofDisabled) > 0 {
		return nil, sdkerror.ErrInvalidRequest.Wrap("ClaimWithProof feature is disabled")
	}
	if err := k.requireUtxoSnapshotLoaded(ctx); err != nil {
		return nil, err
	}
	// BeginBlock loads the verifier, but CheckTx can run before the first
	// block after a restart.
	if err := k.EnsureZKVerifierInitialized(ctx); err != nil {
		return nil, sdkerror.ErrInvalidRequest.Wrapf("ZK verifier not initialized: %v", err)
	}
	if !zk.IsVerifierInitialized() {
		return nil, sdkerror.ErrInvalidRequest.Wrap("ZK verifier not initialized")
	}

	claimerAddr, err := sdk.AccAddressFromBech32(msg.Claimer)
	if err != nil {
		return nil, sdkerror.ErrInvalidAddress.Wrapf("invalid claimer address: %v", err)
	}
	// The receiver overrides the claimer when set.
	claim := &resolvedClaim{recipient: claimerAddr, recipientBech32: msg.Claimer}
	if msg.Receiver != "" {
		receiverAddr, err := sdk.AccAddressFromBech32(msg.Receiver)
		if err != nil {
			return nil, sdkerror.ErrInvalidAddress.Wrapf("invalid receiver address: %v", err)
		}
		claim.recipient = receiverAddr
		claim.recipientBech32 = msg.Receiver
	}
	// The optional referrer; ValidateBasic has checked it is canonical and not
	// the destination.
	if msg.Referrer != "" {
		claim.referrer, err = sdk.AccAddressFromBech32(msg.Referrer)
		if err != nil {
			return nil, sdkerror.ErrInvalidAddress.Wrapf("invalid referrer address: %v", err)
		}
	}

	claim.btcAddress, err = k.ClaimBitcoinAddress(ctx, msg)
	if err != nil {
		return nil, err
	}

	claim.proof, err = hex.DecodeString(msg.Proof)
	if err != nil {
		return nil, sdkerror.ErrInvalidRequest.Wrapf("proof verification failed: proof data is not valid hex: %v", err)
	}
	// The claimer supplies SHA256 of their SEC-compressed pubkey; the verifier
	// natively checks RIPEMD160 of it matches the UTXO's address. ValidateBasic
	// has already enforced the hex/length shape.
	pubKeyHashBytes, err := hex.DecodeString(msg.PubKeyHashSha256)
	if err != nil || len(pubKeyHashBytes) != sha256.Size {
		return nil, sdkerror.ErrInvalidRequest.Wrap("proof verification failed: pub_key_hash_sha256 is not 32 bytes of hex")
	}
	var pubKeyHashSHA256 [32]byte
	copy(pubKeyHashSHA256[:], pubKeyHashBytes)

	// The signed claim message names recipientBech32 as destination and
	// msg.Referrer as referrer, so the proof binds to where the coins actually
	// go and to who referred the claim.
	claim.params = zk.VerificationParams{
		ChainID:          ctx.ChainID(),
		BitcoinAddress:   claim.btcAddress,
		QBTCAddress:      claim.recipientBech32,
		Referrer:         msg.Referrer,
		PubKeyHashSHA256: pubKeyHashSHA256,
	}
	return claim, nil
}

// ClaimBitcoinAddress returns the Bitcoin address a claim names, after
// checking that the claim can still succeed: one of its UTXOs is at that
// address, unclaimed and has enough confirmations. The address comes from the
// message, not from the UTXOs, so it is the same every time a claim is
// checked, and so is the validity of its proof.
func (k Keeper) ClaimBitcoinAddress(ctx sdk.Context, msg *types.MsgClaimWithProof) (string, error) {
	minConfirmations := k.GetConfig(ctx, constants.MinUtxoConfirmationBlocks)
	lastProcessedBlock, err := k.GetLastProcessedBlock(ctx)
	if err != nil {
		return "", sdkerror.ErrUnknownRequest.Wrapf("failed to get last processed block: %v", err)
	}
	if _, err := zk.BitcoinAddressToHash160(msg.BitcoinAddress); err != nil {
		return "", sdkerror.ErrInvalidAddress.Wrapf("invalid bitcoin address: %v", err)
	}

	for _, utxoRef := range msg.Utxos {
		utxo, err := k.Utxoes.Get(ctx, getUTXOKey(utxoRef.Txid, utxoRef.Vout))
		if err != nil {
			continue // Skip non-existent UTXOs
		}
		if claimableAt(utxo, msg.BitcoinAddress, minConfirmations, lastProcessedBlock) {
			return msg.BitcoinAddress, nil
		}
	}
	return "", sdkerror.ErrInvalidRequest.Wrapf("no valid claimable UTXOs found at Bitcoin address %s", msg.BitcoinAddress)
}

// claimableAt reports whether utxo is at address, unclaimed and has reached
// the minimum confirmation threshold.
func claimableAt(utxo types.UTXO, address string, minConfirmations int64, lastProcessedBlock uint64) bool {
	if utxo.EntitledAmount == 0 {
		return false
	}
	if utxo.ScriptPubKey == nil || utxo.ScriptPubKey.Address != address {
		return false
	}
	return minConfirmations <= 0 || utxo.BlockHeight == 0 || lastProcessedBlock >= utxo.BlockHeight+uint64(minConfirmations)
}

// verifyClaimProof verifies the claim's PLONK proof.
func verifyClaimProof(claim *resolvedClaim) error {
	if err := zk.VerifyProofGlobal(claim.proof, claim.params); err != nil {
		return sdkerror.ErrInvalidRequest.Wrapf("proof verification failed: %v", err)
	}
	return nil
}

// dryRunClaim runs the message handler on a copy of the state and drops the
// result. It fails if the handler would fail after the ante handler, as for a
// destination the bank refuses to send to, or a claim that runs out of gas.
//
// The handler gets the gas the transaction has left, which is the gas it has
// in a block: ClaimProofDecorator is the last ante decorator and the post
// handler charges nothing. CheckTx has also read PendingClaimAddresses, so
// it leaves the handler slightly less gas than a block does. The gas is
// metered separately and not charged to the transaction, whose limit pays for
// one execution. The copy logs nothing, so a dry run does not log a claim.
func (k *Keeper) dryRunClaim(ctx sdk.Context, claim *resolvedClaim, msg *types.MsgClaimWithProof) (err error) {
	dryCtx, _ := ctx.CacheContext()
	gasLeft := ctx.GasMeter().GasRemaining()
	dryCtx = withVerifiedClaim(dryCtx, claim).
		WithGasMeter(storetypes.NewGasMeter(gasLeft)).
		WithLogger(log.NewNopLogger())
	defer func() {
		r := recover()
		if r == nil {
			return
		}
		oog, ok := r.(storetypes.ErrorOutOfGas)
		if !ok {
			panic(r)
		}
		err = sdkerror.ErrOutOfGas.Wrapf("the claim would fail in its block: out of gas in location: %s; the handler has %d gas left",
			oog.Descriptor, gasLeft)
	}()
	if _, err := NewMsgServerImpl(k).ClaimWithProof(dryCtx, msg); err != nil {
		return errorsmod.Wrap(err, "the claim would fail in its block")
	}
	return nil
}

// verifiedClaimKey is the context key under which the ante handler records the
// claim whose proof it verified.
type verifiedClaimKey struct{}

// withVerifiedClaim records in ctx that claim's proof has been verified, so
// the message handler does not verify it a second time.
func withVerifiedClaim(ctx sdk.Context, claim *resolvedClaim) sdk.Context {
	return ctx.WithValue(verifiedClaimKey{}, claim.digest())
}

// isVerifiedClaim reports whether ctx records claim, with the same proof and
// verification inputs, as verified.
func isVerifiedClaim(ctx sdk.Context, claim *resolvedClaim) bool {
	digest, ok := ctx.Value(verifiedClaimKey{}).([sha256.Size]byte)
	return ok && digest == claim.digest()
}

// digest commits to the proof and every verification input.
func (c *resolvedClaim) digest() [sha256.Size]byte {
	h := sha256.New()
	for _, field := range [][]byte{
		c.proof,
		[]byte(c.params.ChainID),
		[]byte(c.params.BitcoinAddress),
		[]byte(c.params.QBTCAddress),
		[]byte(c.params.Referrer),
		c.params.PubKeyHashSHA256[:],
	} {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(field)))
		h.Write(n[:])
		h.Write(field)
	}
	var out [sha256.Size]byte
	copy(out[:], h.Sum(nil))
	return out
}

// ClaimProofDecorator verifies the proof of a free claim transaction in the
// ante handler, so CheckTx drops an invalid claim before it reaches a block,
// and a claim that fails leaves none of the ante handler's writes, such as
// the sequence increment, behind.
// It must run after signature verification.
//
//   - CheckTx, simulation and FinalizeBlock: the state checks and the proof.
//     FinalizeBlock cannot skip the proof, because a proposer can include
//     transactions that never went through an honest mempool. The message
//     handler then skips its own verification.
//   - ReCheckTx: the state checks only, so a claim whose UTXOs an earlier block
//     claimed leaves the mempool. The proof's validity cannot change: every
//     input of the verification is in the transaction, the Bitcoin address
//     included, or fixed for the chain (the chain ID and the verifying key).
//
// CheckTx and ReCheckTx also run the message handler on a copy of the state,
// with the gas the transaction has left (dryRunClaim). A claim can pass every
// check above and still fail in the message handler, as one whose destination
// the bank refuses to send to, or one that runs out of gas. In a block it
// would pay nothing, leave its UTXOs unclaimed and be valid again for the
// next block, so it is kept out of the mempool. FinalizeBlock does not repeat
// the dry run: the message handler runs right after it. This decorator must
// be the last one, so the dry run sees the gas the handler will have.
//
// The mempool holds one free claim per Bitcoin address, the address its proof
// covers. Copies of one valid claim sent under different broadcaster keys
// would all pass, but only the first can succeed, and the rest would fill
// blocks' claim cap. CheckTx and ReCheckTx look the address up in
// PendingClaimAddresses before verifying anything, so a copy costs a state
// read, not a proof verification, and record it once the claim passes. Only a
// claim with a valid proof is recorded, so no one can hold an address
// without a valid proof for it. The record lives in the mempool's copy of the state: an ante
// failure discards it, and every commit clears it. ReCheckTx then rebuilds it
// in mempool order, keeping the first claim of each address and evicting the
// rest.
//
// The proof does not bind which UTXOs a claim lists. Anyone who sees a claim
// can resend it, under another key, with only some of its UTXOs. The coins
// still go to the destination the proof names, but if the copy reaches a node
// first, that node rejects the full claim until the copy is in a block, and
// the owner has to send it again after that block for the remaining UTXOs.
//
// CheckTx and ReCheckTx turn away any transaction, a free claim or not, with
// more claim messages than MaxClaimsPerBlock, counting those nested in authz
// MsgExec. Such a transaction can never be in a block: PrepareProposal leaves
// it out, so it never pays its fee, keeps its sequence, and stays in the
// mempool. CometBFT selects the mempool's transactions by gas before the
// application filters them, so one declaring the block's max_gas would leave
// every proposal empty. ReCheckTx also evicts one past a cap that governance
// lowered.
//
// A claim is accepted only as the single message of a free claim transaction.
// The decorator rejects, in every mode, a transaction that carries a claim
// together with other messages or nested in authz MsgExec, and the message
// handler rejects a claim this decorator did not verify, such as one in a
// governance proposal. So a claim admitted through CheckTx is the only
// message of its transaction and has a valid proof for a distinct Bitcoin
// address, and every claim in a block costs at most the one verification run
// here. A proposer can still include a claim that never passed CheckTx:
// ProcessProposal counts it against MaxClaimsPerBlock, and FinalizeBlock runs
// this decorator, which verifies its proof and rejects it.
type ClaimProofDecorator struct {
	k *Keeper
}

func NewClaimProofDecorator(k *Keeper) ClaimProofDecorator {
	return ClaimProofDecorator{k: k}
}

func (d ClaimProofDecorator) AnteHandle(ctx sdk.Context, tx sdk.Tx, simulate bool, next sdk.AnteHandler) (sdk.Context, error) {
	msgs := tx.GetMsgs()
	claims := types.CountClaimMsgs(msgs)
	if claims == 0 {
		return next(ctx, tx, simulate)
	}
	// IsCheckTx is true in CheckTx and ReCheckTx, never in FinalizeBlock.
	if ctx.IsCheckTx() {
		if maxClaims := d.k.GetConfig(ctx, constants.MaxClaimsPerBlock); int64(claims) > maxClaims {
			return ctx, sdkerror.ErrInvalidRequest.Wrapf("transaction has %d claim messages, more than the %d a block takes", claims, maxClaims)
		}
	}
	msg, ok := msgs[0].(*types.MsgClaimWithProof)
	if len(msgs) != 1 || !ok {
		return ctx, sdkerror.ErrInvalidRequest.Wrap("a MsgClaimWithProof must be the only message of its transaction, not sent with other messages or nested in another message")
	}

	claim, err := d.k.resolveClaim(ctx, msg)
	if err != nil {
		return ctx, err
	}
	mempool := ctx.IsCheckTx() && !simulate
	if mempool {
		pending, err := d.k.PendingClaimAddresses.Has(ctx, claim.btcAddress)
		if err != nil {
			return ctx, err
		}
		if pending {
			return ctx, sdkerror.ErrInvalidRequest.Wrapf("a claim for Bitcoin address %s is already in the mempool; send this claim again after the next block", claim.btcAddress)
		}
	}
	if !ctx.IsReCheckTx() {
		if err := verifyClaimProof(claim); err != nil {
			return ctx, err
		}
		ctx = withVerifiedClaim(ctx, claim)
	}
	if mempool {
		if err := d.k.dryRunClaim(ctx, claim, msg); err != nil {
			return ctx, err
		}
		if err := d.k.PendingClaimAddresses.Set(ctx, claim.btcAddress); err != nil {
			return ctx, err
		}
	}
	return next(ctx, tx, simulate)
}
