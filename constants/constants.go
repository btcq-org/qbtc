//go:build !mocknet && !stagenet

package constants

var DefaultValues = map[ConstantName]int64{
	// Each block the Reserve pays out 1/(EmissionCurve*BlocksPerYear) of its
	// current balance, rounded down: a nominal 1/EmissionCurve, 12.5%, a year.
	// Every payment lowers the balance the next one is taken from, so a year
	// without deposits pays about 11.75% of the balance it started with.
	EmissionCurve: 8,
	// 6.37 s blocks, the average measured on the current chain.
	BlocksPerYear: 4_950_000,
	// Claims, with a proof or by memo, stay off at genesis; governance
	// enables them once the relaunch fixes and the reclaim batches are in.
	ClaimWithProofDisabled:    1,
	MinUtxoConfirmationBlocks: 144, // ~1 day at ~10 min/block
	MemoClaimDisabled:         1,
	ReferrerRewardBps:         500, // 5% of the referred claim
	RefereeRewardBps:          0,
	MaxClaimsPerBlock:         200, // MsgClaimWithProof messages per block, each a PLONK verification
}
