# proof-service

HTTP service that makes claim proofs and submits claims to the qbtc chain.

| Endpoint | Purpose |
|---|---|
| `POST /prove` | Make a proof from a BIP-137 signature; optionally broadcast it (`"broadcast": true`) |
| `POST /broadcast` | Check and broadcast a claim whose proof the user made themselves |
| `GET /health` | Liveness and setup status |
| `GET /metrics` | Prometheus metrics |

Broadcasting needs `broadcast_grpc_addr` and `broadcast_priv_key_hex_list` in
the config. The service signs claim transactions with those keys; claims are
free, so the keys need an account on chain but no balance.

To be called from a web page on another origin, such as the
[claim web app](https://github.com/btcq-org/claim-web-app), list that origin
in `cors_allowed_origins` (for example `["https://claim.qbtc.net"]`). The
service sends no CORS headers while the list is empty.

## `POST /broadcast`

For users who do not want to send their Bitcoin signature to anyone. They sign
the claim message and make the proof on their own machine, then hand the
service only the proof, which reveals neither the signature nor the public key.
The service submits it from its own address, so the user needs no qbtc account.

1. Sign the message from `zkprover message` in the wallet of the Bitcoin
   address, with `--chain-id` set to the chain this service broadcasts to.
2. Make the proof: `zkprover prove ... --output claim.json`.
3. Send the file as it is:

   ```bash
   curl -sS -X POST --data-binary @claim.json http://<host>/broadcast
   ```

The body is the `MsgClaimWithProof` JSON that `zkprover prove` writes. Unknown
fields are refused. A `broadcaster` field is ignored: the service names its own
key, which the proof does not cover. The claimer, receiver and referrer are
covered by the proof and cannot be changed by the service.

Before broadcasting, the service checks, in order:

1. the message is well formed (the chain's `ValidateBasic`);
2. the proof verifies for the service's chain ID, the Bitcoin address, the
   destination (receiver, else claimer) and the referrer;
3. at least one listed UTXO is on chain, at the Bitcoin address and unclaimed;
4. the node's simulation of the transaction passes. It runs the chain's own
   claim checks, confirmations included, and verifies the proof against the
   verifying key in chain state.

A success means the node accepted the transaction into its mempool:

```json
{
  "tx_hash": "…",
  "broadcaster": "qbtc1…",
  "bitcoin_address": "bc1q…",
  "destination": "qbtc1…",
  "claimable_utxos": [{ "txid": "…", "vout": 0 }]
}
```

Errors have the shape `{"error", "code", "details"}`:

| Status | `code` | Meaning |
|---|---|---|
| 400 | `INVALID_REQUEST` | Body is not a well-formed claim |
| 400 | `BROADCAST_NOT_CONFIGURED` | The service has no broadcast keys |
| 422 | `PROOF_INVALID` | Proof does not verify; often signed for another chain ID, destination or referrer |
| 422 | `NO_CLAIMABLE_UTXO` | No listed UTXO is on chain, at the address and unclaimed; `details` says why for each |
| 422 | `CLAIM_REJECTED` | The chain refused the claim in simulation or in `CheckTx` |
| 502 | `CHAIN_UNAVAILABLE`, `BROADCAST_FAILED` | The node could not be queried or reached |
