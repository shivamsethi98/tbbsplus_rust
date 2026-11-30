# tbbsplus_rust — RTBBS+ end-to-end system — interview guide

The full RTBBS+ anonymous-credential system as separate processes: a trusted setup, t-of-n
issuers running MPC over a libp2p mesh, threshold openers, a service provider and a user
client, all coordinating through Solidity contracts on a local Anvil chain (BLS12-381
precompiles, EIP-2537).

## Run the demo (Linux)

```bash
demo/run_all_tmux.sh   # Anvil + setup + issuers + openers + service provider + client, one tmux window each
```

Dry-run it the day before: the first `cargo run` of each binary compiles for several minutes.
The original runner is `scripts/07_run_all.sh` (needs gnome-terminal); step-by-step manual
commands are in `README.md`.

## Processes

| Binary | Role |
| --- | --- |
| `ttp` | Deploys/initialises Params.sol, derives threshold key shares |
| `issuer_onchain` | Listens for requests, runs the threshold BBS+ MPC (gossipsub broadcast + request-response), posts partial credentials |
| `opener_threshold`, `opener_aggregator` | Hold opening/accumulator key shares; register revocation tags, combine decryption shares, revoke |
| `service_provider` | Verifies presentations on-chain; can auto-open and revoke flagged users |
| `client` | User: request, unblind, sync accumulator witness, build presentations |
| `request_aggregator`, `presentation_aggregator` | Off-chain sequencer for batched on-chain verification |

## Contracts

`Params.sol` (parameters, keys) · `RequestCredential.sol` (request proof) ·
`CredentialRegistry.sol` (aggregate + verify credential, revocation tag e) ·
`Accumulator.sol` (threshold dynamic accumulator) · `Verify.sol` / batch verifiers (presentations).

## Lifecycle

Issuance → registration (e added to the accumulator) → presentation (credential proof +
non-revocation + ElGamal-encrypted A, submitted by the service provider so the user's
address isn't linkable) → opening (t decryption shares recover A) → revocation (e removed).
Numbers and comparisons: see the `rtbbs_eval_benchmark` repo.
