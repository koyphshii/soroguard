# SoroGuard

Pre-flight transaction firewall, Soroban authorization tree inspector, and state-diff simulator for Stellar (Protocol 30 / `@stellar/stellar-sdk` 17.5).

## Problem

Stellar and Soroban wallets still ask users, DAO multisig signers, and developers to sign opaque base64 transaction XDR payloads. A single malicious transaction can hide:
- an unbounded SEP-41 `approve()` allowance draining a token balance later
- a nested cross-contract `SorobanAuthorizationEntry` sub-invocation to an untrusted contract
- a multi-operation phishing batch hiding `SetOptions` (masterWeight=0 + attacker signer) behind a 1 XLM fee
- an `AccountMerge` draining 100% of remaining XLM with no expiration timebound (`maxTime = 0`)
- an unexpected contract WASM upgrade or an archived ledger entry that will fail on-chain without restoration

SoroGuard intercepts any Stellar or Soroban transaction XDR (or on-chain tx hash) before signing, simulates it live against Soroban RPC (`simulateTransaction`), decodes state diffs, token balance deltas, and recursive Protocol 30 authorization trees (`sorobanCredentialsAddress`, `AddressV2`, `AddressWithDelegates`), runs 12 deterministic security rules against a configurable policy, and returns an `ALLOW`, `WARN`, or `BLOCK` verdict with an exportable audit receipt.

## How to run

Requires Node.js 20+ (tested on Node 22). No API keys or secrets are needed; all live simulations hit public Stellar Testnet/Mainnet RPC and Horizon endpoints.

```bash
npm install
npm run dev
```

That starts both:
- Web console: `http://localhost:5173`
- Local API server: `http://127.0.0.1:8787`

Click any of the 6 **Live Testnet Scenarios** on the left sidebar (which auto-fund an ephemeral Testnet account via Friendbot and run real `simulateTransaction` calls against `https://soroban-testnet.stellar.org`), or paste any base64 Transaction Envelope XDR / 64-char tx hash.

### Other commands

```bash
# Run full unit test suite (15 tests covering all 12 rules, ScVal decoding, auth trees, policy presets)
npm test

# Typecheck & build production bundle
npm run typecheck
npm run build

# Run production server serving both API and built UI on port 8787
npm start

# Inspect any live Stellar Testnet tx hash or base64 XDR from the CLI
npm run cli -- inspect cb497579cd50f643cf7396129ee60dd41b8d7ace276e61f3a8f8b4f95183fc1a --network testnet

# Run a live Testnet attack scenario from the CLI (exits 0=ALLOW, 2=WARN, 3=BLOCK)
npm run cli -- scenario infinite-approval-attack

# Execute live end-to-end Stellar Testnet proof (blocks malicious tx, broadcasts approved SAC + classic txs)
npm run testnet:proof
```

## Verified Stellar Testnet on-chain proof

Generated via `npm run testnet:proof` (saved in `testnet-proofs.json`):

- **Network:** Stellar Testnet (`https://soroban-testnet.stellar.org`)
- **Soroban SAC Contract:** `CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC` (Testnet Native XLM SAC)
- **Blocked pre-flight simulation (never broadcast):** `infinite-approval-attack` -> `BLOCK` (`50/100`, triggered `SG-04`)
- **Approved & confirmed Soroban SAC `transfer` (5 XLM):**
  - Tx Hash: `cb497579cd50f643cf7396129ee60dd41b8d7ace276e61f3a8f8b4f95183fc1a`
  - Explorer: https://stellar.expert/explorer/testnet/tx/cb497579cd50f643cf7396129ee60dd41b8d7ace276e61f3a8f8b4f95183fc1a
- **Approved & confirmed classic XLM payment (2 XLM):**
  - Tx Hash: `dd7fd07b8bb4bd725846dc503a6c7be0ecce3973706ac01f895424d5c153e720`
  - Explorer: https://stellar.expert/explorer/testnet/tx/dd7fd07b8bb4bd725846dc503a6c7be0ecce3973706ac01f895424d5c153e720

## Security rules (SG-01 to SG-12)

| Rule | Default Severity | What it catches |
| --- | --- | --- |
| `SG-01` | CRITICAL | `AccountMerge` draining and permanently closing the source account |
| `SG-02` | CRITICAL | `SetOptions` changing masterWeight, thresholds, or signers (account takeover) |
| `SG-03` | CRITICAL | Privileged Soroban `upgrade`, `update_current_contract_wasm`, `set_admin`, or WASM uploads |
| `SG-04` | CRITICAL / HIGH | Infinite or above-cap SEP-41 / SAC `approve()` allowances (including nested auth calls) |
| `SG-05` | HIGH / CRITICAL | Source account outflow exceeding policy spend cap (across classic ops and simulated SAC events) |
| `SG-06` | CRITICAL | Interaction with any explicitly blocklisted address or contract |
| `SG-07` | HIGH / MEDIUM | Nested cross-contract `SorobanAuthorizationEntry` sub-invocations (`depth >= 1`) |
| `SG-08` | LOW | Invocation of a Soroban contract not in the trusted allowlist |
| `SG-09` | MEDIUM | Missing or infinite expiration timebounds (`maxTime = 0`) |
| `SG-10` | MEDIUM | Declared fee or simulated `minResourceFee` exceeding policy fee cap |
| `SG-11` | MEDIUM | Archived Soroban ledger entries requiring restoration (`restorePreamble`) |
| `SG-12` | HIGH | Live Soroban RPC simulation revert/error, or multi-op batch masking privileged operations |

## Architecture

- `src/core/`: Pure TypeScript engine (`xdrParser`, `scval`, `authInspector`, `stateDiff`, `rpcSimulator`, `rules`, `policy`, `analyzer`) usable as a library, CLI, or HTTP backend.
- `src/server/`: Zero-framework Node HTTP API (`/api/analyze`, `/api/scenarios`, `/api/proofs`, `/api/health`) and live Stellar Testnet scenario builder.
- `src/cli/`: CI/CD and developer CLI with deterministic exit codes (`0` ALLOW, `2` WARN, `3` BLOCK) and JSON/Markdown output.
- `src/web/`: Vite + React security console with live scenario simulation, policy editor, balance/state-diff tables, auth-tree visualizer, and Markdown audit receipt export.
- `tests/`: Vitest unit test suite covering ScVal decoding, nested Protocol 30 auth entries, policy presets, and all 12 rules.

## Scope & honest notes

- SoroGuard inspects arbitrary Stellar/Soroban transactions and interacts directly with the live Testnet Native XLM SAC contract (`CDLZFC3S...YSC`); it does not deploy a separate custom Rust contract because firewall enforcement runs pre-flight before signing.
- Mainnet and Testnet RPC lookups rely on public endpoints (`soroban-testnet.stellar.org`, `mainnet.sorobanrpc.com`, and Horizon). Offline static inspection works without network access via `--offline`.
