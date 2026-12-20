# SoroGuard

Pre-flight transaction firewall, Protocol 30 Soroban authorization tree inspector, state-diff simulator, and on-chain Policy Registry contract for Stellar (`@stellar/stellar-sdk` 17.5 + `soroban-sdk` 30.1).

## Problem

Stellar and Soroban wallets still ask users, DAO multisig signers, and developers to sign opaque base64 transaction XDR payloads. A single malicious transaction can hide:
- an unbounded SEP-41 `approve()` allowance draining a token balance later
- a nested cross-contract `SorobanAuthorizationEntry` sub-invocation to an untrusted contract
- a multi-operation phishing batch hiding `SetOptions` (masterWeight=0 + attacker signer) behind a 1 XLM fee
- an `AccountMerge` draining 100% of remaining XLM with no expiration timebound (`maxTime = 0`)
- an unexpected contract WASM upgrade or an archived ledger entry that will fail on-chain without restoration

SoroGuard intercepts any Stellar or Soroban transaction XDR (or on-chain tx hash) before signing, simulates it live against Soroban RPC (`simulateTransaction`), decodes state diffs, token balance deltas, and recursive Protocol 30 authorization trees (`sourceAccount`, `address`, `addressV2`, `addressWithDelegates`), loads optional account policies straight from our deployed **SoroGuardPolicyRegistry** Soroban smart contract, evaluates 12 deterministic security rules, and returns an `ALLOW`, `WARN`, or `BLOCK` verdict with an exportable audit receipt.

## Live on Stellar Testnet (Protocol 30)

### 1. Custom Soroban Smart Contract: `SoroGuardPolicyRegistry`
Built with `soroban-sdk = "30.1.0"` and `stellar-cli 30.1.0` (`8,708 bytes` optimized `wasm32v1-none`):
- **Contract ID:** `CCIWLQY7WKCIDIB4KZK6QYYHFB7QSSB5XTRQVMQNYRH4P7PEET2RN4AF`
- **Explorer:** https://stellar.expert/explorer/testnet/contract/CCIWLQY7WKCIDIB4KZK6QYYHFB7QSSB5XTRQVMQNYRH4P7PEET2RN4AF
- **WASM Hash:** `afef834abf836629ffa47afc779b1e33e934fa41ffa15f3ee915a35cd4434bb5`
- **Deployer / Demo Policy Owner:** `GDW7IYQ3ODCBQPZNYSZZMCELWPHHGFAHNVWDEDJAKM64EMTBIGJT4HEX`
- **Verified On-Chain Transactions:**
  - WASM upload: https://stellar.expert/explorer/testnet/tx/f20c3a4d97c4a49aabe02b519ea8f33e8a278596b1ad62bd5412ba342bf859d1
  - Contract deploy: https://stellar.expert/explorer/testnet/tx/80fff440f212c04c5a3ffc2299c9443f115c582c267dc945fd24acc766fb5a96
  - `set_policy()` (50 XLM cap, 250 token approval cap, strict guards): https://stellar.expert/explorer/testnet/tx/fcf8d0cf19e0374eea692a54007f31343a292d7efb9029a393c9d10474f19e08
  - `set_trusted_contract()` (allowlisting Testnet Native XLM SAC): https://stellar.expert/explorer/testnet/tx/634f4771068a46f585fe4c43f999a03cfe2efe8f4980fe6c4b93d21e59b8361a
  - `record_verdict()` (anchoring `BLOCK` 50/100 audit receipt on-chain): https://stellar.expert/explorer/testnet/tx/82dbe7dc38f41d68d29e2e97a9879dc2465dd2cdecaf1e0be37547a0ba740102

### 2. End-to-End Pre-Flight Firewall Proofs (`testnet-proofs.json`)
- **Soroban Native XLM SAC Contract:** `CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC`
- **Blocked pre-flight simulation (never broadcast):** `infinite-approval-attack` -> `BLOCK` (`50/100`, triggered `SG-04`)
- **Approved & confirmed Soroban SAC `transfer` (5 XLM):** https://stellar.expert/explorer/testnet/tx/cb497579cd50f643cf7396129ee60dd41b8d7ace276e61f3a8f8b4f95183fc1a
- **Approved & confirmed classic XLM payment (2 XLM):** https://stellar.expert/explorer/testnet/tx/dd7fd07b8bb4bd725846dc503a6c7be0ecce3973706ac01f895424d5c153e720

## How to run

Requires Node.js 20+ (tested on Node 22). No API keys or secrets are needed; all live simulations and contract reads hit public Stellar Testnet/Mainnet RPC and Horizon endpoints.

```bash
npm install
npm run dev
```

That starts both:
- Web console: `http://localhost:5173`
- Local API server: `http://127.0.0.1:8787`

In the UI, you can:
1. Click **Sync On-Chain Policy** in the top header bar to fetch the live on-chain policy from `CCIWLQ...RN4AF` on Stellar Testnet.
2. Click any of the 6 **Testnet Scenarios** (auto-funded via Friendbot and simulated live against `https://soroban-testnet.stellar.org`).
3. Paste any base64 Transaction Envelope XDR or 64-character Testnet/Mainnet transaction hash.

## Screenshots & Demo Video

- **Live web workbench:** https://koyphshii.github.io/soroguard/
- **Narrated HD demo video (72s, spotlighted with subtitles):** https://koyphshii.github.io/soroguard/demo.mp4

![Live Protocol 30 PolicyRegistry contract proofs and formal invariants](docs/screenshots/slide_01_contract.png)
![Live on-chain policy sync from Protocol 30 PolicyRegistry](docs/screenshots/slide_02_policy_sync.png)
![Blocking an unbounded SEP-41 token approval attack pre-sign](docs/screenshots/slide_03_block_attack.png)
![Decoded Soroban authorization tree from live Testnet RPC](docs/screenshots/slide_04_auth_tree.png)
![Safe 5 XLM Soroban SAC transfer with balance deltas and ScVal ledger diffs](docs/screenshots/slide_05_safe_diffs.png)

### Other commands

```bash
# TypeScript unit + formal property-based soundness tests (21 tests: 12 rules + INV-TS1..TS6)
npm test

# Typecheck & build production bundle (also browser-standalone compatible for static hosting)
npm run typecheck
npm run build

# Run production server serving both API and built UI on port 8787
npm start

# Inspect any live Stellar Testnet tx hash or base64 XDR from the CLI
npm run cli -- inspect cb497579cd50f643cf7396129ee60dd41b8d7ace276e61f3a8f8b4f95183fc1a --network testnet

# Run a live Testnet attack scenario from the CLI (exits 0=ALLOW, 2=WARN, 3=BLOCK)
npm run cli -- scenario infinite-approval-attack

# Execute live end-to-end Stellar Testnet proof
npm run testnet:proof

# Run Soroban Rust smart contract unit tests & build optimized WASM (requires Rust + stellar-cli 30.x)
cd contracts/policy-registry
cargo test
stellar contract build
```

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

- `contracts/policy-registry/`: Protocol 30 Soroban Rust smart contract (`SoroGuardPolicyRegistry`) storing per-account firewall policies, bounded contract allowlists (max 64), and anchored pre-flight `AuditReceipt` verdicts with persistent TTL extension and typed contract events (`PolicyUpdated`, `TrustUpdated`, `VerdictAnchored`).
- `src/core/`: Pure TypeScript engine (`xdrParser`, `scval`, `authInspector`, `stateDiff`, `rpcSimulator`, `registryClient`, `rules`, `policy`, `analyzer`) runnable in Node or directly in the browser.
- `src/server/`: Zero-framework Node HTTP API (`/api/analyze`, `/api/scenarios`, `/api/registry/policy`, `/api/registry/receipt`, `/api/proofs`, `/api/health`).
- `src/cli/`: CI/CD and developer CLI with deterministic exit codes (`0` ALLOW, `2` WARN, `3` BLOCK) and JSON/Markdown output.
- `src/web/`: Vite + React security console with live on-chain policy sync, 6 live Testnet scenarios, balance/state-diff tables, auth-tree visualizer, and Markdown audit receipt export.
- `tests/`: Vitest unit & property-based soundness suite (21 tests / 210+ adversarial trials) + Rust `cargo test` invariant suite (7 tests + `#[cfg(kani)]` harnesses), both verified in GitHub Actions CI.

## Formal & property-based soundness

See [FORMAL_VERIFICATION.md](./FORMAL_VERIFICATION.md) for the 10 verified invariants (`INV-R1` to `INV-R4` on the Soroban Rust contract and `INV-TS1` to `INV-TS6` on the TypeScript firewall engine), covering non-negative policy caps, `0..=100` risk score bounds, allowlist capacity/uniqueness/idempotence, multi-tenant storage isolation, non-bypassable multi-op blocking, policy monotonicity, and deep nested auth-tree traversal.
