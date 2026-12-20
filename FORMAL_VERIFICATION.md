# Formal & Property-Based Soundness Verification

Because SoroGuard is a pre-flight security firewall, single happy-path unit tests are not enough. Both the on-chain Protocol 30 Soroban smart contract (`contracts/policy-registry/src/lib.rs`) and the TypeScript firewall rules engine (`src/core/rules.ts`) are verified against 10 explicit formal/property-based security invariants that run on every push in GitHub Actions CI.

## On-Chain Soroban Contract Invariants (`contracts/policy-registry`)

Verified via exhaustive boundary tests, stateful transition fuzzing (`cargo test`), and optional Kani bounded model-checking harnesses (`#[cfg(kani)]` in `src/lib.rs`) without altering the deployed 8.6 KB WASM bytecode:

| ID | Invariant | What is proven |
| --- | --- | --- |
| `INV-R1` | Cap non-negativity | Across all `i128` boundary combinations (`i128::MIN` to `i128::MAX`), `set_policy()` rejects any negative `max_outflow_stroops` or `max_approval_stroops` with `RegistryError::InvalidCap`. |
| `INV-R2` | Risk score domain soundness | Every `u32` in `0..=100` succeeds and every `u32 > 100` (up to `u32::MAX`) is rejected with `RegistryError::InvalidRiskScore`. |
| `INV-R3` | Allowlist boundedness, uniqueness & idempotence | Under interleaved add/duplicate/remove/overflow sequences up to and past `MAX_TRUSTED_CONTRACTS` (64), length never exceeds 64, duplicates are impossible, re-adding is idempotent, and the 65th distinct contract returns `AllowlistFull` without mutating state. |
| `INV-R4` | Multi-tenant storage isolation | Mutations to owner B's policy or allowlist never modify owner A's persisted policy or trust decisions. |

## Firewall Engine Soundness Invariants (`tests/formal-invariants.test.ts`)

Deterministic property-based proofs (`210+` adversarial generated trials per run):

| ID | Invariant | What is proven |
| --- | --- | --- |
| `INV-TS1` | Non-bypassable `AccountMerge` blocking | Bundling 0 to 4 benign payments before or after an `AccountMerge` never bypasses `SG-01` CRITICAL / `BLOCK` (40 trials). |
| `INV-TS2` | Non-bypassable `SetOptions` authority takeover blocking | Hiding `masterWeight`, threshold, or `signer` changes inside multi-op batches never bypasses `SG-02` CRITICAL / `BLOCK` (40 trials). |
| `INV-TS3` | Unbounded SEP-41 `approve()` soundness | Random allowances across `10^18 .. 10^28` stroops always trigger `SG-04` CRITICAL / `BLOCK` (40 trials). |
| `INV-TS4` | Blocklist zero-bypass | Any blocklisted address appearing as a classic payment target or Soroban `transfer` argument always triggers `SG-06` CRITICAL / `BLOCK` (30 trials). |
| `INV-TS5` | Score bounds & policy monotonicity | Across 60 randomized transactions, `0 <= riskScore <= 100` always holds, and tightening policy thresholds never downgrades a verdict or lowers a risk score. |
| `INV-TS6` | Deep auth-tree completeness | Arbitrary nested `SorobanAuthorizationEntry` chains (depths 1 to 5) hiding an untrusted `approve()` at the deepest leaf are always traversed and caught by `SG-07` + `SG-04` -> `BLOCK`. |

## Reproducing Locally

```bash
# TypeScript unit + formal property soundness suite
npm test

# Soroban Rust contract unit + stateful invariant suite
cd contracts/policy-registry && cargo test
```
