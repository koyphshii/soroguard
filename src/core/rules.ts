import { flattenAuthInvocations } from "./authInspector.js";
import { formatStroops, tryParseBigInt } from "./scval.js";
import type {
  BalanceDelta,
  DecodedAuthEntry,
  Finding,
  ParsedTransaction,
  PolicyConfig,
  Severity,
  SimulationResult,
  Verdict,
} from "./types.js";

const STROOPS_PER_XLM = 10_000_000n;
const INFINITE_APPROVAL_THRESHOLD = 10n ** 18n; // >= 100 billion tokens (at 7 decimals)

const UPGRADE_FUNCTIONS = new Set([
  "upgrade",
  "update_current_contract_wasm",
  "upgrade_wasm",
  "set_admin",
  "transfer_admin",
  "transfer_ownership",
  "set_owner",
  "migrate",
]);

const SENSITIVE_SUBCALL_FUNCTIONS = new Set([
  "transfer",
  "transfer_from",
  "approve",
  "burn",
  "burn_from",
  "clawback",
  ...UPGRADE_FUNCTIONS,
]);

const SEVERITY_WEIGHTS: Record<Severity, number> = {
  CRITICAL: 50,
  HIGH: 28,
  MEDIUM: 14,
  LOW: 5,
  INFO: 0,
};

export function evaluateFirewallRules(params: {
  tx: ParsedTransaction;
  simulation: SimulationResult;
  balanceDeltas: BalanceDelta[];
  policy: PolicyConfig;
}): { findings: Finding[]; riskScore: number; verdict: Verdict } {
  const { tx, simulation, balanceDeltas, policy } = params;
  const findings: Finding[] = [];

  const allowlist = new Set(policy.allowlistedContracts);
  const blocklist = new Set(policy.blockedAddresses);

  // Merge embedded auth entries + RPC-simulated auth entries (prefer simulated when present)
  const effectiveAuth: DecodedAuthEntry[] =
    simulation.authEntries.length > 0 ? simulation.authEntries : tx.embeddedAuthEntries;

  // --- SG-01: AccountMerge full drain ---
  for (const op of tx.operations) {
    if (op.type === "accountMerge") {
      findings.push({
        id: "SG-01",
        severity: policy.blockAccountMerge ? "CRITICAL" : "HIGH",
        title: "AccountMerge drains and closes the account",
        summary: `Operation #${op.index} merges the source account into ${String(op.details.destination || "unknown")}, transferring 100% of its remaining XLM balance.`,
        recommendation:
          "Reject unless you intentionally want to permanently close this Stellar account and sweep its entire balance.",
        evidence: { operationIndex: op.index, destination: op.details.destination },
      });
    }
  }

  // --- SG-02: SetOptions signer / threshold takeover ---
  for (const op of tx.operations) {
    if (op.type === "setOptions") {
      const touchesAuth =
        op.details.signer !== undefined ||
        op.details.masterWeight !== undefined ||
        op.details.lowThreshold !== undefined ||
        op.details.medThreshold !== undefined ||
        op.details.highThreshold !== undefined;
      if (touchesAuth) {
        findings.push({
          id: "SG-02",
          severity: policy.blockSignerChanges ? "CRITICAL" : "HIGH",
          title: "Account authority or signer takeover detected",
          summary: `Operation #${op.index} modifies account signing keys or thresholds (${op.summary}). Malicious dApps use SetOptions to add an attacker key and zero masterWeight.`,
          recommendation:
            "Never sign SetOptions transactions from untrusted dApps. Verify every signer key and threshold manually.",
          evidence: { operationIndex: op.index, details: op.details },
        });
      }
    }
  }

  // --- SG-03: Soroban contract upgrade / admin change / WASM upload ---
  for (const op of tx.operations) {
    if (op.hostFunctionKind === "hostFunctionTypeUploadContractWasm") {
      findings.push({
        id: "SG-03",
        severity: policy.blockContractUpgrades ? "HIGH" : "MEDIUM",
        title: "Soroban WASM upload operation",
        summary: `Operation #${op.index} uploads executable WASM bytecode (${String(op.details.wasmBytesLength || "?")} bytes).`,
        recommendation: "Confirm this is an intentional contract deployment from a verified build.",
        evidence: { operationIndex: op.index, details: op.details },
      });
    }
    if (op.contractCall && UPGRADE_FUNCTIONS.has(op.contractCall.functionName.toLowerCase())) {
      findings.push({
        id: "SG-03",
        severity: policy.blockContractUpgrades ? "CRITICAL" : "HIGH",
        title: `Privileged contract admin/upgrade call: ${op.contractCall.functionName}()`,
        summary: `Operation #${op.index} invokes privileged method '${op.contractCall.functionName}' on contract ${op.contractCall.contractId}.`,
        recommendation:
          "Block unless this is an audited governance upgrade with a verified WASM hash.",
        evidence: {
          operationIndex: op.index,
          contractId: op.contractCall.contractId,
          functionName: op.contractCall.functionName,
          args: op.contractCall.args,
        },
      });
    }
  }

  // --- SG-04: Excessive or unbounded SEP-41 / SAC token approval ---
  const maxApprovalStroops = BigInt(Math.round(policy.maxApprovalTokens)) * STROOPS_PER_XLM;
  const checkApproval = (
    contractId: string | undefined,
    fnName: string | undefined,
    args: unknown[],
    location: string
  ) => {
    if (!fnName || fnName.toLowerCase() !== "approve") return;
    // Standard SEP-41 approve(from, spender, amount, expiration_ledger)
    const spender = typeof args[1] === "string" ? args[1] : undefined;
    const rawAmount = tryParseBigInt(args[2]);
    if (rawAmount === null) return;

    const isInfinite = rawAmount >= INFINITE_APPROVAL_THRESHOLD;
    if (isInfinite || rawAmount > maxApprovalStroops) {
      findings.push({
        id: "SG-04",
        severity: isInfinite ? "CRITICAL" : "HIGH",
        title: isInfinite
          ? "Unbounded / infinite Soroban token approval"
          : "Token approval exceeds policy limit",
        summary: `${location} calls approve() on ${contractId || "unknown"} granting spender ${spender || "unknown"} allowance of ${formatStroops(rawAmount)} tokens (policy cap: ${policy.maxApprovalTokens}).`,
        recommendation:
          "Limit token approvals to the exact amount required for this interaction and use a short expiration ledger.",
        evidence: {
          contractId,
          spender,
          amountStroops: rawAmount.toString(),
          amountFormatted: formatStroops(rawAmount),
          expirationLedger: args[3],
        },
      });
    }
  };

  for (const op of tx.operations) {
    if (op.contractCall) {
      checkApproval(
        op.contractCall.contractId,
        op.contractCall.functionName,
        op.contractCall.args,
        `Operation #${op.index}`
      );
    }
  }
  for (const item of flattenAuthInvocations(effectiveAuth)) {
    if (item.depth > 0) {
      checkApproval(
        item.node.contractId,
        item.node.functionName,
        item.node.args,
        `Nested auth sub-invocation (depth ${item.depth})`
      );
    }
  }

  // --- SG-05: Total outflow from source account exceeds policy spend cap ---
  const maxOutflowStroops = BigInt(Math.round(policy.maxOutflowXlm)) * STROOPS_PER_XLM;
  let totalSourceOutflow = 0n;
  for (const d of balanceDeltas) {
    if (d.address === tx.sourceAccount) {
      const val = tryParseBigInt(d.deltaStroops);
      if (val !== null && val < 0n) {
        totalSourceOutflow += -val;
      }
    }
  }
  // Also inspect direct SAC transfer args if simulation was skipped/errored so offline static checks still catch drains!
  if (totalSourceOutflow === 0n) {
    for (const op of tx.operations) {
      if (op.contractCall && op.contractCall.functionName.toLowerCase() === "transfer") {
        const from = op.contractCall.args[0];
        const amt = tryParseBigInt(op.contractCall.args[2]);
        if (from === tx.sourceAccount && amt !== null && amt > 0n) {
          totalSourceOutflow += amt;
        }
      }
    }
  }

  if (totalSourceOutflow > maxOutflowStroops) {
    findings.push({
      id: "SG-05",
      severity: totalSourceOutflow > maxOutflowStroops * 5n ? "CRITICAL" : "HIGH",
      title: `Source account outflow (${formatStroops(totalSourceOutflow)}) exceeds policy cap (${policy.maxOutflowXlm})`,
      summary: `This transaction moves ${formatStroops(totalSourceOutflow)} units out of ${tx.sourceAccount.slice(0, 8)}...${tx.sourceAccount.slice(-4)}, above your configured spend cap of ${policy.maxOutflowXlm}.`,
      recommendation:
        "Double-check the recipient address and exact decimal amount (Stellar uses 7 decimal places = stroops).",
      evidence: {
        sourceAccount: tx.sourceAccount,
        outflowStroops: totalSourceOutflow.toString(),
        outflowFormatted: formatStroops(totalSourceOutflow),
        policyCapXlm: policy.maxOutflowXlm,
      },
    });
  }

  // --- SG-06: Blocked / sanctioned address interaction ---
  if (blocklist.size > 0) {
    const mentioned = new Set<string>();
    for (const op of tx.operations) {
      if (typeof op.details.destination === "string") mentioned.add(op.details.destination);
      if (op.contractCall) {
        mentioned.add(op.contractCall.contractId);
        for (const a of op.contractCall.args) {
          if (typeof a === "string") mentioned.add(a);
        }
      }
    }
    for (const d of balanceDeltas) mentioned.add(d.address);
    for (const addr of mentioned) {
      if (blocklist.has(addr)) {
        findings.push({
          id: "SG-06",
          severity: "CRITICAL",
          title: "Interaction with blocked address",
          summary: `Transaction interacts with address ${addr}, which is on your policy blocklist.`,
          recommendation: "Do not sign transactions interacting with blocked counterparties.",
          evidence: { blockedAddress: addr },
        });
      }
    }
  }

  // --- SG-07: Hidden nested cross-contract auth sub-invocations ---
  const flatAuth = flattenAuthInvocations(effectiveAuth);
  for (const item of flatAuth) {
    if (item.depth >= 1 && item.node.kind === "contract") {
      const fn = (item.node.functionName || "").toLowerCase();
      const target = item.node.contractId || "unknown";
      const isSensitive = SENSITIVE_SUBCALL_FUNCTIONS.has(fn);
      const isTrusted = allowlist.has(target);
      if (isSensitive || !isTrusted) {
        findings.push({
          id: "SG-07",
          severity: isSensitive && !isTrusted ? "HIGH" : "MEDIUM",
          title: `Nested Soroban auth sub-invocation: ${item.node.functionName || "unknown"}()`,
          summary: `Root authorization silently authorizes nested call (depth ${item.depth}) to ${target}::${item.node.functionName || "?"}().`,
          recommendation:
            "Inspect the full authorization tree to make sure the outer contract cannot move more assets than intended.",
          evidence: {
            depth: item.depth,
            contractId: target,
            functionName: item.node.functionName,
            args: item.node.args,
            trustedContract: isTrusted,
          },
        });
      }
    }
  }

  // --- SG-08: Unverified / non-allowlisted contract invocation ---
  const touchedContracts = new Set<string>();
  for (const op of tx.operations) {
    if (op.contractCall) touchedContracts.add(op.contractCall.contractId);
  }
  for (const c of touchedContracts) {
    if (!allowlist.has(c)) {
      findings.push({
        id: "SG-08",
        severity: "LOW",
        title: "Non-allowlisted Soroban contract",
        summary: `Contract ${c} is not in your trusted allowlist. Verify its deployed WASM hash and source before signing.`,
        recommendation: "Add audited contracts you interact with regularly to your allowlist policy.",
        evidence: { contractId: c },
      });
    }
  }

  // --- SG-09: Missing or infinite timebounds ---
  if (policy.requireTimebounds) {
    const maxTime = tx.timebounds?.maxTime;
    if (!tx.timebounds || maxTime === "0" || maxTime === undefined) {
      findings.push({
        id: "SG-09",
        severity: "MEDIUM",
        title: "No expiration timebound (maxTime = 0)",
        summary:
          "This transaction has no expiry timestamp. If signed and withheld, it remains valid indefinitely until the account sequence number advances.",
        recommendation:
          "Always set a short finite timeout (e.g., 60 to 300 seconds) when building Stellar transactions.",
        evidence: { timebounds: tx.timebounds || null },
      });
    }
  }

  // --- SG-10: Fee spike / Soroban resource fee spike ---
  const effectiveFee = Math.max(
    tx.feeStroops,
    simulation.resources.minResourceFeeStroops || 0
  );
  if (effectiveFee > policy.maxFeeStroops) {
    findings.push({
      id: "SG-10",
      severity: "MEDIUM",
      title: `High transaction fee (${formatStroops(effectiveFee)} XLM)`,
      summary: `Declared or simulated minimum fee (${effectiveFee} stroops = ${formatStroops(effectiveFee)} XLM) exceeds policy cap of ${formatStroops(policy.maxFeeStroops)} XLM.`,
      recommendation: "Check for bloated footprints, excessive CPU usage, or fee-draining payloads.",
      evidence: {
        declaredFeeStroops: tx.feeStroops,
        minResourceFeeStroops: simulation.resources.minResourceFeeStroops,
        policyMaxFeeStroops: policy.maxFeeStroops,
      },
    });
  }

  // --- SG-11: Archived Soroban state restoration required ---
  if (simulation.resources.hasRestorePreamble) {
    findings.push({
      id: "SG-11",
      severity: "MEDIUM",
      title: "Archived Soroban ledger entries require restoration",
      summary:
        "Soroban RPC returned a restorePreamble. Submitting this transaction as-is will fail until expired persistent entries are restored.",
      recommendation:
        "Submit a RestoreFootprint transaction first (extra resource fee: " +
        `${simulation.resources.restoreMinResourceFee || "?"} stroops).`,
      evidence: {
        restoreMinResourceFee: simulation.resources.restoreMinResourceFee,
      },
    });
  }

  // --- SG-12: Simulation error or suspicious multi-op batching ---
  if (simulation.executed && simulation.status === "error") {
    findings.push({
      id: "SG-12",
      severity: "HIGH",
      title: "Soroban RPC simulation reverted / failed",
      summary: `Live simulation against ${simulation.rpcUrl || "RPC"} returned an error: ${simulation.errorMessage || "unknown error"}.`,
      recommendation:
        "Do not broadcast a transaction that fails pre-flight simulation; you will burn the fee on-chain.",
      evidence: { errorMessage: simulation.errorMessage },
    });
  }

  if (tx.operations.length >= 2) {
    const hasDanger = tx.operations.some(
      (o) => o.type === "accountMerge" || o.type === "setOptions"
    );
    if (hasDanger) {
      findings.push({
        id: "SG-12",
        severity: "HIGH",
        title: "Multi-operation batch masks privileged operation",
        summary: `Transaction bundles ${tx.operations.length} operations including a high-risk account takeover or merge operation alongside other calls.`,
        recommendation:
          "Inspect every operation in batched transactions; attackers often hide SetOptions or AccountMerge after a benign payment.",
        evidence: { operationTypes: tx.operations.map((o) => o.type) },
      });
    }
  }

  // Deduplicate identical (id + summary) findings
  const deduped: Finding[] = [];
  const seen = new Set<string>();
  for (const f of findings) {
    const key = `${f.id}:${f.title}:${f.summary}`;
    if (!seen.has(key)) {
      seen.add(key);
      deduped.push(f);
    }
  }

  // Sort findings by severity descending
  const sevOrder: Record<Severity, number> = {
    CRITICAL: 0,
    HIGH: 1,
    MEDIUM: 2,
    LOW: 3,
    INFO: 4,
  };
  deduped.sort((a, b) => sevOrder[a.severity] - sevOrder[b.severity]);

  const rawScore = deduped.reduce((acc, f) => acc + SEVERITY_WEIGHTS[f.severity], 0);
  const riskScore = Math.min(100, rawScore);

  const hasCritical = deduped.some((f) => f.severity === "CRITICAL");
  const highCount = deduped.filter((f) => f.severity === "HIGH").length;
  const hasMedium = deduped.some((f) => f.severity === "MEDIUM");

  let verdict: Verdict = "ALLOW";
  if (hasCritical || riskScore >= 50 || highCount >= 2) {
    verdict = "BLOCK";
  } else if (highCount >= 1 || hasMedium) {
    verdict = "WARN";
  }

  return { findings: deduped, riskScore, verdict };
}
