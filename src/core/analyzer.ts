import { mergePolicy } from "./policy.js";
import {
  emptySkippedSimulation,
  fetchTxXdrByHash,
  simulateOnSorobanRpc,
} from "./rpcSimulator.js";
import { evaluateFirewallRules } from "./rules.js";
import { parseTransactionEnvelope } from "./xdrParser.js";
import type { FirewallReport, NetworkName, PolicyConfig } from "./types.js";

export interface AnalyzeOptions {
  network?: NetworkName;
  policy?: Partial<PolicyConfig>;
  /** Skip live Soroban RPC simulation (useful for offline unit tests) */
  skipSimulation?: boolean;
  rpcUrl?: string;
}

export async function analyzeTransactionXdr(
  xdrString: string,
  options: AnalyzeOptions = {}
): Promise<FirewallReport> {
  const network: NetworkName = options.network || "testnet";
  const policy = mergePolicy(options.policy);

  const { tx, parsed, operationBalanceDeltas } = parseTransactionEnvelope(xdrString, network);

  const simulation =
    parsed.isSoroban && !options.skipSimulation
      ? await simulateOnSorobanRpc(tx, parsed.feeStroops, network, options.rpcUrl)
      : emptySkippedSimulation(parsed.feeStroops);

  const balanceDeltas = [...operationBalanceDeltas, ...simulation.balanceDeltas];

  const { findings, riskScore, verdict } = evaluateFirewallRules({
    tx: parsed,
    simulation,
    balanceDeltas,
    policy,
  });

  return {
    analyzedAt: new Date().toISOString(),
    network,
    verdict,
    riskScore,
    policy,
    transaction: parsed,
    simulation,
    findings,
    balanceDeltas,
    rawXdr: xdrString.trim(),
  };
}

export async function analyzeTransactionHash(
  txHash: string,
  options: AnalyzeOptions = {}
): Promise<FirewallReport> {
  const network: NetworkName = options.network || "testnet";
  const envelopeXdr = await fetchTxXdrByHash(txHash, network);
  return analyzeTransactionXdr(envelopeXdr, options);
}

/**
 * Render a clean Markdown security audit receipt suitable for multisig signers or PR review.
 */
export function formatAuditReceiptMarkdown(report: FirewallReport): string {
  const lines: string[] = [
    `# SoroGuard Pre-Flight Firewall Report`,
    ``,
    `- **Verdict:** \`${report.verdict}\` (Risk Score: **${report.riskScore}/100**)`,
    `- **Network:** \`${report.network}\``,
    `- **Tx Hash:** \`${report.transaction.txHash}\``,
    `- **Source Account:** \`${report.transaction.sourceAccount}\``,
    `- **Fee:** ${report.transaction.feeStroops} stroops`,
    `- **Operations:** ${report.transaction.operations.length} (${report.transaction.isSoroban ? "Soroban" : "Classic Stellar"})`,
    `- **Simulation:** \`${report.simulation.status}\`${report.simulation.resources.latestLedger ? ` (ledger ${report.simulation.resources.latestLedger})` : ""}`,
    ``,
    `## Findings (${report.findings.length})`,
  ];

  if (report.findings.length === 0) {
    lines.push(`No security policy violations detected.`);
  } else {
    for (const f of report.findings) {
      lines.push(`- **[${f.severity}] ${f.id} ${f.title}**: ${f.summary}`);
      lines.push(`  - *Recommendation:* ${f.recommendation}`);
    }
  }

  lines.push(``, `## Balance Changes (${report.balanceDeltas.length})`);
  if (report.balanceDeltas.length === 0) {
    lines.push(`No direct token or XLM balance deltas detected.`);
  } else {
    for (const d of report.balanceDeltas) {
      lines.push(`- \`${d.address}\`: **${d.deltaFormatted} ${d.asset}** (${d.source})`);
    }
  }

  lines.push(``, `## Operations`);
  for (const op of report.transaction.operations) {
    lines.push(`${op.index + 1}. \`${op.type}\`: ${op.summary}`);
  }

  return lines.join("\n");
}
