#!/usr/bin/env node
import fs from "node:fs";
import {
  analyzeTransactionHash,
  analyzeTransactionXdr,
  formatAuditReceiptMarkdown,
  POLICY_PRESETS,
  type NetworkName,
  type PolicyConfig,
} from "../core/index.js";
import { buildScenarioXdr, SCENARIOS } from "../server/scenarios.js";

function usage(): void {
  console.log(`SoroGuard CLI - Stellar & Soroban Pre-Flight Transaction Firewall

Usage:
  soroguard inspect <xdr-or-txHash> [options]
  soroguard scenario <scenario-id> [options]
  soroguard scenarios

Options:
  --network <testnet|mainnet>      Stellar network (default: testnet)
  --preset <strict|balanced|treasury>  Policy preset (default: balanced)
  --policy <path/to/policy.json>   Custom JSON policy override
  --offline                        Skip live Soroban RPC simulation
  --json                           Output full JSON report
  --markdown                       Output Markdown audit receipt

Exit codes:
  0 = ALLOW | 2 = WARN | 3 = BLOCK | 1 = CLI error
`);
}

function parseFlags(argv: string[]): {
  positional: string[];
  flags: Record<string, string | boolean>;
} {
  const positional: string[] = [];
  const flags: Record<string, string | boolean> = {};
  for (let i = 0; i < argv.length; i++) {
    const tok = argv[i];
    if (tok.startsWith("--")) {
      const key = tok.slice(2);
      const next = argv[i + 1];
      if (next && !next.startsWith("--")) {
        flags[key] = next;
        i++;
      } else {
        flags[key] = true;
      }
    } else {
      positional.push(tok);
    }
  }
  return { positional, flags };
}

async function main(): Promise<void> {
  const { positional, flags } = parseFlags(process.argv.slice(2));
  const cmd = positional[0];

  if (!cmd || cmd === "help" || flags.help) {
    usage();
    process.exit(0);
  }

  if (cmd === "scenarios") {
    console.log("Available live Stellar Testnet scenarios:\n");
    for (const s of SCENARIOS) {
      console.log(`  ${s.id.padEnd(26)} [${s.expectedVerdict.padEnd(5)}] ${s.label}`);
    }
    process.exit(0);
  }

  const network: NetworkName = flags.network === "mainnet" ? "mainnet" : "testnet";
  let policy: Partial<PolicyConfig> | undefined;

  if (typeof flags.preset === "string") {
    const presetKey = flags.preset as keyof typeof POLICY_PRESETS;
    if (!POLICY_PRESETS[presetKey]) {
      console.error(`Unknown preset: ${flags.preset}`);
      process.exit(1);
    }
    policy = { ...POLICY_PRESETS[presetKey] };
  }

  if (typeof flags.policy === "string") {
    const raw = fs.readFileSync(flags.policy, "utf-8");
    policy = { ...(policy || {}), ...(JSON.parse(raw) as Partial<PolicyConfig>) };
  }

  const skipSimulation = Boolean(flags.offline);

  let report;
  if (cmd === "scenario") {
    const id = positional[1];
    if (!id) {
      console.error("Missing scenario id. Run 'soroguard scenarios' to list them.");
      process.exit(1);
    }
    const built = await buildScenarioXdr(id);
    report = await analyzeTransactionXdr(built.xdr, {
      network: "testnet",
      policy,
      skipSimulation: skipSimulation || !built.descriptor.usesLiveRpc,
    });
  } else if (cmd === "inspect") {
    const input = positional[1];
    if (!input) {
      console.error("Missing transaction XDR or 64-char tx hash.");
      process.exit(1);
    }
    const isHash = /^[0-9a-fA-F]{64}$/.test(input.trim());
    report = isHash
      ? await analyzeTransactionHash(input.trim(), { network, policy, skipSimulation })
      : await analyzeTransactionXdr(input.trim(), { network, policy, skipSimulation });
  } else {
    usage();
    process.exit(1);
  }

  if (flags.json) {
    console.log(JSON.stringify(report, null, 2));
  } else if (flags.markdown) {
    console.log(formatAuditReceiptMarkdown(report));
  } else {
    console.log(`\n=== SoroGuard Verdict: ${report.verdict} (Risk Score: ${report.riskScore}/100) ===`);
    console.log(`Network:    ${report.network}`);
    console.log(`Tx Hash:    ${report.transaction.txHash}`);
    console.log(`Source:     ${report.transaction.sourceAccount}`);
    console.log(`Simulation: ${report.simulation.status}${report.simulation.resources.latestLedger ? ` (ledger ${report.simulation.resources.latestLedger})` : ""}`);
    console.log(`Operations (${report.transaction.operations.length}):`);
    for (const op of report.transaction.operations) {
      console.log(`  #${op.index} [${op.type}] ${op.summary}`);
    }
    if (report.balanceDeltas.length > 0) {
      console.log(`Balance Changes:`);
      for (const d of report.balanceDeltas) {
        console.log(`  ${d.address.slice(0, 10)}...${d.address.slice(-4)}  ${d.deltaFormatted} ${d.asset} (${d.source})`);
      }
    }
    console.log(`Findings (${report.findings.length}):`);
    if (report.findings.length === 0) {
      console.log("  None. Transaction satisfies active security policy.");
    } else {
      for (const f of report.findings) {
        console.log(`  [${f.severity}] ${f.id} ${f.title}`);
        console.log(`     ${f.summary}`);
      }
    }
    console.log("");
  }

  if (report.verdict === "BLOCK") process.exit(3);
  if (report.verdict === "WARN") process.exit(2);
  process.exit(0);
}

main().catch((err) => {
  console.error("SoroGuard error:", err instanceof Error ? err.message : String(err));
  process.exit(1);
});
