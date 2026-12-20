/**
 * Unified API client for SoroGuard Web UI.
 * Uses local HTTP API when running under `npm run dev` / `npm start`,
 * and seamlessly runs directly in the browser against public Stellar RPC/Horizon
 * when hosted statically (e.g. GitHub Pages).
 */

import {
  analyzeTransactionHash,
  analyzeTransactionXdr,
  fetchOnChainPolicy,
  formatAuditReceiptMarkdown,
  type FirewallReport,
  type NetworkName,
  type OnChainPolicyResult,
  type PolicyConfig,
} from "../core/index.js";
import { buildScenarioXdr, SCENARIOS, type ScenarioDescriptor } from "../server/scenarios.js";
import staticProofs from "../../testnet-proofs.json";

export interface ProofRecord {
  generated: boolean;
  generatedAt?: string;
  contractId?: string;
  policyRegistryContract?: {
    contractId: string;
    wasmHash: string;
    wasmBytes: number;
    deployerAccount: string;
    explorerContractUrl: string;
    deployTxHash: string;
    setPolicyTxHash: string;
    recordVerdictTxHash: string;
    anchoredSampleTxHash: string;
  };
  blockedSimulation?: {
    scenario: string;
    verdict: string;
    riskScore: number;
    findingIds: string[];
  };
  transactions: Array<{
    label: string;
    type: string;
    hash: string;
    status: string;
    verdict: string;
    explorerUrl: string;
  }>;
}

let backendAvailable: boolean | null = null;

async function hasLocalBackend(): Promise<boolean> {
  if (backendAvailable !== null) return backendAvailable;
  try {
    const res = await fetch("/api/health", { method: "GET" });
    const ct = res.headers.get("content-type") || "";
    backendAvailable = res.ok && ct.includes("application/json");
  } catch {
    backendAvailable = false;
  }
  return backendAvailable;
}

export async function getScenarios(): Promise<ScenarioDescriptor[]> {
  if (await hasLocalBackend()) {
    const res = await fetch("/api/scenarios");
    const data = (await res.json()) as { scenarios?: ScenarioDescriptor[] };
    if (Array.isArray(data.scenarios)) return data.scenarios;
  }
  return SCENARIOS;
}

export async function getProofs(): Promise<ProofRecord> {
  if (await hasLocalBackend()) {
    try {
      const res = await fetch("/api/proofs");
      if (res.ok) return (await res.json()) as ProofRecord;
    } catch {
      // fall through
    }
  }
  return staticProofs as unknown as ProofRecord;
}

export async function runScenarioApi(
  id: string,
  policy: PolicyConfig
): Promise<{ report: FirewallReport; markdown: string }> {
  if (await hasLocalBackend()) {
    const res = await fetch(`/api/scenarios/${encodeURIComponent(id)}/run`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ policy }),
    });
    const data = (await res.json()) as {
      report?: FirewallReport;
      markdown?: string;
      error?: string;
    };
    if (!res.ok || !data.report) throw new Error(data.error || "Scenario simulation failed");
    return { report: data.report, markdown: data.markdown || "" };
  }

  const built = await buildScenarioXdr(id);
  const report = await analyzeTransactionXdr(built.xdr, {
    network: "testnet",
    policy,
    skipSimulation: !built.descriptor.usesLiveRpc,
  });
  return { report, markdown: formatAuditReceiptMarkdown(report) };
}

export async function analyzeInputApi(params: {
  input: string;
  network: NetworkName;
  policy: PolicyConfig;
}): Promise<{ report: FirewallReport; markdown: string }> {
  const cleaned = params.input.trim();
  const isHash = /^[0-9a-fA-F]{64}$/.test(cleaned);

  if (await hasLocalBackend()) {
    const res = await fetch("/api/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        ...(isHash ? { txHash: cleaned } : { xdr: cleaned }),
        network: params.network,
        policy: params.policy,
      }),
    });
    const data = (await res.json()) as {
      report?: FirewallReport;
      markdown?: string;
      error?: string;
    };
    if (!res.ok || !data.report) throw new Error(data.error || "Analysis failed");
    return { report: data.report, markdown: data.markdown || "" };
  }

  const report = isHash
    ? await analyzeTransactionHash(cleaned, { network: params.network, policy: params.policy })
    : await analyzeTransactionXdr(cleaned, { network: params.network, policy: params.policy });
  return { report, markdown: formatAuditReceiptMarkdown(report) };
}

export async function loadOnChainPolicyApi(
  contractId: string,
  owner: string,
  network: NetworkName = "testnet"
): Promise<OnChainPolicyResult> {
  if (await hasLocalBackend()) {
    const res = await fetch(
      `/api/registry/policy?contractId=${encodeURIComponent(contractId)}&owner=${encodeURIComponent(owner)}&network=${network}`
    );
    const data = (await res.json()) as OnChainPolicyResult & { error?: string };
    if (!res.ok) throw new Error(data.error || "Contract read failed");
    return data;
  }
  return fetchOnChainPolicy(contractId, owner, network);
}
