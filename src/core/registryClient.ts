import {
  Account,
  Address,
  Contract,
  Networks,
  TransactionBuilder,
  rpc,
  xdr,
} from "@stellar/stellar-sdk";
import { decodeScVal, tryParseBigInt } from "./scval.js";
import { hexToBytes } from "./bytes.js";
import { RPC_ENDPOINTS } from "./rpcSimulator.js";
import { mergePolicy } from "./policy.js";
import type { NetworkName, PolicyConfig } from "./types.js";

/** Default dummy source account used only for read-only Soroban RPC simulateTransaction calls */
const SIM_SOURCE_ACCOUNT = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";

export interface OnChainPolicyResult {
  found: boolean;
  contractId: string;
  owner: string;
  policy?: PolicyConfig;
  trustedContracts: string[];
  updatedLedger?: number;
}

export interface OnChainAuditReceipt {
  found: boolean;
  contractId: string;
  txHash: string;
  auditor?: string;
  verdict?: string;
  riskScore?: number;
  findingCount?: number;
  ledger?: number;
}

async function simulateReadOnly(
  contractId: string,
  method: string,
  args: xdr.ScVal[],
  network: NetworkName
): Promise<unknown> {
  const server = new rpc.Server(RPC_ENDPOINTS[network]);
  const contract = new Contract(contractId);
  const tx = new TransactionBuilder(new Account(SIM_SOURCE_ACCOUNT, "0"), {
    fee: "100",
    networkPassphrase: network === "mainnet" ? Networks.PUBLIC : Networks.TESTNET,
  })
    .addOperation(contract.call(method, ...args))
    .setTimeout(30)
    .build();

  const sim = await server.simulateTransaction(tx);
  if (rpc.Api.isSimulationError(sim)) {
    throw new Error(`Registry read ${method}() failed: ${sim.error}`);
  }
  return sim.result?.retval ? decodeScVal(sim.result.retval) : null;
}

/**
 * Fetch an owner's on-chain SoroGuard Policy + trusted allowlist from the deployed Soroban Policy Registry.
 */
export async function fetchOnChainPolicy(
  contractId: string,
  ownerAddress: string,
  network: NetworkName = "testnet"
): Promise<OnChainPolicyResult> {
  const ownerSc = new Address(ownerAddress).toScVal();
  const [rawPolicy, rawTrusted] = await Promise.all([
    simulateReadOnly(contractId, "get_policy", [ownerSc], network),
    simulateReadOnly(contractId, "get_trusted_contracts", [ownerSc], network),
  ]);

  const trustedContracts = Array.isArray(rawTrusted)
    ? rawTrusted.filter((s): s is string => typeof s === "string")
    : [];

  if (!rawPolicy || typeof rawPolicy !== "object") {
    return {
      found: false,
      contractId,
      owner: ownerAddress,
      trustedContracts,
    };
  }

  const p = rawPolicy as Record<string, unknown>;
  const outflowStroops = tryParseBigInt(p.max_outflow_stroops) ?? 1_000_000_000n;
  const approvalStroops = tryParseBigInt(p.max_approval_stroops) ?? 5_000_000_000n;
  const maxFee = Number(p.max_fee_stroops ?? 10_000_000);

  const policy = mergePolicy({
    maxOutflowXlm: Number(outflowStroops / 10_000_000n),
    maxApprovalTokens: Number(approvalStroops / 10_000_000n),
    maxFeeStroops: maxFee,
    blockSignerChanges: Boolean(p.block_signer_changes),
    blockAccountMerge: Boolean(p.block_account_merge),
    blockContractUpgrades: Boolean(p.block_contract_upgrades),
    requireTimebounds: Boolean(p.require_timebounds),
    allowlistedContracts: trustedContracts,
  });

  return {
    found: true,
    contractId,
    owner: ownerAddress,
    policy,
    trustedContracts,
    updatedLedger: typeof p.updated_ledger === "number" ? p.updated_ledger : undefined,
  };
}

/**
 * Fetch an anchored pre-flight firewall AuditReceipt from the deployed Soroban Policy Registry.
 */
export async function fetchOnChainReceipt(
  contractId: string,
  txHashHex: string,
  network: NetworkName = "testnet"
): Promise<OnChainAuditReceipt> {
  const bytes = hexToBytes(txHashHex);
  if (bytes.length !== 32) {
    throw new Error("txHash must be a 64-character hex string (32 bytes)");
  }
  const raw = await simulateReadOnly(
    contractId,
    "get_verdict",
    [xdr.ScVal.scvBytes(bytes)],
    network
  );

  if (!raw || typeof raw !== "object") {
    return { found: false, contractId, txHash: txHashHex };
  }

  const r = raw as Record<string, unknown>;
  return {
    found: true,
    contractId,
    txHash: txHashHex,
    auditor: typeof r.auditor === "string" ? r.auditor : undefined,
    verdict: typeof r.verdict === "string" ? r.verdict : undefined,
    riskScore: typeof r.risk_score === "number" ? r.risk_score : undefined,
    findingCount: typeof r.finding_count === "number" ? r.finding_count : undefined,
    ledger: typeof r.ledger === "number" ? r.ledger : undefined,
  };
}
