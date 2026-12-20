import type { PolicyConfig } from "./types.js";

/** Stellar Testnet Native XLM Stellar Asset Contract (SAC) */
export const TESTNET_NATIVE_XLM_SAC =
  "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC";

/** Stellar Mainnet Native XLM Stellar Asset Contract (SAC) */
export const MAINNET_NATIVE_XLM_SAC =
  "CAS3J7GYLGXMF6TDJBBYYSE3HQ6BBSMLNUQ34T6TZMYMW2EVH34XOWMA";

export const DEFAULT_POLICY: PolicyConfig = {
  maxOutflowXlm: 100,
  maxApprovalTokens: 500,
  maxFeeStroops: 10_000_000, // 1 XLM
  blockSignerChanges: true,
  blockAccountMerge: true,
  blockContractUpgrades: true,
  requireTimebounds: true,
  allowlistedContracts: [TESTNET_NATIVE_XLM_SAC, MAINNET_NATIVE_XLM_SAC],
  blockedAddresses: [],
};

export const POLICY_PRESETS: Record<"strict" | "balanced" | "treasury", PolicyConfig> = {
  strict: {
    ...DEFAULT_POLICY,
    maxOutflowXlm: 25,
    maxApprovalTokens: 100,
    maxFeeStroops: 2_000_000,
  },
  balanced: { ...DEFAULT_POLICY },
  treasury: {
    ...DEFAULT_POLICY,
    maxOutflowXlm: 1000,
    maxApprovalTokens: 2500,
    maxFeeStroops: 25_000_000,
  },
};

export function mergePolicy(override?: Partial<PolicyConfig>): PolicyConfig {
  if (!override) return { ...DEFAULT_POLICY };
  return {
    maxOutflowXlm:
      typeof override.maxOutflowXlm === "number" && override.maxOutflowXlm >= 0
        ? override.maxOutflowXlm
        : DEFAULT_POLICY.maxOutflowXlm,
    maxApprovalTokens:
      typeof override.maxApprovalTokens === "number" && override.maxApprovalTokens >= 0
        ? override.maxApprovalTokens
        : DEFAULT_POLICY.maxApprovalTokens,
    maxFeeStroops:
      typeof override.maxFeeStroops === "number" && override.maxFeeStroops >= 0
        ? override.maxFeeStroops
        : DEFAULT_POLICY.maxFeeStroops,
    blockSignerChanges:
      typeof override.blockSignerChanges === "boolean"
        ? override.blockSignerChanges
        : DEFAULT_POLICY.blockSignerChanges,
    blockAccountMerge:
      typeof override.blockAccountMerge === "boolean"
        ? override.blockAccountMerge
        : DEFAULT_POLICY.blockAccountMerge,
    blockContractUpgrades:
      typeof override.blockContractUpgrades === "boolean"
        ? override.blockContractUpgrades
        : DEFAULT_POLICY.blockContractUpgrades,
    requireTimebounds:
      typeof override.requireTimebounds === "boolean"
        ? override.requireTimebounds
        : DEFAULT_POLICY.requireTimebounds,
    allowlistedContracts: Array.isArray(override.allowlistedContracts)
      ? override.allowlistedContracts.filter((s): s is string => typeof s === "string" && s.length > 0)
      : [...DEFAULT_POLICY.allowlistedContracts],
    blockedAddresses: Array.isArray(override.blockedAddresses)
      ? override.blockedAddresses.filter((s): s is string => typeof s === "string" && s.length > 0)
      : [...DEFAULT_POLICY.blockedAddresses],
  };
}
