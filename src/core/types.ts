export type NetworkName = "testnet" | "mainnet";

export type Verdict = "ALLOW" | "WARN" | "BLOCK";

export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";

export interface PolicyConfig {
  /** Maximum single-tx XLM / token outflow before flagging (in XLM, e.g. 100) */
  maxOutflowXlm: number;
  /** Maximum token approval amount before flagging unbounded/high allowance (in whole tokens assuming 7 decimals) */
  maxApprovalTokens: number;
  /** Maximum acceptable transaction fee in stroops (default 10_000_000 = 1 XLM) */
  maxFeeStroops: number;
  /** Block any SetOptions operation that alters master weight, thresholds, or signers */
  blockSignerChanges: boolean;
  /** Block AccountMerge operations that drain and close the source account */
  blockAccountMerge: boolean;
  /** Block Soroban contract WASM upgrades / admin changes */
  blockContractUpgrades: boolean;
  /** Require finite timebounds (maxTime > 0) so pre-signed txs cannot live forever */
  requireTimebounds: boolean;
  /** Contracts explicitly trusted by the user/org (C... strkey IDs) */
  allowlistedContracts: string[];
  /** Addresses explicitly blocked (G... or C... strkey IDs) */
  blockedAddresses: string[];
}

export interface Finding {
  id: string;
  severity: Severity;
  title: string;
  summary: string;
  recommendation: string;
  evidence?: Record<string, unknown>;
}

export interface ParsedOperation {
  index: number;
  type: string;
  source?: string;
  summary: string;
  details: Record<string, unknown>;
  /** Populated for invokeHostFunction -> invokeContract */
  contractCall?: {
    contractId: string;
    functionName: string;
    args: unknown[];
  };
  /** Populated for invokeHostFunction -> createContract / uploadWasm */
  hostFunctionKind?: string;
}

export interface AuthInvocationNode {
  kind: "contract" | "createContract" | "unknown";
  contractId?: string;
  functionName?: string;
  args: unknown[];
  subInvocations: AuthInvocationNode[];
}

export interface DecodedAuthEntry {
  credentialsType: "sourceAccount" | "address";
  signerAddress?: string;
  nonce?: string;
  signatureExpirationLedger?: number;
  rootInvocation: AuthInvocationNode;
}

export interface StateChangeItem {
  kind: "created" | "updated" | "deleted";
  ledgerKeyType: string;
  contractId?: string;
  keySummary: string;
  before?: unknown;
  after?: unknown;
}

export interface BalanceDelta {
  address: string;
  asset: string;
  contractId?: string;
  /** Raw delta in stroops (signed string) */
  deltaStroops: string;
  /** Human-readable amount assuming 7 decimals (signed string) */
  deltaFormatted: string;
  source: "operation" | "soroban_event" | "state_change";
}

export interface ResourceSummary {
  declaredFeeStroops: number;
  minResourceFeeStroops?: number;
  latestLedger?: number;
  hasRestorePreamble: boolean;
  restoreMinResourceFee?: string;
  footprintReadOnlyCount: number;
  footprintReadWriteCount: number;
  authEntryCount: number;
  eventCount: number;
}

export interface DecodedEvent {
  contractId?: string;
  topics: unknown[];
  value: unknown;
}

export interface SimulationResult {
  executed: boolean;
  rpcUrl?: string;
  status: "success" | "error" | "skipped" | "restore_required";
  errorMessage?: string;
  returnValue?: unknown;
  resources: ResourceSummary;
  authEntries: DecodedAuthEntry[];
  stateChanges: StateChangeItem[];
  events: DecodedEvent[];
  balanceDeltas: BalanceDelta[];
}

export interface ParsedTransaction {
  envelopeType: string;
  txHash: string;
  sourceAccount: string;
  sequence: string;
  feeStroops: number;
  memoType: string;
  memoValue?: string;
  timebounds?: {
    minTime: string;
    maxTime: string;
  };
  signatureCount: number;
  isSoroban: boolean;
  operations: ParsedOperation[];
  embeddedAuthEntries: DecodedAuthEntry[];
}

export interface FirewallReport {
  analyzedAt: string;
  network: NetworkName;
  verdict: Verdict;
  riskScore: number;
  policy: PolicyConfig;
  transaction: ParsedTransaction;
  simulation: SimulationResult;
  findings: Finding[];
  balanceDeltas: BalanceDelta[];
  rawXdr: string;
}
