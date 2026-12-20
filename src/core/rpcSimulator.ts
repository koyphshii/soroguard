import { FeeBumpTransaction, rpc, Transaction } from "@stellar/stellar-sdk";
import { decodeAuthEntry } from "./authInspector.js";
import { decodeScVal } from "./scval.js";
import { decodeEventsAndBalances, decodeStateChanges } from "./stateDiff.js";
import type { NetworkName, SimulationResult } from "./types.js";

export const RPC_ENDPOINTS: Record<NetworkName, string> = {
  testnet: "https://soroban-testnet.stellar.org",
  mainnet: "https://mainnet.sorobanrpc.com",
};

export const HORIZON_ENDPOINTS: Record<NetworkName, string> = {
  testnet: "https://horizon-testnet.stellar.org",
  mainnet: "https://horizon.stellar.org",
};

export async function fetchTxXdrByHash(
  txHash: string,
  network: NetworkName
): Promise<string> {
  const base = HORIZON_ENDPOINTS[network];
  const res = await fetch(`${base}/transactions/${encodeURIComponent(txHash.trim())}`);
  if (!res.ok) {
    throw new Error(`Horizon lookup failed (${res.status}) for tx ${txHash} on ${network}`);
  }
  const data = (await res.json()) as { envelope_xdr?: string };
  if (!data.envelope_xdr) {
    throw new Error(`No envelope_xdr returned by Horizon for tx ${txHash}`);
  }
  return data.envelope_xdr;
}

export async function simulateOnSorobanRpc(
  tx: Transaction | FeeBumpTransaction,
  declaredFeeStroops: number,
  network: NetworkName,
  rpcUrlOverride?: string
): Promise<SimulationResult> {
  const rpcUrl = rpcUrlOverride || RPC_ENDPOINTS[network];
  const server = new rpc.Server(rpcUrl);

  try {
    const sim = await server.simulateTransaction(tx);

    if (rpc.Api.isSimulationError(sim)) {
      const { events, balanceDeltas } = decodeEventsAndBalances(sim.events);
      return {
        executed: true,
        rpcUrl,
        status: "error",
        errorMessage: sim.error,
        resources: {
          declaredFeeStroops,
          latestLedger: sim.latestLedger,
          hasRestorePreamble: false,
          footprintReadOnlyCount: 0,
          footprintReadWriteCount: 0,
          authEntryCount: 0,
          eventCount: events.length,
        },
        authEntries: [],
        stateChanges: [],
        events,
        balanceDeltas,
      };
    }

    const isRestore = rpc.Api.isSimulationRestore(sim);
    const resultAuth = (sim.result?.auth || []).map((a) => decodeAuthEntry(a));
    const returnValue = sim.result?.retval ? decodeScVal(sim.result.retval) : undefined;
    const stateChanges = decodeStateChanges(sim.stateChanges);
    const { events, balanceDeltas } = decodeEventsAndBalances(sim.events);

    let readOnlyCount = 0;
    let readWriteCount = 0;
    try {
      const fp = sim.transactionData?.build().resources.footprint;
      if (fp) {
        readOnlyCount = fp.readOnly.length;
        readWriteCount = fp.readWrite.length;
      }
    } catch {
      // ignore if transactionData not present
    }

    const minResourceFeeStroops = sim.minResourceFee
      ? Number(sim.minResourceFee)
      : undefined;

    return {
      executed: true,
      rpcUrl,
      status: isRestore ? "restore_required" : "success",
      returnValue,
      resources: {
        declaredFeeStroops,
        minResourceFeeStroops,
        latestLedger: sim.latestLedger,
        hasRestorePreamble: isRestore,
        restoreMinResourceFee: isRestore
          ? String(sim.restorePreamble.minResourceFee)
          : undefined,
        footprintReadOnlyCount: readOnlyCount,
        footprintReadWriteCount: readWriteCount,
        authEntryCount: resultAuth.length,
        eventCount: events.length,
      },
      authEntries: resultAuth,
      stateChanges,
      events,
      balanceDeltas,
    };
  } catch (err) {
    return {
      executed: false,
      rpcUrl,
      status: "error",
      errorMessage: err instanceof Error ? err.message : String(err),
      resources: {
        declaredFeeStroops,
        hasRestorePreamble: false,
        footprintReadOnlyCount: 0,
        footprintReadWriteCount: 0,
        authEntryCount: 0,
        eventCount: 0,
      },
      authEntries: [],
      stateChanges: [],
      events: [],
      balanceDeltas: [],
    };
  }
}

export function emptySkippedSimulation(declaredFeeStroops: number): SimulationResult {
  return {
    executed: false,
    status: "skipped",
    resources: {
      declaredFeeStroops,
      hasRestorePreamble: false,
      footprintReadOnlyCount: 0,
      footprintReadWriteCount: 0,
      authEntryCount: 0,
      eventCount: 0,
    },
    authEntries: [],
    stateChanges: [],
    events: [],
    balanceDeltas: [],
  };
}
