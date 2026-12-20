import { Address, rpc, xdr } from "@stellar/stellar-sdk";
import { decodeScAddress, decodeScVal, formatStroops, tryParseBigInt } from "./scval.js";
import { MAINNET_NATIVE_XLM_SAC, TESTNET_NATIVE_XLM_SAC } from "./policy.js";
import type { BalanceDelta, DecodedEvent, StateChangeItem } from "./types.js";

function assetLabelForContract(contractId?: string): string {
  if (!contractId) return "TOKEN";
  if (contractId === TESTNET_NATIVE_XLM_SAC || contractId === MAINNET_NATIVE_XLM_SAC) {
    return "XLM (SAC)";
  }
  return `SAC:${contractId.slice(0, 6)}...${contractId.slice(-4)}`;
}

function summarizeLedgerKey(key: xdr.LedgerKey): {
  ledgerKeyType: string;
  contractId?: string;
  keySummary: string;
} {
  try {
    if (key.type === "contractData") {
      const cd = key.contractData;
      const contractId = decodeScAddress(cd.contract);
      const decodedKey = decodeScVal(cd.key);
      const dur = String(cd.durability);
      return {
        ledgerKeyType: `contractData(${dur})`,
        contractId,
        keySummary: JSON.stringify(decodedKey),
      };
    }
    if (key.type === "contractCode") {
      const hash = Buffer.from(key.contractCode.hash.toXdrObject()).toString("hex");
      return {
        ledgerKeyType: "contractCode",
        keySummary: `wasm:${hash.slice(0, 16)}...`,
      };
    }
    if (key.type === "account") {
      const pk = key.account.accountId;
      if (pk.type === "publicKeyTypeEd25519") {
        return {
          ledgerKeyType: "account",
          keySummary: Address.account(Buffer.from(pk.ed25519.toXdrObject())).toString(),
        };
      }
    }
    if (key.type === "trustline") {
      return {
        ledgerKeyType: "trustline",
        keySummary: "trustline entry",
      };
    }
  } catch {
    // fallback
  }
  return {
    ledgerKeyType: key.type,
    keySummary: key.type,
  };
}

function decodeLedgerEntryValue(entry?: xdr.LedgerEntry | null): unknown {
  if (!entry) return undefined;
  const data = entry.data;
  try {
    if (data.type === "contractData") {
      return decodeScVal(data.contractData.val);
    }
    if (data.type === "account") {
      const acc = data.account;
      return {
        balanceStroops: acc.balance.toString(),
        balanceXlm: formatStroops(acc.balance.toString()),
        seqNum: acc.seqNum.toString(),
        numSubEntries: acc.numSubEntries,
      };
    }
    if (data.type === "trustline") {
      const tl = data.trustLine;
      return {
        balanceStroops: tl.balance.toString(),
        limitStroops: tl.limit.toString(),
      };
    }
    if (data.type === "contractCode") {
      return { wasmBytes: data.contractCode.code.length };
    }
  } catch {
    // ignore
  }
  return `<${data.type}>`;
}

/**
 * Decode stateChanges array returned by Soroban RPC simulateTransaction (Protocol 22+ / 30).
 */
export function decodeStateChanges(
  rawChanges?: rpc.Api.SimulateTransactionSuccessResponse["stateChanges"]
): StateChangeItem[] {
  if (!rawChanges || !Array.isArray(rawChanges)) return [];
  const items: StateChangeItem[] = [];

  for (const ch of rawChanges) {
    try {
      const key =
        typeof ch.key === "string"
          ? xdr.LedgerKey.fromXDR(ch.key, "base64")
          : (ch.key as xdr.LedgerKey);
      const beforeEntry =
        typeof ch.before === "string"
          ? xdr.LedgerEntry.fromXDR(ch.before, "base64")
          : (ch.before as xdr.LedgerEntry | null | undefined);
      const afterEntry =
        typeof ch.after === "string"
          ? xdr.LedgerEntry.fromXDR(ch.after, "base64")
          : (ch.after as xdr.LedgerEntry | null | undefined);

      const summary = summarizeLedgerKey(key);
      const kind: StateChangeItem["kind"] =
        ch.type === 1 || (!beforeEntry && afterEntry)
          ? "created"
          : ch.type === 3 || (beforeEntry && !afterEntry)
            ? "deleted"
            : "updated";

      items.push({
        kind,
        ledgerKeyType: summary.ledgerKeyType,
        contractId: summary.contractId,
        keySummary: summary.keySummary,
        before: decodeLedgerEntryValue(beforeEntry),
        after: decodeLedgerEntryValue(afterEntry),
      });
    } catch {
      // skip malformed entry safely
    }
  }
  return items;
}

/**
 * Decode diagnostic events from simulateTransaction and extract SAC token transfer/mint/burn balance deltas.
 */
export function decodeEventsAndBalances(
  rawEvents?: xdr.DiagnosticEvent[]
): { events: DecodedEvent[]; balanceDeltas: BalanceDelta[] } {
  const events: DecodedEvent[] = [];
  const balanceDeltas: BalanceDelta[] = [];

  if (!rawEvents || !Array.isArray(rawEvents)) {
    return { events, balanceDeltas };
  }

  for (const diag of rawEvents) {
    try {
      const ev =
        typeof diag === "string"
          ? xdr.DiagnosticEvent.fromXDR(diag, "base64").event
          : diag.event;
      const body = ev.body;
      if (body.type !== "v0") continue;
      const v0 = body.v0;
      const contractHash = ev.contractId;
      const contractId = contractHash
        ? Address.contract(Buffer.from(contractHash.toXdrObject())).toString()
        : undefined;
      const topics = (v0.topics || []).map((t: xdr.ScVal) => decodeScVal(t));
      const value = decodeScVal(v0.data);

      events.push({ contractId, topics, value });

      // Detect SEP-41 / SAC standard token events
      const evName = typeof topics[0] === "string" ? topics[0] : "";
      const amount = extractEventAmount(value);
      if (amount !== null && amount > 0n) {
        const asset =
          typeof topics[3] === "string" && topics[3].length > 0
            ? topics[3]
            : assetLabelForContract(contractId);

        if (evName === "transfer" && typeof topics[1] === "string" && typeof topics[2] === "string") {
          balanceDeltas.push({
            address: topics[1],
            asset,
            contractId,
            deltaStroops: (-amount).toString(),
            deltaFormatted: `-${formatStroops(amount)}`,
            source: "soroban_event",
          });
          balanceDeltas.push({
            address: topics[2],
            asset,
            contractId,
            deltaStroops: amount.toString(),
            deltaFormatted: `+${formatStroops(amount)}`,
            source: "soroban_event",
          });
        } else if (evName === "mint" && typeof topics[2] === "string") {
          balanceDeltas.push({
            address: topics[2],
            asset,
            contractId,
            deltaStroops: amount.toString(),
            deltaFormatted: `+${formatStroops(amount)}`,
            source: "soroban_event",
          });
        } else if (evName === "burn" && typeof topics[1] === "string") {
          balanceDeltas.push({
            address: topics[1],
            asset,
            contractId,
            deltaStroops: (-amount).toString(),
            deltaFormatted: `-${formatStroops(amount)}`,
            source: "soroban_event",
          });
        }
      }
    } catch {
      // skip non-v0 or malformed events
    }
  }

  return { events, balanceDeltas };
}

function extractEventAmount(val: unknown): bigint | null {
  const direct = tryParseBigInt(val);
  if (direct !== null) return direct;
  if (val && typeof val === "object" && "amount" in (val as Record<string, unknown>)) {
    return tryParseBigInt((val as Record<string, unknown>).amount);
  }
  return null;
}
