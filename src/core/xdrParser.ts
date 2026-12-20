import {
  FeeBumpTransaction,
  Networks,
  StrKey,
  Transaction,
  TransactionBuilder,
  xdr,
} from "@stellar/stellar-sdk";
import { decodeAuthEntry } from "./authInspector.js";
import { decodeScAddress, decodeScVal, formatStroops, toJsonSafe } from "./scval.js";
import type {
  BalanceDelta,
  DecodedAuthEntry,
  NetworkName,
  ParsedOperation,
  ParsedTransaction,
} from "./types.js";

export function getNetworkPassphrase(network: NetworkName): string {
  return network === "mainnet" ? Networks.PUBLIC : Networks.TESTNET;
}

function formatAsset(asset: unknown): string {
  if (!asset || typeof asset !== "object") return "XLM";
  const a = asset as { code?: string; issuer?: string; isNative?: () => boolean };
  if (typeof a.isNative === "function" && a.isNative()) return "XLM";
  if (!a.issuer) return a.code || "XLM";
  return `${a.code}:${a.issuer.slice(0, 6)}...${a.issuer.slice(-4)}`;
}

function formatSignerKey(signer: unknown): string {
  if (!signer || typeof signer !== "object") return "unknown";
  const s = signer as Record<string, unknown>;
  if (typeof s.ed25519PublicKey === "string") return s.ed25519PublicKey;
  if (typeof s.sha256Hash === "string") return `sha256:${s.sha256Hash}`;
  if (typeof s.preAuthTx === "string") return `preAuthTx:${s.preAuthTx}`;
  if (typeof s.ed25519SignedPayload === "string") return s.ed25519SignedPayload;
  return JSON.stringify(toJsonSafe(signer));
}

function parseInvokeHostFunction(
  op: Record<string, unknown>,
  rawOp: xdr.Operation | undefined
): {
  summary: string;
  details: Record<string, unknown>;
  contractCall?: ParsedOperation["contractCall"];
  hostFunctionKind: string;
  authEntries: DecodedAuthEntry[];
} {
  const authEntries: DecodedAuthEntry[] = [];

  let hostFn: xdr.HostFunction | undefined;
  if (rawOp && rawOp.body.type === "invokeHostFunction") {
    const ihf = rawOp.body.invokeHostFunctionOp;
    hostFn = ihf.hostFunction;
    for (const a of ihf.auth || []) {
      authEntries.push(decodeAuthEntry(a));
    }
  } else if (op.func && typeof op.func === "object" && "type" in op.func) {
    hostFn = op.func as xdr.HostFunction;
  }

  if (!hostFn) {
    return {
      summary: "Invoke Soroban host function",
      details: toJsonSafe(op) as Record<string, unknown>,
      hostFunctionKind: "unknown",
      authEntries,
    };
  }

  const kind = hostFn.type;
  if (hostFn.type === "hostFunctionTypeInvokeContract") {
    const ic = hostFn.invokeContract;
    const contractId = decodeScAddress(ic.contractAddress) || "unknown-contract";
    const functionName = ic.functionName.toString();
    const args = (ic.args || []).map((a: xdr.ScVal) => decodeScVal(a));
    return {
      summary: `Invoke ${contractId.slice(0, 8)}...${contractId.slice(-4)}::${functionName}(${args.length} args)`,
      details: { contractId, functionName, args },
      contractCall: { contractId, functionName, args },
      hostFunctionKind: kind,
      authEntries,
    };
  }

  if (hostFn.type === "hostFunctionTypeUploadContractWasm") {
    const wasmBytes = hostFn.wasm;
    return {
      summary: `Upload Soroban contract WASM (${wasmBytes.length} bytes)`,
      details: { wasmBytesLength: wasmBytes.length },
      hostFunctionKind: kind,
      authEntries,
    };
  }

  return {
    summary: `Soroban host function: ${kind}`,
    details: { hostFunctionKind: kind },
    hostFunctionKind: kind,
    authEntries,
  };
}

export function parseTransactionEnvelope(
  xdrString: string,
  network: NetworkName
): {
  tx: Transaction | FeeBumpTransaction;
  innerTx: Transaction;
  parsed: ParsedTransaction;
  operationBalanceDeltas: BalanceDelta[];
} {
  const trimmed = xdrString.trim();
  const passphrase = getNetworkPassphrase(network);
  const tx = TransactionBuilder.fromXDR(trimmed, passphrase);

  const isFeeBump = tx instanceof FeeBumpTransaction;
  const innerTx: Transaction = isFeeBump ? tx.innerTransaction : tx;

  const envelope = xdr.TransactionEnvelope.fromXDR(trimmed, "base64");
  const envelopeType = envelope.type;

  let rawOps: xdr.Operation[] = [];
  if (envelope.type === "envelopeTypeTx") {
    rawOps = envelope.v1.tx.operations;
  } else if (envelope.type === "envelopeTypeTxV0") {
    rawOps = envelope.v0.tx.operations;
  } else if (envelope.type === "envelopeTypeTxFeeBump") {
    const innerEnv = envelope.feeBump.tx.innerTx;
    if (innerEnv.type === "envelopeTypeTx") {
      rawOps = innerEnv.v1.tx.operations;
    }
  }

  const embeddedAuthEntries: DecodedAuthEntry[] = [];
  const operations: ParsedOperation[] = [];
  const operationBalanceDeltas: BalanceDelta[] = [];
  let isSoroban = false;

  innerTx.operations.forEach((opObj, idx) => {
    const op = opObj as unknown as Record<string, unknown>;
    const type = String(op.type || "unknown");
    const source = typeof op.source === "string" ? op.source : undefined;
    const effectiveSource = source || innerTx.source;

    if (
      type === "invokeHostFunction" ||
      type === "extendFootprintTtl" ||
      type === "restoreFootprint"
    ) {
      isSoroban = true;
    }

    if (type === "invokeHostFunction") {
      const parsedHost = parseInvokeHostFunction(op, rawOps[idx]);
      embeddedAuthEntries.push(...parsedHost.authEntries);
      operations.push({
        index: idx,
        type,
        source,
        summary: parsedHost.summary,
        details: parsedHost.details,
        contractCall: parsedHost.contractCall,
        hostFunctionKind: parsedHost.hostFunctionKind,
      });
      return;
    }

    if (type === "payment") {
      const asset = formatAsset(op.asset);
      const amount = String(op.amount || "0");
      const dest = String(op.destination || "");
      operations.push({
        index: idx,
        type,
        source,
        summary: `Send ${amount} ${asset} to ${dest.slice(0, 8)}...${dest.slice(-4)}`,
        details: { destination: dest, asset, amount },
      });
      const stroops = decimalToStroops(amount);
      if (stroops !== null) {
        const cleanAmt = formatStroops(stroops);
        operationBalanceDeltas.push({
          address: effectiveSource,
          asset,
          deltaStroops: (-stroops).toString(),
          deltaFormatted: `-${cleanAmt}`,
          source: "operation",
        });
        operationBalanceDeltas.push({
          address: dest,
          asset,
          deltaStroops: stroops.toString(),
          deltaFormatted: `+${cleanAmt}`,
          source: "operation",
        });
      }
      return;
    }

    if (type === "accountMerge") {
      const dest = String(op.destination || "");
      operations.push({
        index: idx,
        type,
        source,
        summary: `MERGE & DRAIN entire account into ${dest.slice(0, 8)}...${dest.slice(-4)}`,
        details: { destination: dest },
      });
      return;
    }

    if (type === "setOptions") {
      const changedFields: string[] = [];
      const details: Record<string, unknown> = {};
      for (const field of [
        "masterWeight",
        "lowThreshold",
        "medThreshold",
        "highThreshold",
        "homeDomain",
        "setFlags",
        "clearFlags",
        "inflationDest",
      ]) {
        if (op[field] !== undefined) {
          changedFields.push(`${field}=${String(op[field])}`);
          details[field] = op[field];
        }
      }
      if (op.signer) {
        const signerObj = op.signer as Record<string, unknown>;
        const signerKey = formatSignerKey(signerObj);
        changedFields.push(`signer(${signerKey.slice(0, 10)}..., w=${String(signerObj.weight)})`);
        details.signer = { key: signerKey, weight: signerObj.weight };
      }
      operations.push({
        index: idx,
        type,
        source,
        summary: `SetOptions: ${changedFields.join(", ") || "no fields"}`,
        details,
      });
      return;
    }

    if (type === "changeTrust") {
      const asset = formatAsset(op.line);
      const limit = String(op.limit ?? "max");
      operations.push({
        index: idx,
        type,
        source,
        summary: `ChangeTrust ${asset} (limit=${limit})`,
        details: { asset, limit },
      });
      return;
    }

    if (type === "pathPaymentStrictSend" || type === "pathPaymentStrictReceive") {
      const sendAsset = formatAsset(op.sendAsset);
      const destAsset = formatAsset(op.destAsset);
      const amount = String(op.sendAmount || op.destAmount || "0");
      operations.push({
        index: idx,
        type,
        source,
        summary: `${type} ${amount} ${sendAsset} -> ${destAsset}`,
        details: toJsonSafe({
          sendAsset,
          destAsset,
          sendAmount: op.sendAmount,
          destMin: op.destMin,
          sendMax: op.sendMax,
          destAmount: op.destAmount,
          destination: op.destination,
        }) as Record<string, unknown>,
      });
      return;
    }

    operations.push({
      index: idx,
      type,
      source,
      summary: `${type}`,
      details: toJsonSafe(op) as Record<string, unknown>,
    });
  });

  const memoType = innerTx.memo.type || "none";
  const memoValue =
    innerTx.memo.value !== null && innerTx.memo.value !== undefined
      ? Buffer.isBuffer(innerTx.memo.value) || innerTx.memo.value instanceof Uint8Array
        ? Buffer.from(innerTx.memo.value).toString("hex")
        : String(innerTx.memo.value)
      : undefined;

  const tb = innerTx.timeBounds;
  const timebounds = tb
    ? { minTime: String(tb.minTime), maxTime: String(tb.maxTime) }
    : undefined;

  const parsed: ParsedTransaction = {
    envelopeType,
    txHash: Buffer.from(tx.hash()).toString("hex"),
    sourceAccount: innerTx.source,
    sequence: innerTx.sequence,
    feeStroops: Number(isFeeBump ? tx.fee : innerTx.fee),
    memoType,
    memoValue,
    timebounds,
    signatureCount: tx.signatures.length,
    isSoroban,
    operations,
    embeddedAuthEntries,
  };

  return { tx, innerTx, parsed, operationBalanceDeltas };
}

export function decimalToStroops(amountStr: string): bigint | null {
  const m = /^(\d+)(?:\.(\d+))?$/.exec(amountStr.trim());
  if (!m) return null;
  const whole = BigInt(m[1]);
  const frac = (m[2] || "").slice(0, 7).padEnd(7, "0");
  return whole * 10_000_000n + BigInt(frac);
}

export function isValidStellarAddress(addr: string): boolean {
  return StrKey.isValidEd25519PublicKey(addr) || StrKey.isValidContract(addr);
}
