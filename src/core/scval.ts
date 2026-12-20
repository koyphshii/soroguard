import { Address, scValToNative, xdr } from "@stellar/stellar-sdk";

const STROOPS_PER_UNIT = 10_000_000n;

/**
 * Format signed stroops (7 decimal places) into a clean human-readable decimal string.
 */
export function formatStroops(raw: bigint | string | number): string {
  const val = typeof raw === "bigint" ? raw : BigInt(String(raw));
  const sign = val < 0n ? "-" : "";
  const abs = val < 0n ? -val : val;
  const whole = abs / STROOPS_PER_UNIT;
  const frac = abs % STROOPS_PER_UNIT;
  if (frac === 0n) return `${sign}${whole.toString()}`;
  const fracStr = frac.toString().padStart(7, "0").replace(/0+$/, "");
  return `${sign}${whole.toString()}.${fracStr}`;
}

/**
 * Safely convert any decoded JS value (including BigInt, Uint8Array, Maps) into JSON-safe values.
 */
export function toJsonSafe(value: unknown, depth = 0): unknown {
  if (depth > 12) return "[max-depth]";
  if (value === null || value === undefined) return value;
  if (typeof value === "bigint") return value.toString();
  if (typeof value === "string" || typeof value === "number" || typeof value === "boolean") {
    return value;
  }
  if (value instanceof Uint8Array || Buffer.isBuffer(value)) {
    const buf = Buffer.from(value);
    if (buf.length <= 64) {
      return `0x${buf.toString("hex")}`;
    }
    return `0x${buf.subarray(0, 32).toString("hex")}...(${buf.length} bytes)`;
  }
  if (Array.isArray(value)) {
    return value.map((v) => toJsonSafe(v, depth + 1));
  }
  if (value instanceof Map) {
    const out: Record<string, unknown> = {};
    for (const [k, v] of value.entries()) {
      out[String(toJsonSafe(k, depth + 1))] = toJsonSafe(v, depth + 1);
    }
    return out;
  }
  if (typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = toJsonSafe(v, depth + 1);
    }
    return out;
  }
  return String(value);
}

/**
 * Decode an xdr.ScVal (or base64-encoded ScVal) into readable, JSON-serializable data.
 */
export function decodeScVal(input: xdr.ScVal | string | undefined | null): unknown {
  if (!input) return null;
  let scVal: xdr.ScVal;
  if (typeof input === "string") {
    try {
      scVal = xdr.ScVal.fromXDR(input, "base64");
    } catch {
      return input;
    }
  } else {
    scVal = input;
  }

  try {
    const native = scValToNative(scVal);
    return toJsonSafe(native);
  } catch {
    if (scVal.type === "scvAddress") {
      return decodeScAddress(scVal.address) || "<scvAddress>";
    }
    if (scVal.type === "scvSymbol") {
      return scVal.sym.toString();
    }
    if (scVal.type === "scvString") {
      return scVal.str.toString();
    }
    if (scVal.type === "scvVoid") {
      return null;
    }
    return `<${scVal.type}>`;
  }
}

export function decodeScAddress(scAddr: xdr.ScAddress | undefined | null): string | undefined {
  if (!scAddr) return undefined;
  try {
    return Address.fromScAddress(scAddr).toString();
  } catch {
    return undefined;
  }
}

/**
 * Parse a numeric value from a decoded ScVal (string/number/bigint) into BigInt if possible.
 */
export function tryParseBigInt(value: unknown): bigint | null {
  if (typeof value === "bigint") return value;
  if (typeof value === "number" && Number.isInteger(value)) return BigInt(value);
  if (typeof value === "string" && /^-?\d+$/.test(value.trim())) {
    try {
      return BigInt(value.trim());
    } catch {
      return null;
    }
  }
  return null;
}
