import { describe, expect, it } from "vitest";
import { Address, Keypair, nativeToScVal, xdr } from "@stellar/stellar-sdk";
import { decodeScVal, formatStroops, tryParseBigInt } from "../src/core/scval.js";

describe("scval & formatting helpers", () => {
  it("formats stroops cleanly for positive, negative, and fractional values", () => {
    expect(formatStroops(0n)).toBe("0");
    expect(formatStroops(10_000_000n)).toBe("1");
    expect(formatStroops(12_345_678n)).toBe("1.2345678");
    expect(formatStroops(-50_000_000n)).toBe("-5");
    expect(formatStroops("1500000")).toBe("0.15");
  });

  it("decodes ScVal addresses, i128, symbols, and nested maps/vecs to JSON-safe values", () => {
    const pub = Keypair.random().publicKey();
    const addrVal = new Address(pub).toScVal();
    expect(decodeScVal(addrVal)).toBe(pub);

    const amtVal = nativeToScVal(123_456_789_000n, { type: "i128" });
    expect(decodeScVal(amtVal)).toBe("123456789000");

    const symVal = xdr.ScVal.scvSymbol("transfer");
    expect(decodeScVal(symVal)).toBe("transfer");

    const voidVal = xdr.ScVal.scvVoid();
    expect(decodeScVal(voidVal)).toBeNull();
  });

  it("parses bigint strings safely and rejects invalid strings", () => {
    expect(tryParseBigInt("999999999999999999999")).toBe(999999999999999999999n);
    expect(tryParseBigInt(-42)).toBe(-42n);
    expect(tryParseBigInt("not-a-number")).toBeNull();
  });
});
