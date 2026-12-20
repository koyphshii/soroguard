import { describe, expect, it } from "vitest";
import { Address, Keypair, nativeToScVal, xdr } from "@stellar/stellar-sdk";
import {
  DEFAULT_POLICY,
  mergePolicy,
  POLICY_PRESETS,
  TESTNET_NATIVE_XLM_SAC,
  decodeAuthEntry,
  flattenAuthInvocations,
} from "../src/core/index.js";

describe("policy & auth tree inspector", () => {
  it("merges partial policy overrides safely without dropping defaults", () => {
    const merged = mergePolicy({ maxOutflowXlm: 42, blockAccountMerge: false });
    expect(merged.maxOutflowXlm).toBe(42);
    expect(merged.blockAccountMerge).toBe(false);
    expect(merged.blockSignerChanges).toBe(DEFAULT_POLICY.blockSignerChanges);
    expect(merged.allowlistedContracts).toContain(TESTNET_NATIVE_XLM_SAC);
  });

  it("exposes strict, balanced, and treasury presets with ascending caps", () => {
    expect(POLICY_PRESETS.strict.maxOutflowXlm).toBeLessThan(
      POLICY_PRESETS.balanced.maxOutflowXlm
    );
    expect(POLICY_PRESETS.balanced.maxOutflowXlm).toBeLessThan(
      POLICY_PRESETS.treasury.maxOutflowXlm
    );
  });

  it("decodes nested SorobanAuthorizationEntry trees recursively", () => {
    const outerContract = Address.contract(Buffer.alloc(32, 0x11)).toScAddress();
    const innerContract = Address.contract(Buffer.alloc(32, 0x22)).toScAddress();
    const user = Keypair.random().publicKey();
    const recipient = Keypair.random().publicKey();

    const innerInv = new xdr.SorobanAuthorizedInvocation({
      function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(
        new xdr.InvokeContractArgs({
          contractAddress: innerContract,
          functionName: "transfer",
          args: [
            new Address(user).toScVal(),
            new Address(recipient).toScVal(),
            nativeToScVal(50_000_000n, { type: "i128" }),
          ],
        })
      ),
      subInvocations: [],
    });

    const rootInv = new xdr.SorobanAuthorizedInvocation({
      function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(
        new xdr.InvokeContractArgs({
          contractAddress: outerContract,
          functionName: "router_swap",
          args: [nativeToScVal(100n, { type: "i128" })],
        })
      ),
      subInvocations: [innerInv],
    });

    const entry = new xdr.SorobanAuthorizationEntry({
      credentials: xdr.SorobanCredentials.sorobanCredentialsSourceAccount(),
      rootInvocation: rootInv,
    });

    const decoded = decodeAuthEntry(entry);
    expect(decoded.credentialsType).toBe("sourceAccount");
    expect(decoded.rootInvocation.functionName).toBe("router_swap");
    expect(decoded.rootInvocation.subInvocations).toHaveLength(1);
    expect(decoded.rootInvocation.subInvocations[0].functionName).toBe("transfer");

    const flat = flattenAuthInvocations([decoded]);
    expect(flat).toHaveLength(2);
    expect(flat[0].depth).toBe(0);
    expect(flat[1].depth).toBe(1);
    expect(flat[1].node.args[2]).toBe("50000000");
  });
});
