import { xdr } from "@stellar/stellar-sdk";
import { decodeScAddress, decodeScVal } from "./scval.js";
import type { AuthInvocationNode, DecodedAuthEntry } from "./types.js";

export function decodeAuthorizedInvocation(
  inv: xdr.SorobanAuthorizedInvocation
): AuthInvocationNode {
  const fn = inv.function;
  const subInvocations = (inv.subInvocations || []).map(decodeAuthorizedInvocation);

  if (fn.type === "sorobanAuthorizedFunctionTypeContractFn") {
    const cfn = fn.contractFn;
    return {
      kind: "contract",
      contractId: decodeScAddress(cfn.contractAddress),
      functionName: cfn.functionName.toString(),
      args: (cfn.args || []).map((a: xdr.ScVal) => decodeScVal(a)),
      subInvocations,
    };
  }

  if (
    fn.type === "sorobanAuthorizedFunctionTypeCreateContractHostFn" ||
    fn.type === "sorobanAuthorizedFunctionTypeCreateContractV2HostFn"
  ) {
    return {
      kind: "createContract",
      functionName: fn.type,
      args: [],
      subInvocations,
    };
  }

  return {
    kind: "unknown",
    functionName: String((fn as { type?: string }).type || "unknown"),
    args: [],
    subInvocations,
  };
}

export function decodeAuthEntry(
  entry: xdr.SorobanAuthorizationEntry | string
): DecodedAuthEntry {
  const parsed =
    typeof entry === "string"
      ? xdr.SorobanAuthorizationEntry.fromXDR(entry, "base64")
      : entry;

  const creds = parsed.credentials;
  const rootInvocation = decodeAuthorizedInvocation(parsed.rootInvocation);

  if (creds.type === "sorobanCredentialsAddress") {
    const addrCreds = creds.address;
    return {
      credentialsType: "address",
      signerAddress: decodeScAddress(addrCreds.address),
      nonce: addrCreds.nonce.toString(),
      signatureExpirationLedger: Number(addrCreds.signatureExpirationLedger),
      rootInvocation,
    };
  }

  if (creds.type === "sorobanCredentialsAddressV2") {
    const addrCreds = creds.addressV2;
    return {
      credentialsType: "address",
      signerAddress: decodeScAddress(addrCreds.address),
      nonce: addrCreds.nonce.toString(),
      signatureExpirationLedger: Number(addrCreds.signatureExpirationLedger),
      rootInvocation,
    };
  }

  if (creds.type === "sorobanCredentialsAddressWithDelegates") {
    const delCreds = creds.addressWithDelegates.addressCredentials;
    return {
      credentialsType: "address",
      signerAddress: decodeScAddress(delCreds.address),
      nonce: delCreds.nonce.toString(),
      signatureExpirationLedger: Number(delCreds.signatureExpirationLedger),
      rootInvocation,
    };
  }

  return {
    credentialsType: "sourceAccount",
    rootInvocation,
  };
}

/**
 * Recursively flatten all invocation nodes in an auth tree with depth metadata.
 */
export function flattenAuthInvocations(
  entries: DecodedAuthEntry[]
): Array<{ entryIndex: number; depth: number; node: AuthInvocationNode }> {
  const out: Array<{ entryIndex: number; depth: number; node: AuthInvocationNode }> = [];

  function walk(entryIndex: number, node: AuthInvocationNode, depth: number): void {
    out.push({ entryIndex, depth, node });
    for (const child of node.subInvocations) {
      walk(entryIndex, child, depth + 1);
    }
  }

  entries.forEach((e, idx) => walk(idx, e.rootInvocation, 0));
  return out;
}
