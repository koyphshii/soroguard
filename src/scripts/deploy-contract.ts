/**
 * Deploy compiled SoroGuardPolicyRegistry WASM to Stellar Testnet (Protocol 30)
 * using pure @stellar/stellar-sdk (no stellar-cli required), then invoke:
 *   1. set_policy()
 *   2. set_trusted_contract()
 *   3. record_verdict() (anchoring a real blocked attack audit receipt on-chain!)
 *   4. Verify read-back via fetchOnChainPolicy() and fetchOnChainReceipt()
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  Account,
  Address,
  Contract,
  Keypair,
  Networks,
  Operation,
  TransactionBuilder,
  hash,
  nativeToScVal,
  rpc,
  xdr,
} from "@stellar/stellar-sdk";
import {
  HORIZON_ENDPOINTS,
  RPC_ENDPOINTS,
  TESTNET_NATIVE_XLM_SAC,
  fetchOnChainPolicy,
  fetchOnChainReceipt,
} from "../core/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "../..");
const PROOFS_PATH = path.join(ROOT, "testnet-proofs.json");

const DEFAULT_WASM =
  process.env.SOROGUARD_WASM ||
  "/media/koyphshi/koyphshi/build-cache/soroguard-rust/wasm32v1-none/release/soroguard_policy_registry.wasm";

async function fund(pub: string): Promise<void> {
  const res = await fetch(`https://friendbot.stellar.org/?addr=${encodeURIComponent(pub)}`);
  if (!res.ok && res.status !== 400) {
    throw new Error(`Friendbot failed (${res.status}) for ${pub}`);
  }
}

async function loadAcc(pub: string): Promise<Account> {
  const res = await fetch(`${HORIZON_ENDPOINTS.testnet}/accounts/${pub}`);
  if (!res.ok) throw new Error(`Horizon account load failed (${res.status})`);
  const d = (await res.json()) as { sequence: string };
  return new Account(pub, d.sequence);
}

async function submitAndWait(
  server: rpc.Server,
  deployer: Keypair,
  op: xdr.Operation
): Promise<{ hash: string; result: rpc.Api.GetSuccessfulTransactionResponse }> {
  const acc = await loadAcc(deployer.publicKey());
  const tx = new TransactionBuilder(acc, {
    fee: "1000000",
    networkPassphrase: Networks.TESTNET,
  })
    .addOperation(op)
    .setTimeout(300)
    .build();

  const prepared = await server.prepareTransaction(tx);
  prepared.sign(deployer);
  const sent = await server.sendTransaction(prepared);
  if (sent.status === "ERROR") {
    throw new Error(`sendTransaction error: ${JSON.stringify(sent.errorResult)}`);
  }

  for (let i = 0; i < 25; i++) {
    const r = await server.getTransaction(sent.hash);
    if (r.status === "SUCCESS") {
      return { hash: sent.hash, result: r };
    }
    if (r.status === "FAILED") {
      throw new Error(`Transaction failed on-chain: ${sent.hash}`);
    }
    await new Promise((ok) => setTimeout(ok, 1500));
  }
  throw new Error(`Timed out waiting for tx ${sent.hash}`);
}

async function main(): Promise<void> {
  if (!fs.existsSync(DEFAULT_WASM)) {
    throw new Error(`Compiled WASM not found at ${DEFAULT_WASM}`);
  }
  const wasmBytes = fs.readFileSync(DEFAULT_WASM);
  const wasmHash = Buffer.from(hash(wasmBytes));
  console.log(`[1/6] Loaded WASM (${wasmBytes.length} bytes), sha256=${wasmHash.toString("hex")}`);

  const server = new rpc.Server(RPC_ENDPOINTS.testnet);
  const deployer = Keypair.random();
  console.log(`[2/6] Funding deployer account on Stellar Testnet: ${deployer.publicKey()}`);
  await fund(deployer.publicKey());

  console.log("[3/6] Uploading SoroGuardPolicyRegistry WASM to Stellar Testnet...");
  const upload = await submitAndWait(
    server,
    deployer,
    Operation.uploadContractWasm({ wasm: wasmBytes })
  );
  console.log(`  Upload tx: ${upload.hash}`);

  console.log("[4/6] Deploying custom SoroGuardPolicyRegistry contract instance...");
  const salt = crypto.randomBytes(32);
  const deploy = await submitAndWait(
    server,
    deployer,
    Operation.createCustomContract({
      address: new Address(deployer.publicKey()),
      wasmHash,
      salt,
    })
  );

  // Extract deployed contract ID from returnValue
  let contractId = "";
  const ret = deploy.result.returnValue;
  if (ret && ret.type === "scvAddress") {
    contractId = Address.fromScAddress(ret.address).toString();
  }
  if (!contractId) {
    throw new Error("Could not extract deployed contract ID from returnValue");
  }
  console.log(`  Deployed Contract ID: ${contractId}`);
  console.log(`  Deploy tx:            ${deploy.hash}`);

  const contract = new Contract(contractId);

  console.log("[5/6] Invoking set_policy(), set_trusted_contract(), and record_verdict() on-chain...");
  const setPolicyTx = await submitAndWait(
    server,
    deployer,
    contract.call(
      "set_policy",
      new Address(deployer.publicKey()).toScVal(),
      nativeToScVal(500_000_000n, { type: "i128" }),   // 50 XLM cap
      nativeToScVal(2_500_000_000n, { type: "i128" }), // 250 token approval cap
      nativeToScVal(10_000_000, { type: "u32" }),
      nativeToScVal(true, { type: "bool" }),
      nativeToScVal(true, { type: "bool" }),
      nativeToScVal(true, { type: "bool" }),
      nativeToScVal(true, { type: "bool" })
    )
  );
  console.log(`  set_policy tx:           ${setPolicyTx.hash}`);

  const trustTx = await submitAndWait(
    server,
    deployer,
    contract.call(
      "set_trusted_contract",
      new Address(deployer.publicKey()).toScVal(),
      new Address(TESTNET_NATIVE_XLM_SAC).toScVal(),
      nativeToScVal(true, { type: "bool" })
    )
  );
  console.log(`  set_trusted_contract tx: ${trustTx.hash}`);

  // Anchor a real pre-flight BLOCK verdict for an attack tx hash
  const sampleBlockedHashHex = "610ed1c2096eb25b0b8574c1f1e8823e407171336b1006dc22e7a4b76c5b8f6b";
  const anchorTx = await submitAndWait(
    server,
    deployer,
    contract.call(
      "record_verdict",
      new Address(deployer.publicKey()).toScVal(),
      xdr.ScVal.scvBytes(Buffer.from(sampleBlockedHashHex, "hex")),
      xdr.ScVal.scvSymbol("BLOCK"),
      nativeToScVal(50, { type: "u32" }),
      nativeToScVal(1, { type: "u32" })
    )
  );
  console.log(`  record_verdict tx:       ${anchorTx.hash}`);

  console.log("[6/6] Verifying live read-back from deployed Stellar Testnet contract...");
  const readPolicy = await fetchOnChainPolicy(contractId, deployer.publicKey(), "testnet");
  const readReceipt = await fetchOnChainReceipt(contractId, sampleBlockedHashHex, "testnet");
  console.log("  Read back policy:", JSON.stringify(readPolicy));
  console.log("  Read back receipt:", JSON.stringify(readReceipt));

  if (!readPolicy.found || !readReceipt.found || readReceipt.verdict !== "BLOCK") {
    throw new Error("On-chain read-back verification failed!");
  }

  // Merge into testnet-proofs.json
  const existing = fs.existsSync(PROOFS_PATH)
    ? JSON.parse(fs.readFileSync(PROOFS_PATH, "utf-8"))
    : { generated: true, transactions: [] };

  existing.policyRegistryContract = {
    contractId,
    wasmHash: wasmHash.toString("hex"),
    wasmBytes: wasmBytes.length,
    deployerAccount: deployer.publicKey(),
    explorerContractUrl: `https://stellar.expert/explorer/testnet/contract/${contractId}`,
    uploadTxHash: upload.hash,
    deployTxHash: deploy.hash,
    setPolicyTxHash: setPolicyTx.hash,
    setTrustedTxHash: trustTx.hash,
    recordVerdictTxHash: anchorTx.hash,
    anchoredSampleTxHash: sampleBlockedHashHex,
  };

  existing.transactions = [
    {
      label: "Deploy custom Soroban SoroGuardPolicyRegistry contract",
      type: "soroban_deploy_contract",
      contractId,
      hash: deploy.hash,
      status: "SUCCESS",
      verdict: "ALLOW",
      riskScore: 0,
      explorerUrl: `https://stellar.expert/explorer/testnet/tx/${deploy.hash}`,
    },
    {
      label: "On-chain set_policy() (50 XLM cap, strict guards)",
      type: "soroban_invoke_contract",
      contractId,
      hash: setPolicyTx.hash,
      status: "SUCCESS",
      verdict: "ALLOW",
      riskScore: 0,
      explorerUrl: `https://stellar.expert/explorer/testnet/tx/${setPolicyTx.hash}`,
    },
    {
      label: "On-chain record_verdict() anchoring BLOCK audit receipt",
      type: "soroban_invoke_contract",
      contractId,
      hash: anchorTx.hash,
      status: "SUCCESS",
      verdict: "ALLOW",
      riskScore: 0,
      explorerUrl: `https://stellar.expert/explorer/testnet/tx/${anchorTx.hash}`,
    },
    ...(existing.transactions || []).filter(
      (t: { type?: string }) => t.type !== "soroban_deploy_contract"
    ),
  ];

  // Deduplicate transactions by hash
  const seen = new Set<string>();
  existing.transactions = existing.transactions.filter((t: { hash: string }) => {
    if (seen.has(t.hash)) return false;
    seen.add(t.hash);
    return true;
  });

  fs.writeFileSync(PROOFS_PATH, JSON.stringify(existing, null, 2));
  console.log(`\nSUCCESS! Updated ${PROOFS_PATH} with live deployed contract ${contractId}`);
}

main().catch((err) => {
  console.error("Contract deploy failed:", err);
  process.exit(1);
});
