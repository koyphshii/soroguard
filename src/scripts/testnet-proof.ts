/**
 * Live Stellar Testnet On-Chain Proof Runner for SoroGuard
 *
 * 1. Funds fresh sender & receiver Testnet accounts via Friendbot
 * 2. Tests SoroGuard on an infinite-approval attack -> verifies BLOCK before signing
 * 3. Tests SoroGuard on a safe Soroban Native XLM SAC transfer() -> verifies ALLOW via live Soroban RPC
 * 4. Assembles, signs, and submits the approved Soroban SAC transfer ON-CHAIN to Stellar Testnet
 * 5. Tests & submits a safe classic XLM payment ON-CHAIN to Stellar Testnet
 * 6. Writes verifiable Testnet contract IDs & tx hashes to testnet-proofs.json
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  Account,
  Address,
  Asset,
  Contract,
  Keypair,
  Networks,
  Operation,
  TransactionBuilder,
  nativeToScVal,
  rpc,
} from "@stellar/stellar-sdk";
import {
  analyzeTransactionXdr,
  HORIZON_ENDPOINTS,
  RPC_ENDPOINTS,
  TESTNET_NATIVE_XLM_SAC,
} from "../core/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const OUT_FILE = path.resolve(__dirname, "../../testnet-proofs.json");

async function fundAccount(publicKey: string): Promise<void> {
  const res = await fetch(`https://friendbot.stellar.org/?addr=${encodeURIComponent(publicKey)}`);
  if (!res.ok && res.status !== 400) {
    throw new Error(`Friendbot failed (${res.status}) for ${publicKey}`);
  }
}

async function loadAccount(publicKey: string): Promise<Account> {
  const res = await fetch(`${HORIZON_ENDPOINTS.testnet}/accounts/${publicKey}`);
  if (!res.ok) throw new Error(`Failed loading account ${publicKey} (${res.status})`);
  const data = (await res.json()) as { sequence: string };
  return new Account(publicKey, data.sequence);
}

async function waitForRpcTx(server: rpc.Server, hash: string): Promise<rpc.Api.GetTransactionResponse> {
  for (let i = 0; i < 20; i++) {
    const r = await server.getTransaction(hash);
    if (r.status !== "NOT_FOUND") return r;
    await new Promise((ok) => setTimeout(ok, 1500));
  }
  throw new Error(`Timed out waiting for tx ${hash}`);
}

async function main(): Promise<void> {
  const server = new rpc.Server(RPC_ENDPOINTS.testnet);
  const sender = Keypair.random();
  const receiver = Keypair.random();
  const attacker = Keypair.random();

  console.log("[1/5] Funding fresh Stellar Testnet accounts via Friendbot...");
  await fundAccount(sender.publicKey());
  await fundAccount(receiver.publicKey());
  console.log(`  Sender:   ${sender.publicKey()}`);
  console.log(`  Receiver: ${receiver.publicKey()}`);

  // Step 2: Simulate & BLOCK malicious infinite approval tx (never broadcast!)
  console.log("\n[2/5] Running SoroGuard pre-flight check on malicious infinite approve()...");
  const acc0 = await loadAccount(sender.publicKey());
  const latest = await server.getLatestLedger();
  const sac = new Contract(TESTNET_NATIVE_XLM_SAC);
  const maliciousTx = new TransactionBuilder(acc0, {
    fee: "100000",
    networkPassphrase: Networks.TESTNET,
  })
    .addOperation(
      sac.call(
        "approve",
        new Address(sender.publicKey()).toScVal(),
        new Address(attacker.publicKey()).toScVal(),
        nativeToScVal(999_999_999_999_999_999_999n, { type: "i128" }),
        nativeToScVal(latest.sequence + 50_000, { type: "u32" })
      )
    )
    .setTimeout(300)
    .build();

  const attackReport = await analyzeTransactionXdr(maliciousTx.toXDR(), { network: "testnet" });
  console.log(
    `  Verdict: ${attackReport.verdict} (risk ${attackReport.riskScore}/100, findings=${attackReport.findings.map((f) => f.id).join(",")})`
  );
  if (attackReport.verdict !== "BLOCK") {
    throw new Error(`Expected BLOCK for malicious approve, got ${attackReport.verdict}`);
  }

  // Step 3: Simulate & ALLOW safe Soroban SAC transfer, then submit ON-CHAIN!
  console.log("\n[3/5] Running SoroGuard on safe Soroban Native XLM SAC transfer (5 XLM)...");
  const acc1 = await loadAccount(sender.publicKey());
  const safeSacTx = new TransactionBuilder(acc1, {
    fee: "100000",
    networkPassphrase: Networks.TESTNET,
  })
    .addOperation(
      sac.call(
        "transfer",
        new Address(sender.publicKey()).toScVal(),
        new Address(receiver.publicKey()).toScVal(),
        nativeToScVal(50_000_000n, { type: "i128" })
      )
    )
    .setTimeout(300)
    .build();

  const safeSacReport = await analyzeTransactionXdr(safeSacTx.toXDR(), { network: "testnet" });
  console.log(
    `  Verdict: ${safeSacReport.verdict} (risk ${safeSacReport.riskScore}/100, sim=${safeSacReport.simulation.status}, stateChanges=${safeSacReport.simulation.stateChanges.length}, deltas=${safeSacReport.balanceDeltas.length})`
  );
  if (safeSacReport.verdict !== "ALLOW") {
    throw new Error(`Expected ALLOW for safe SAC transfer, got ${safeSacReport.verdict}`);
  }

  console.log("[4/5] Preparing, signing, and submitting approved Soroban SAC transfer to Stellar Testnet...");
  const preparedSac = await server.prepareTransaction(safeSacTx);
  preparedSac.sign(sender);
  const sentSac = await server.sendTransaction(preparedSac);
  if (sentSac.status === "ERROR") {
    throw new Error(`sendTransaction failed: ${JSON.stringify(sentSac.errorResult)}`);
  }
  const sacResult = await waitForRpcTx(server, sentSac.hash);
  console.log(`  Confirmed Soroban SAC tx: ${sentSac.hash} (status=${sacResult.status})`);

  // Step 5: Submit approved classic payment ON-CHAIN!
  console.log("\n[5/5] Running SoroGuard & submitting approved classic Payment (2 XLM)...");
  const acc2 = await loadAccount(sender.publicKey());
  const safeClassicTx = new TransactionBuilder(acc2, {
    fee: "10000",
    networkPassphrase: Networks.TESTNET,
  })
    .addOperation(
      Operation.payment({
        destination: receiver.publicKey(),
        asset: Asset.native(),
        amount: "2",
      })
    )
    .setTimeout(300)
    .build();

  const safeClassicReport = await analyzeTransactionXdr(safeClassicTx.toXDR(), {
    network: "testnet",
  });
  if (safeClassicReport.verdict !== "ALLOW") {
    throw new Error(`Expected ALLOW for safe payment, got ${safeClassicReport.verdict}`);
  }
  safeClassicTx.sign(sender);
  const sentClassic = await server.sendTransaction(safeClassicTx);
  if (sentClassic.status === "ERROR") {
    throw new Error(`Classic sendTransaction failed: ${JSON.stringify(sentClassic.errorResult)}`);
  }
  const classicResult = await waitForRpcTx(server, sentClassic.hash);
  console.log(`  Confirmed classic tx:     ${sentClassic.hash} (status=${classicResult.status})`);

  const proofPayload = {
    generated: true,
    generatedAt: new Date().toISOString(),
    network: "testnet",
    rpcUrl: RPC_ENDPOINTS.testnet,
    contractId: TESTNET_NATIVE_XLM_SAC,
    senderAccount: sender.publicKey(),
    receiverAccount: receiver.publicKey(),
    blockedSimulation: {
      scenario: "infinite-approval-attack",
      verdict: attackReport.verdict,
      riskScore: attackReport.riskScore,
      findingIds: attackReport.findings.map((f) => f.id),
      broadcasted: false,
    },
    transactions: [
      {
        label: "Approved Soroban Native XLM SAC transfer (5 XLM)",
        type: "soroban_invoke_contract",
        contractId: TESTNET_NATIVE_XLM_SAC,
        hash: sentSac.hash,
        status: sacResult.status,
        verdict: safeSacReport.verdict,
        riskScore: safeSacReport.riskScore,
        explorerUrl: `https://stellar.expert/explorer/testnet/tx/${sentSac.hash}`,
      },
      {
        label: "Approved Classic Stellar Payment (2 XLM)",
        type: "classic_payment",
        hash: sentClassic.hash,
        status: classicResult.status,
        verdict: safeClassicReport.verdict,
        riskScore: safeClassicReport.riskScore,
        explorerUrl: `https://stellar.expert/explorer/testnet/tx/${sentClassic.hash}`,
      },
    ],
  };

  fs.writeFileSync(OUT_FILE, JSON.stringify(proofPayload, null, 2));
  console.log(`\nSaved verified on-chain proof artifact to ${OUT_FILE}`);
}

main().catch((err) => {
  console.error("Testnet proof failed:", err);
  process.exit(1);
});
