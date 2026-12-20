import { describe, expect, it } from "vitest";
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
  xdr,
} from "@stellar/stellar-sdk";
import {
  analyzeTransactionXdr,
  DEFAULT_POLICY,
  evaluateFirewallRules,
  formatAuditReceiptMarkdown,
  TESTNET_NATIVE_XLM_SAC,
} from "../src/core/index.js";

function makeAccount() {
  const kp = Keypair.random();
  return {
    kp,
    account: new Account(kp.publicKey(), "100"),
  };
}

describe("SoroGuard 12 security rules", () => {
  it("ALLOWs a safe classic payment within cap and with finite timebounds", async () => {
    const { account } = makeAccount();
    const dest = Keypair.random().publicKey();
    const tx = new TransactionBuilder(account, {
      fee: "10000",
      networkPassphrase: Networks.TESTNET,
    })
      .addOperation(
        Operation.payment({
          destination: dest,
          asset: Asset.native(),
          amount: "10",
        })
      )
      .setTimeout(300)
      .build();

    const report = await analyzeTransactionXdr(tx.toXDR(), {
      network: "testnet",
      skipSimulation: true,
    });
    expect(report.verdict).toBe("ALLOW");
    expect(report.riskScore).toBe(0);
    expect(report.findings).toHaveLength(0);
    expect(report.balanceDeltas).toHaveLength(2);
    expect(report.balanceDeltas[0].deltaFormatted).toBe("-10");
  });

  it("BLOCKs AccountMerge (SG-01) and flags infinite timebounds (SG-09)", async () => {
    const { account } = makeAccount();
    const attacker = Keypair.random().publicKey();
    const tx = new TransactionBuilder(account, {
      fee: "10000",
      networkPassphrase: Networks.TESTNET,
    })
      .addOperation(Operation.accountMerge({ destination: attacker }))
      .setTimeout(0)
      .build();

    const report = await analyzeTransactionXdr(tx.toXDR(), {
      network: "testnet",
      skipSimulation: true,
    });
    expect(report.verdict).toBe("BLOCK");
    const ids = report.findings.map((f) => f.id);
    expect(ids).toContain("SG-01");
    expect(ids).toContain("SG-09");
  });

  it("BLOCKs phishing multi-op batch hiding SetOptions signer takeover (SG-02 + SG-12)", async () => {
    const { account } = makeAccount();
    const attacker = Keypair.random().publicKey();
    const tx = new TransactionBuilder(account, {
      fee: "20000",
      networkPassphrase: Networks.TESTNET,
    })
      .addOperation(
        Operation.payment({
          destination: attacker,
          asset: Asset.native(),
          amount: "1",
        })
      )
      .addOperation(
        Operation.setOptions({
          masterWeight: 0,
          signer: { ed25519PublicKey: attacker, weight: 10 },
        })
      )
      .setTimeout(300)
      .build();

    const report = await analyzeTransactionXdr(tx.toXDR(), {
      network: "testnet",
      skipSimulation: true,
    });
    expect(report.verdict).toBe("BLOCK");
    const ids = report.findings.map((f) => f.id);
    expect(ids).toContain("SG-02");
    expect(ids).toContain("SG-12");
  });

  it("BLOCKs infinite Soroban SAC token approve() (SG-04)", async () => {
    const { kp, account } = makeAccount();
    const attacker = Keypair.random().publicKey();
    const sac = new Contract(TESTNET_NATIVE_XLM_SAC);
    const tx = new TransactionBuilder(account, {
      fee: "100000",
      networkPassphrase: Networks.TESTNET,
    })
      .addOperation(
        sac.call(
          "approve",
          new Address(kp.publicKey()).toScVal(),
          new Address(attacker).toScVal(),
          nativeToScVal(999_999_999_999_999_999_999n, { type: "i128" }),
          nativeToScVal(5_000_000, { type: "u32" })
        )
      )
      .setTimeout(300)
      .build();

    const report = await analyzeTransactionXdr(tx.toXDR(), {
      network: "testnet",
      skipSimulation: true,
    });
    expect(report.verdict).toBe("BLOCK");
    expect(report.findings.some((f) => f.id === "SG-04" && f.severity === "CRITICAL")).toBe(true);
  });

  it("BLOCKs privileged Soroban contract upgrade() on untrusted contract (SG-03 + SG-08)", async () => {
    const { account } = makeAccount();
    const unknownId = Address.contract(Buffer.alloc(32, 0xcd)).toString();
    const unknown = new Contract(unknownId);
    const tx = new TransactionBuilder(account, {
      fee: "100000",
      networkPassphrase: Networks.TESTNET,
    })
      .addOperation(unknown.call("upgrade", xdr.ScVal.scvBytes(Buffer.alloc(32, 0xaa))))
      .setTimeout(300)
      .build();

    const report = await analyzeTransactionXdr(tx.toXDR(), {
      network: "testnet",
      skipSimulation: true,
    });
    expect(report.verdict).toBe("BLOCK");
    const ids = report.findings.map((f) => f.id);
    expect(ids).toContain("SG-03");
    expect(ids).toContain("SG-08");
  });

  it("WARNs when outflow exceeds policy cap (SG-05) and respects custom policy overrides", async () => {
    const { account } = makeAccount();
    const dest = Keypair.random().publicKey();
    const tx = new TransactionBuilder(account, {
      fee: "10000",
      networkPassphrase: Networks.TESTNET,
    })
      .addOperation(
        Operation.payment({
          destination: dest,
          asset: Asset.native(),
          amount: "250",
        })
      )
      .setTimeout(300)
      .build();

    const defaultReport = await analyzeTransactionXdr(tx.toXDR(), {
      network: "testnet",
      skipSimulation: true,
    });
    expect(defaultReport.verdict).toBe("WARN");
    expect(defaultReport.findings.some((f) => f.id === "SG-05")).toBe(true);

    const treasuryReport = await analyzeTransactionXdr(tx.toXDR(), {
      network: "testnet",
      skipSimulation: true,
      policy: { maxOutflowXlm: 500 },
    });
    expect(treasuryReport.verdict).toBe("ALLOW");
  });

  it("BLOCKs interaction with explicitly blocked address (SG-06)", async () => {
    const { account } = makeAccount();
    const badAddr = Keypair.random().publicKey();
    const tx = new TransactionBuilder(account, {
      fee: "10000",
      networkPassphrase: Networks.TESTNET,
    })
      .addOperation(
        Operation.payment({
          destination: badAddr,
          asset: Asset.native(),
          amount: "2",
        })
      )
      .setTimeout(300)
      .build();

    const report = await analyzeTransactionXdr(tx.toXDR(), {
      network: "testnet",
      skipSimulation: true,
      policy: { blockedAddresses: [badAddr] },
    });
    expect(report.verdict).toBe("BLOCK");
    expect(report.findings.some((f) => f.id === "SG-06" && f.severity === "CRITICAL")).toBe(true);
  });

  it("detects nested Soroban auth sub-invocations (SG-07), fee spikes (SG-10), and restorePreamble (SG-11)", () => {
    const fakeContract = Address.contract(Buffer.alloc(32, 0x77)).toString();
    const res = evaluateFirewallRules({
      tx: {
        envelopeType: "envelopeTypeTx",
        txHash: "0".repeat(64),
        sourceAccount: Keypair.random().publicKey(),
        sequence: "1",
        feeStroops: 50_000_000, // 5 XLM > 1 XLM cap
        memoType: "none",
        timebounds: { minTime: "0", maxTime: "9999999999" },
        signatureCount: 0,
        isSoroban: true,
        operations: [],
        embeddedAuthEntries: [],
      },
      simulation: {
        executed: true,
        rpcUrl: "https://soroban-testnet.stellar.org",
        status: "restore_required",
        resources: {
          declaredFeeStroops: 50_000_000,
          minResourceFeeStroops: 50_000_000,
          latestLedger: 12345,
          hasRestorePreamble: true,
          restoreMinResourceFee: "500000",
          footprintReadOnlyCount: 2,
          footprintReadWriteCount: 1,
          authEntryCount: 1,
          eventCount: 0,
        },
        authEntries: [
          {
            credentialsType: "sourceAccount",
            rootInvocation: {
              kind: "contract",
              contractId: TESTNET_NATIVE_XLM_SAC,
              functionName: "swap",
              args: [],
              subInvocations: [
                {
                  kind: "contract",
                  contractId: fakeContract,
                  functionName: "transfer",
                  args: ["GSRC", "GATT", "100000000"],
                  subInvocations: [],
                },
              ],
            },
          },
        ],
        stateChanges: [],
        events: [],
        balanceDeltas: [],
      },
      balanceDeltas: [],
      policy: DEFAULT_POLICY,
    });

    const ids = res.findings.map((f) => f.id);
    expect(ids).toContain("SG-07");
    expect(ids).toContain("SG-10");
    expect(ids).toContain("SG-11");
    expect(res.verdict).toBe("BLOCK");
  });

  it("formats a clean Markdown audit receipt", async () => {
    const { account } = makeAccount();
    const dest = Keypair.random().publicKey();
    const tx = new TransactionBuilder(account, {
      fee: "10000",
      networkPassphrase: Networks.TESTNET,
    })
      .addOperation(
        Operation.payment({
          destination: dest,
          asset: Asset.native(),
          amount: "5",
        })
      )
      .setTimeout(300)
      .build();

    const report = await analyzeTransactionXdr(tx.toXDR(), {
      network: "testnet",
      skipSimulation: true,
    });
    const md = formatAuditReceiptMarkdown(report);
    expect(md).toContain("# SoroGuard Pre-Flight Firewall Report");
    expect(md).toContain("`ALLOW`");
    expect(md).toContain("-5 XLM");
  });
});
