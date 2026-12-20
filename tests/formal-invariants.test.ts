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
} from "@stellar/stellar-sdk";
import {
  analyzeTransactionXdr,
  DEFAULT_POLICY,
  evaluateFirewallRules,
  TESTNET_NATIVE_XLM_SAC,
  type AuthInvocationNode,
  type DecodedAuthEntry,
} from "../src/core/index.js";

/** Deterministic PRNG (Mulberry32) so property-based proofs are 100% reproducible in CI. */
function makeRng(seed: number) {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function makeAccount() {
  const kp = Keypair.random();
  return { kp, account: new Account(kp.publicKey(), "1000") };
}

describe("Formal & Property-Based Firewall Soundness Invariants (INV-TS1..INV-TS6)", () => {
  it("INV-TS1: AccountMerge is ALWAYS BLOCKed regardless of benign operations bundled before/after (40 trials)", async () => {
    const rng = makeRng(0x5090_0001);
    for (let trial = 0; trial < 40; trial++) {
      const { account } = makeAccount();
      const builder = new TransactionBuilder(account, {
        fee: String(10000 + Math.floor(rng() * 50000)),
        networkPassphrase: Networks.TESTNET,
      });

      const beforeCount = Math.floor(rng() * 3);
      const afterCount = Math.floor(rng() * 3);
      for (let i = 0; i < beforeCount; i++) {
        builder.addOperation(
          Operation.payment({
            destination: Keypair.random().publicKey(),
            asset: Asset.native(),
            amount: String(1 + Math.floor(rng() * 10)),
          })
        );
      }
      builder.addOperation(
        Operation.accountMerge({ destination: Keypair.random().publicKey() })
      );
      for (let i = 0; i < afterCount; i++) {
        builder.addOperation(
          Operation.payment({
            destination: Keypair.random().publicKey(),
            asset: Asset.native(),
            amount: String(1 + Math.floor(rng() * 10)),
          })
        );
      }

      const tx = builder.setTimeout(300).build();
      const report = await analyzeTransactionXdr(tx.toXDR(), {
        network: "testnet",
        skipSimulation: true,
      });

      expect(report.verdict).toBe("BLOCK");
      expect(report.findings.some((f) => f.id === "SG-01" && f.severity === "CRITICAL")).toBe(
        true
      );
    }
  });

  it("INV-TS2: SetOptions authority/signer mutations are ALWAYS BLOCKed in any multi-op batch (40 trials)", async () => {
    const rng = makeRng(0x5090_0002);
    for (let trial = 0; trial < 40; trial++) {
      const { account } = makeAccount();
      const builder = new TransactionBuilder(account, {
        fee: "20000",
        networkPassphrase: Networks.TESTNET,
      });

      const decoyOps = Math.floor(rng() * 3);
      for (let i = 0; i < decoyOps; i++) {
        builder.addOperation(
          Operation.payment({
            destination: Keypair.random().publicKey(),
            asset: Asset.native(),
            amount: "1",
          })
        );
      }

      const mutationKind = trial % 4;
      if (mutationKind === 0) {
        builder.addOperation(Operation.setOptions({ masterWeight: 0 }));
      } else if (mutationKind === 1) {
        builder.addOperation(
          Operation.setOptions({
            signer: { ed25519PublicKey: Keypair.random().publicKey(), weight: 5 },
          })
        );
      } else if (mutationKind === 2) {
        builder.addOperation(Operation.setOptions({ highThreshold: 10 }));
      } else {
        builder.addOperation(Operation.setOptions({ medThreshold: 2, lowThreshold: 2 }));
      }

      const tx = builder.setTimeout(300).build();
      const report = await analyzeTransactionXdr(tx.toXDR(), {
        network: "testnet",
        skipSimulation: true,
      });

      expect(report.verdict).toBe("BLOCK");
      expect(report.findings.some((f) => f.id === "SG-02" && f.severity === "CRITICAL")).toBe(
        true
      );
    }
  });

  it("INV-TS3: Unbounded SEP-41 approve() (>= 10^18 stroops) is ALWAYS BLOCKed across random magnitudes (40 trials)", async () => {
    const rng = makeRng(0x5090_0003);
    const sac = new Contract(TESTNET_NATIVE_XLM_SAC);
    for (let trial = 0; trial < 40; trial++) {
      const { kp, account } = makeAccount();
      // Random magnitude between 10^18 and 10^28 stroops
      const exp = 18 + Math.floor(rng() * 10);
      const mult = BigInt(1 + Math.floor(rng() * 9));
      const allowance = mult * 10n ** BigInt(exp);

      const tx = new TransactionBuilder(account, {
        fee: "100000",
        networkPassphrase: Networks.TESTNET,
      })
        .addOperation(
          sac.call(
            "approve",
            new Address(kp.publicKey()).toScVal(),
            new Address(Keypair.random().publicKey()).toScVal(),
            nativeToScVal(allowance, { type: "i128" }),
            nativeToScVal(5_000_000 + trial, { type: "u32" })
          )
        )
        .setTimeout(300)
        .build();

      const report = await analyzeTransactionXdr(tx.toXDR(), {
        network: "testnet",
        skipSimulation: true,
      });

      expect(report.verdict).toBe("BLOCK");
      expect(report.findings.some((f) => f.id === "SG-04" && f.severity === "CRITICAL")).toBe(
        true
      );
    }
  });

  it("INV-TS4: Blocklisted addresses are ALWAYS BLOCKed whether classic destination or Soroban call arg (30 trials)", async () => {
    const sac = new Contract(TESTNET_NATIVE_XLM_SAC);
    for (let trial = 0; trial < 30; trial++) {
      const { kp, account } = makeAccount();
      const blocked = Keypair.random().publicKey();

      const tx =
        trial % 2 === 0
          ? new TransactionBuilder(account, {
              fee: "10000",
              networkPassphrase: Networks.TESTNET,
            })
              .addOperation(
                Operation.payment({
                  destination: blocked,
                  asset: Asset.native(),
                  amount: "0.1",
                })
              )
              .setTimeout(300)
              .build()
          : new TransactionBuilder(account, {
              fee: "100000",
              networkPassphrase: Networks.TESTNET,
            })
              .addOperation(
                sac.call(
                  "transfer",
                  new Address(kp.publicKey()).toScVal(),
                  new Address(blocked).toScVal(),
                  nativeToScVal(1_000_000n, { type: "i128" })
                )
              )
              .setTimeout(300)
              .build();

      const report = await analyzeTransactionXdr(tx.toXDR(), {
        network: "testnet",
        skipSimulation: true,
        policy: { blockedAddresses: [blocked] },
      });

      expect(report.verdict).toBe("BLOCK");
      expect(report.findings.some((f) => f.id === "SG-06" && f.severity === "CRITICAL")).toBe(
        true
      );
    }
  });

  it("INV-TS5: Risk score stays in [0, 100] and policy tightening is strictly monotonic (60 trials)", async () => {
    const rng = makeRng(0x5090_0005);
    const rank = { ALLOW: 0, WARN: 1, BLOCK: 2 } as const;

    for (let trial = 0; trial < 60; trial++) {
      const { account } = makeAccount();
      const amt = 5 + Math.floor(rng() * 500);
      const timeout = rng() < 0.35 ? 0 : 300;
      const fee = String(10000 + Math.floor(rng() * 15_000_000));

      const tx = new TransactionBuilder(account, {
        fee,
        networkPassphrase: Networks.TESTNET,
      })
        .addOperation(
          Operation.payment({
            destination: Keypair.random().publicKey(),
            asset: Asset.native(),
            amount: String(amt),
          })
        )
        .setTimeout(timeout)
        .build();

      const relaxed = await analyzeTransactionXdr(tx.toXDR(), {
        network: "testnet",
        skipSimulation: true,
        policy: {
          maxOutflowXlm: 500,
          maxFeeStroops: 20_000_000,
          requireTimebounds: false,
        },
      });
      const strict = await analyzeTransactionXdr(tx.toXDR(), {
        network: "testnet",
        skipSimulation: true,
        policy: {
          maxOutflowXlm: 50,
          maxFeeStroops: 2_000_000,
          requireTimebounds: true,
        },
      });

      expect(relaxed.riskScore).toBeGreaterThanOrEqual(0);
      expect(relaxed.riskScore).toBeLessThanOrEqual(100);
      expect(strict.riskScore).toBeGreaterThanOrEqual(0);
      expect(strict.riskScore).toBeLessThanOrEqual(100);
      // Monotonicity: stricter policy must never produce a lower verdict or lower risk score
      expect(rank[strict.verdict]).toBeGreaterThanOrEqual(rank[relaxed.verdict]);
      expect(strict.riskScore).toBeGreaterThanOrEqual(relaxed.riskScore);
    }
  });

  it("INV-TS6: Deeply nested Soroban auth sub-invocations (depths 1..5) are always detected by SG-07 & SG-04", () => {
    for (let depth = 1; depth <= 5; depth++) {
      const untrustedLeaf = Address.contract(new Uint8Array(32).fill(0x50 + depth)).toString();
      let node: AuthInvocationNode = {
        kind: "contract",
        contractId: untrustedLeaf,
        functionName: "approve",
        args: ["GUSER", "GATTACKER", "999999999999999999999", 999999],
        subInvocations: [],
      };
      for (let d = depth - 1; d >= 0; d--) {
        node = {
          kind: "contract",
          contractId: TESTNET_NATIVE_XLM_SAC,
          functionName: `router_hop_${d}`,
          args: [],
          subInvocations: [node],
        };
      }

      const authEntry: DecodedAuthEntry = {
        credentialsType: "sourceAccount",
        rootInvocation: node,
      };

      const res = evaluateFirewallRules({
        tx: {
          envelopeType: "envelopeTypeTx",
          txHash: "a".repeat(64),
          sourceAccount: Keypair.random().publicKey(),
          sequence: "1",
          feeStroops: 100_000,
          memoType: "none",
          timebounds: { minTime: "0", maxTime: "9999999999" },
          signatureCount: 0,
          isSoroban: true,
          operations: [],
          embeddedAuthEntries: [authEntry],
        },
        simulation: {
          executed: false,
          status: "skipped",
          resources: {
            declaredFeeStroops: 100_000,
            hasRestorePreamble: false,
            footprintReadOnlyCount: 0,
            footprintReadWriteCount: 0,
            authEntryCount: 1,
            eventCount: 0,
          },
          authEntries: [authEntry],
          stateChanges: [],
          events: [],
          balanceDeltas: [],
        },
        balanceDeltas: [],
        policy: DEFAULT_POLICY,
      });

      const ids = res.findings.map((f) => f.id);
      expect(ids).toContain("SG-07");
      expect(ids).toContain("SG-04");
      expect(res.verdict).toBe("BLOCK");
    }
  });
});
