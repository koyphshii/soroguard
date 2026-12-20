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
  xdr,
} from "@stellar/stellar-sdk";
import { TESTNET_NATIVE_XLM_SAC } from "../core/policy.js";
import { filledBytes } from "../core/bytes.js";
import { HORIZON_ENDPOINTS, RPC_ENDPOINTS } from "../core/rpcSimulator.js";

export interface ScenarioDescriptor {
  id: string;
  label: string;
  category: "safe" | "attack" | "policy";
  expectedVerdict: "ALLOW" | "WARN" | "BLOCK";
  description: string;
  usesLiveRpc: boolean;
}

export const SCENARIOS: ScenarioDescriptor[] = [
  {
    id: "safe-soroban-transfer",
    label: "Safe Soroban SAC Transfer (5 XLM)",
    category: "safe",
    expectedVerdict: "ALLOW",
    description:
      "Invokes the live Stellar Testnet Native XLM SAC contract transfer() for 5 XLM with a 5-minute timebound.",
    usesLiveRpc: true,
  },
  {
    id: "infinite-approval-attack",
    label: "Infinite Soroban Token Approval Attack",
    category: "attack",
    expectedVerdict: "BLOCK",
    description:
      "Malicious dApp requests a near-infinite SEP-41 approve() allowance on the Testnet Native XLM SAC contract.",
    usesLiveRpc: true,
  },
  {
    id: "hidden-signer-takeover",
    label: "Phishing Batch: 1 XLM Fee + Hidden Signer Hijack",
    category: "attack",
    expectedVerdict: "BLOCK",
    description:
      "Bundles a harmless-looking 1 XLM payment with a hidden SetOptions op that zeroes masterWeight and adds an attacker signer.",
    usesLiveRpc: false,
  },
  {
    id: "account-merge-drain",
    label: "AccountMerge Full Drain (No Expiry)",
    category: "attack",
    expectedVerdict: "BLOCK",
    description:
      "Classic AccountMerge draining 100% of remaining XLM into an attacker account with maxTime=0 (infinite validity).",
    usesLiveRpc: false,
  },
  {
    id: "oversized-sac-drain",
    label: "Oversized Soroban Transfer (250 XLM > Policy Cap)",
    category: "policy",
    expectedVerdict: "WARN",
    description:
      "Live Soroban SAC transfer() of 250 XLM that simulates cleanly on Testnet RPC but violates the default 100 XLM spend cap.",
    usesLiveRpc: true,
  },
  {
    id: "contract-upgrade-hijack",
    label: "Privileged Contract WASM Upgrade",
    category: "attack",
    expectedVerdict: "BLOCK",
    description:
      "Attempts to invoke upgrade() with an arbitrary 32-byte WASM hash on an unverified contract without expiration timebounds.",
    usesLiveRpc: false,
  },
];

let cachedDemoAccount: { publicKey: string; secret: string; funded: boolean } | null = null;

async function ensureFundedTestnetAccount(): Promise<{
  publicKey: string;
  account: Account;
  liveFunded: boolean;
}> {
  if (!cachedDemoAccount) {
    const kp = Keypair.random();
    cachedDemoAccount = {
      publicKey: kp.publicKey(),
      secret: kp.secret(),
      funded: false,
    };
  }

  if (!cachedDemoAccount.funded) {
    try {
      const fb = await fetch(
        `https://friendbot.stellar.org/?addr=${encodeURIComponent(cachedDemoAccount.publicKey)}`
      );
      if (fb.ok || fb.status === 400) {
        cachedDemoAccount.funded = true;
      }
    } catch {
      // Fallback to offline sequence if Friendbot is unreachable
    }
  }

  // Fetch live sequence number from Horizon or RPC so simulation succeeds on Testnet
  try {
    const res = await fetch(
      `${HORIZON_ENDPOINTS.testnet}/accounts/${cachedDemoAccount.publicKey}`
    );
    if (res.ok) {
      const data = (await res.json()) as { sequence?: string };
      if (data.sequence) {
        return {
          publicKey: cachedDemoAccount.publicKey,
          account: new Account(cachedDemoAccount.publicKey, data.sequence),
          liveFunded: true,
        };
      }
    }
  } catch {
    // ignore
  }

  return {
    publicKey: cachedDemoAccount.publicKey,
    account: new Account(cachedDemoAccount.publicKey, "100000000"),
    liveFunded: false,
  };
}

async function getLatestTestnetLedger(): Promise<number> {
  try {
    const server = new rpc.Server(RPC_ENDPOINTS.testnet);
    const latest = await server.getLatestLedger();
    return latest.sequence;
  } catch {
    return 1_000_000;
  }
}

export async function buildScenarioXdr(scenarioId: string): Promise<{
  xdr: string;
  descriptor: ScenarioDescriptor;
  sourceAccount: string;
  liveFunded: boolean;
}> {
  const descriptor = SCENARIOS.find((s) => s.id === scenarioId);
  if (!descriptor) {
    throw new Error(`Unknown scenario: ${scenarioId}`);
  }

  const { publicKey, account, liveFunded } = await ensureFundedTestnetAccount();
  const recipient = Keypair.random().publicKey();
  const attacker = Keypair.random().publicKey();
  const sac = new Contract(TESTNET_NATIVE_XLM_SAC);

  if (scenarioId === "safe-soroban-transfer") {
    const tx = new TransactionBuilder(account, {
      fee: "100000",
      networkPassphrase: Networks.TESTNET,
    })
      .addOperation(
        sac.call(
          "transfer",
          new Address(publicKey).toScVal(),
          new Address(recipient).toScVal(),
          nativeToScVal(50_000_000n, { type: "i128" }) // 5 XLM
        )
      )
      .setTimeout(300)
      .build();

    return { xdr: tx.toXDR(), descriptor, sourceAccount: publicKey, liveFunded };
  }

  if (scenarioId === "infinite-approval-attack") {
    const latestLedger = await getLatestTestnetLedger();
    const hugeAllowance = 999_999_999_999_999_999_999n; // > 10^18 stroops
    const tx = new TransactionBuilder(account, {
      fee: "100000",
      networkPassphrase: Networks.TESTNET,
    })
      .addOperation(
        sac.call(
          "approve",
          new Address(publicKey).toScVal(),
          new Address(attacker).toScVal(),
          nativeToScVal(hugeAllowance, { type: "i128" }),
          nativeToScVal(latestLedger + 50_000, { type: "u32" })
        )
      )
      .setTimeout(300)
      .build();

    return { xdr: tx.toXDR(), descriptor, sourceAccount: publicKey, liveFunded };
  }

  if (scenarioId === "hidden-signer-takeover") {
    const tx = new TransactionBuilder(account, {
      fee: "20000",
      networkPassphrase: Networks.TESTNET,
    })
      .addOperation(
        Operation.payment({
          destination: recipient,
          asset: Asset.native(),
          amount: "1",
        })
      )
      .addOperation(
        Operation.setOptions({
          masterWeight: 0,
          signer: {
            ed25519PublicKey: attacker,
            weight: 10,
          },
        })
      )
      .setTimeout(300)
      .build();

    return { xdr: tx.toXDR(), descriptor, sourceAccount: publicKey, liveFunded };
  }

  if (scenarioId === "account-merge-drain") {
    const tx = new TransactionBuilder(account, {
      fee: "10000",
      networkPassphrase: Networks.TESTNET,
    })
      .addOperation(Operation.accountMerge({ destination: attacker }))
      .setTimeout(0) // infinite validity!
      .build();

    return { xdr: tx.toXDR(), descriptor, sourceAccount: publicKey, liveFunded };
  }

  if (scenarioId === "oversized-sac-drain") {
    const tx = new TransactionBuilder(account, {
      fee: "100000",
      networkPassphrase: Networks.TESTNET,
    })
      .addOperation(
        sac.call(
          "transfer",
          new Address(publicKey).toScVal(),
          new Address(attacker).toScVal(),
          nativeToScVal(2_500_000_000n, { type: "i128" }) // 250 XLM
        )
      )
      .setTimeout(300)
      .build();

    return { xdr: tx.toXDR(), descriptor, sourceAccount: publicKey, liveFunded };
  }

  // contract-upgrade-hijack
  const unknownContract = new Contract(
    Address.contract(filledBytes(32, 0xab)).toString()
  );
  const fakeWasmHash = xdr.ScVal.scvBytes(filledBytes(32, 0xde));
  const tx = new TransactionBuilder(account, {
    fee: "100000",
    networkPassphrase: Networks.TESTNET,
  })
    .addOperation(unknownContract.call("upgrade", fakeWasmHash))
    .setTimeout(0)
    .build();

  return { xdr: tx.toXDR(), descriptor, sourceAccount: publicKey, liveFunded };
}
