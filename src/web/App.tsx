import React, { useEffect, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Copy,
  ExternalLink,
  FileCode2,
  GitBranch,
  Play,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sliders,
} from "lucide-react";
import type {
  AuthInvocationNode,
  FirewallReport,
  NetworkName,
  PolicyConfig,
} from "../core/types.js";
import type { ScenarioDescriptor } from "../server/scenarios.js";
import {
  analyzeInputApi,
  getProofs,
  getScenarios,
  loadOnChainPolicyApi,
  runScenarioApi,
  type ProofRecord,
} from "./api.js";

const INITIAL_POLICY: PolicyConfig = {
  maxOutflowXlm: 100,
  maxApprovalTokens: 500,
  maxFeeStroops: 10_000_000,
  blockSignerChanges: true,
  blockAccountMerge: true,
  blockContractUpgrades: true,
  requireTimebounds: true,
  allowlistedContracts: [
    "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC",
    "CAS3J7GYLGXMF6TDJBBYYSE3HQ6BBSMLNUQ34T6TZMYMW2EVH34XOWMA",
  ],
  blockedAddresses: [],
};

function shortAddr(addr?: string): string {
  if (!addr) return "-";
  if (addr.length <= 16) return addr;
  return `${addr.slice(0, 8)}...${addr.slice(-6)}`;
}

function AuthTreeView({ node, depth = 0 }: { node: AuthInvocationNode; depth?: number }) {
  return (
    <div className="auth-node" style={{ marginLeft: depth * 12 }}>
      <div>
        <span style={{ color: "#38bdf8" }}>{node.functionName || node.kind}()</span>
        {node.contractId && (
          <span style={{ color: "#8b98ad" }}> on {shortAddr(node.contractId)}</span>
        )}
      </div>
      {node.args.length > 0 && (
        <div style={{ color: "#a5d6ff", fontSize: 11, marginTop: 2 }}>
          args: {JSON.stringify(node.args)}
        </div>
      )}
      {node.subInvocations.map((child, idx) => (
        <AuthTreeView key={idx} node={child} depth={depth + 1} />
      ))}
    </div>
  );
}

export default function App() {
  const [network, setNetwork] = useState<NetworkName>("testnet");
  const [scenarios, setScenarios] = useState<ScenarioDescriptor[]>([]);
  const [activeScenario, setActiveScenario] = useState<string>("");
  const [inputText, setInputText] = useState<string>("");
  const [policy, setPolicy] = useState<PolicyConfig>(INITIAL_POLICY);
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [report, setReport] = useState<FirewallReport | null>(null);
  const [markdown, setMarkdown] = useState<string>("");
  const [copied, setCopied] = useState<boolean>(false);
  const [activeTab, setActiveTab] = useState<"findings" | "diffs" | "auth" | "raw">("findings");
  const [proofs, setProofs] = useState<ProofRecord | null>(null);
  const [registryStatus, setRegistryStatus] = useState<string>("");

  async function loadOnChainPolicy() {
    const reg = proofs?.policyRegistryContract;
    if (!reg) return;
    setRegistryStatus("Reading live Soroban contract...");
    try {
      const data = await loadOnChainPolicyApi(reg.contractId, reg.deployerAccount, "testnet");
      if (data.found && data.policy) {
        setPolicy(data.policy);
        setRegistryStatus(
          `Loaded live policy from contract (cap ${data.policy.maxOutflowXlm} XLM, ledger #${data.updatedLedger ?? "?"})`
        );
      } else {
        setRegistryStatus("No policy registered for this account yet.");
      }
    } catch (e) {
      setRegistryStatus(e instanceof Error ? e.message : String(e));
    }
  }

  useEffect(() => {
    getScenarios().then(setScenarios).catch(() => {});
    getProofs().then(setProofs).catch(() => {});
  }, []);

  async function runScenario(id: string) {
    setActiveScenario(id);
    setLoading(true);
    setError(null);
    try {
      const data = await runScenarioApi(id, policy);
      setReport(data.report);
      setMarkdown(data.markdown);
      setInputText(data.report.rawXdr || "");
      setActiveTab("findings");
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setLoading(false);
    }
  }

  async function analyzeInput(e?: React.FormEvent) {
    if (e) e.preventDefault();
    const cleaned = inputText.trim();
    if (!cleaned) {
      setError("Paste a base64 Stellar Transaction Envelope XDR or a 64-char Testnet/Mainnet tx hash.");
      return;
    }
    setActiveScenario("");
    setLoading(true);
    setError(null);
    try {
      const data = await analyzeInputApi({ input: cleaned, network, policy });
      setReport(data.report);
      setMarkdown(data.markdown);
      setActiveTab("findings");
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }

  function copyReceipt() {
    if (!markdown) return;
    navigator.clipboard.writeText(markdown).then(() => {
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    });
  }

  const effectiveAuth =
    report && report.simulation.authEntries.length > 0
      ? report.simulation.authEntries
      : report?.transaction.embeddedAuthEntries || [];

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="brand">
          <div className="brand-icon">
            <Shield size={22} />
          </div>
          <div>
            <h1>SoroGuard</h1>
            <p>Pre-flight transaction firewall, auth tree inspector, and state-diff simulator for Stellar Protocol 30</p>
          </div>
        </div>

        <div className="network-pill">
          <button
            className={network === "testnet" ? "active" : ""}
            onClick={() => setNetwork("testnet")}
            type="button"
          >
            Testnet RPC
          </button>
          <button
            className={network === "mainnet" ? "active" : ""}
            onClick={() => setNetwork("mainnet")}
            type="button"
          >
            Mainnet RPC
          </button>
        </div>
      </header>

      <div className="layout">
        <aside>
          <section className="card">
            <div className="card-header">
              <h3 className="card-title">
                <Play size={14} /> Live Testnet Scenarios
              </h3>
            </div>
            <div className="scenario-list">
              {scenarios.map((sc) => (
                <button
                  key={sc.id}
                  type="button"
                  className={`scenario-btn ${activeScenario === sc.id ? "active" : ""}`}
                  onClick={() => runScenario(sc.id)}
                  disabled={loading}
                >
                  <div className="scenario-top">
                    <span className="scenario-name">{sc.label}</span>
                    <span className={`badge ${sc.expectedVerdict}`}>{sc.expectedVerdict}</span>
                  </div>
                  <div className="scenario-desc">{sc.description}</div>
                </button>
              ))}
            </div>
          </section>

          <section className="card">
            <div className="card-header">
              <h3 className="card-title">
                <Sliders size={14} /> Firewall Policy
              </h3>
            </div>
            <div className="policy-grid">
              <div className="field">
                <label>Max Single-Tx Outflow Cap (XLM)</label>
                <input
                  type="number"
                  value={policy.maxOutflowXlm}
                  onChange={(e) =>
                    setPolicy({ ...policy, maxOutflowXlm: Math.max(0, Number(e.target.value)) })
                  }
                />
              </div>
              <div className="field">
                <label>Max SEP-41 Approval Cap (Tokens)</label>
                <input
                  type="number"
                  value={policy.maxApprovalTokens}
                  onChange={(e) =>
                    setPolicy({ ...policy, maxApprovalTokens: Math.max(0, Number(e.target.value)) })
                  }
                />
              </div>
              <label className="toggle-row">
                <span>Block SetOptions signer hijacks</span>
                <input
                  type="checkbox"
                  checked={policy.blockSignerChanges}
                  onChange={(e) => setPolicy({ ...policy, blockSignerChanges: e.target.checked })}
                />
              </label>
              <label className="toggle-row">
                <span>Block AccountMerge drains</span>
                <input
                  type="checkbox"
                  checked={policy.blockAccountMerge}
                  onChange={(e) => setPolicy({ ...policy, blockAccountMerge: e.target.checked })}
                />
              </label>
              <label className="toggle-row">
                <span>Block contract WASM upgrades</span>
                <input
                  type="checkbox"
                  checked={policy.blockContractUpgrades}
                  onChange={(e) =>
                    setPolicy({ ...policy, blockContractUpgrades: e.target.checked })
                  }
                />
              </label>
              <label className="toggle-row">
                <span>Require finite timebounds (maxTime)</span>
                <input
                  type="checkbox"
                  checked={policy.requireTimebounds}
                  onChange={(e) => setPolicy({ ...policy, requireTimebounds: e.target.checked })}
                />
              </label>
            </div>
          </section>

          {proofs?.generated && proofs.transactions.length > 0 && (
            <section className="card">
              <div className="card-header">
                <h3 className="card-title">
                  <CheckCircle2 size={14} /> Verified Testnet Proofs
                </h3>
              </div>
              {proofs.policyRegistryContract && (
                <div
                  style={{
                    background: "rgba(56, 189, 248, 0.08)",
                    border: "1px solid rgba(56, 189, 248, 0.3)",
                    borderRadius: 8,
                    padding: 10,
                    marginBottom: 10,
                  }}
                >
                  <div style={{ fontSize: 12, fontWeight: 700, marginBottom: 4 }}>
                    Live Soroban PolicyRegistry Contract
                  </div>
                  <div style={{ fontFamily: "var(--mono)", fontSize: 11, color: "var(--muted)", marginBottom: 8, wordBreak: "break-all" }}>
                    {proofs.policyRegistryContract.contractId}
                  </div>
                  <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
                    <button
                      type="button"
                      className="btn-primary"
                      style={{ padding: "5px 10px", fontSize: 11 }}
                      onClick={loadOnChainPolicy}
                    >
                      Sync Policy From Contract
                    </button>
                    <a
                      className="proof-link"
                      href={proofs.policyRegistryContract.explorerContractUrl}
                      target="_blank"
                      rel="noopener noreferrer"
                    >
                      Contract <ExternalLink size={11} style={{ verticalAlign: "middle" }} />
                    </a>
                  </div>
                  {registryStatus && (
                    <div style={{ fontSize: 11, color: "var(--allow)", marginTop: 6 }}>
                      {registryStatus}
                    </div>
                  )}
                </div>
              )}
              <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                {proofs.transactions.map((tx) => (
                  <div
                    key={tx.hash}
                    style={{
                      background: "var(--surface-2)",
                      border: "1px solid var(--border)",
                      borderRadius: 8,
                      padding: 10,
                    }}
                  >
                    <div style={{ fontSize: 12, fontWeight: 600, marginBottom: 4 }}>{tx.label}</div>
                    <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
                      <span className={`badge ${tx.verdict}`}>{tx.verdict}</span>
                      <button
                        type="button"
                        className="btn-secondary"
                        style={{ padding: "3px 8px", fontSize: 11 }}
                        onClick={() => {
                          setNetwork("testnet");
                          setInputText(tx.hash);
                        }}
                      >
                        Load hash
                      </button>
                      <a
                        className="proof-link"
                        href={tx.explorerUrl}
                        target="_blank"
                        rel="noopener noreferrer"
                      >
                        Explorer <ExternalLink size={11} style={{ verticalAlign: "middle" }} />
                      </a>
                    </div>
                  </div>
                ))}
              </div>
            </section>
          )}
        </aside>

        <main>
          <section className="card">
            <form onSubmit={analyzeInput}>
              <div className="card-header">
                <h3 className="card-title">
                  <FileCode2 size={14} /> Inspect Transaction XDR or Live Tx Hash
                </h3>
                <button className="btn-primary" type="submit" disabled={loading}>
                  <Shield size={14} />
                  {loading ? "Simulating on Stellar RPC..." : "Run Pre-Flight Check"}
                </button>
              </div>
              <div className="field">
                <textarea
                  placeholder="Paste base64 Stellar TransactionEnvelope XDR or a 64-character Testnet/Mainnet transaction hash, or click any Live Testnet Scenario on the left..."
                  value={inputText}
                  onChange={(e) => setInputText(e.target.value)}
                />
              </div>
            </form>
          </section>

          {error && <div className="error-box">{error}</div>}

          {!report && !loading && (
            <section className="card" style={{ textAlign: "center", padding: "48px 20px" }}>
              <ShieldCheck size={42} style={{ color: "var(--accent)", marginBottom: 10 }} />
              <h3 style={{ margin: "0 0 8px" }}>Ready to Inspect Stellar & Soroban Transactions</h3>
              <p style={{ color: "var(--muted)", maxWidth: 520, margin: "0 auto 18px", fontSize: 14 }}>
                Pick any live Stellar Testnet scenario on the left to run real Soroban RPC simulation,
                state-diff decoding, auth-tree expansion, and 12 deterministic security checks.
              </p>
              <button
                type="button"
                className="btn-primary"
                onClick={() => runScenario("infinite-approval-attack")}
              >
                <Play size={14} /> Run Demo: Infinite Soroban Approval Attack
              </button>
            </section>
          )}

          {report && (
            <>
              <div className={`verdict-banner ${report.verdict}`}>
                <div className="verdict-title">
                  {report.verdict === "ALLOW" && <ShieldCheck size={32} color="#22c55e" />}
                  {report.verdict === "WARN" && <AlertTriangle size={32} color="#f59e0b" />}
                  {report.verdict === "BLOCK" && <ShieldAlert size={32} color="#ef4444" />}
                  <div>
                    <h2>VERDICT: {report.verdict}</h2>
                    <div className="verdict-sub">
                      {report.findings.length === 0
                        ? "Passed all 12 security checks against active policy."
                        : `${report.findings.length} security finding(s) triggered on ${report.network}.`}
                    </div>
                  </div>
                </div>

                <div style={{ display: "flex", alignItems: "center", gap: 16 }}>
                  <button type="button" className="btn-secondary" onClick={copyReceipt}>
                    <Copy size={13} />
                    {copied ? "Copied Markdown" : "Copy Audit Receipt"}
                  </button>
                  <div className="risk-meter">
                    <div className="stat-label">Risk Score</div>
                    <div className="risk-score">{report.riskScore}/100</div>
                  </div>
                </div>
              </div>

              <div className="stats-row">
                <div className="stat-box">
                  <div className="stat-label">Simulation Status</div>
                  <div className="stat-value">
                    {report.simulation.status}
                    {report.simulation.resources.latestLedger
                      ? ` (#${report.simulation.resources.latestLedger})`
                      : ""}
                  </div>
                </div>
                <div className="stat-box">
                  <div className="stat-label">Declared / Min Fee</div>
                  <div className="stat-value">
                    {report.transaction.feeStroops}
                    {report.simulation.resources.minResourceFeeStroops
                      ? ` / ${report.simulation.resources.minResourceFeeStroops}`
                      : ""}{" "}
                    stroops
                  </div>
                </div>
                <div className="stat-box">
                  <div className="stat-label">State Diffs / Events</div>
                  <div className="stat-value">
                    {report.simulation.stateChanges.length} diffs / {report.simulation.events.length} events
                  </div>
                </div>
                <div className="stat-box">
                  <div className="stat-label">Operations / Auth</div>
                  <div className="stat-value">
                    {report.transaction.operations.length} ops / {effectiveAuth.length} auth
                  </div>
                </div>
              </div>

              <section className="card">
                <div className="tabs">
                  <button
                    type="button"
                    className={`tab-btn ${activeTab === "findings" ? "active" : ""}`}
                    onClick={() => setActiveTab("findings")}
                  >
                    Security Findings ({report.findings.length})
                  </button>
                  <button
                    type="button"
                    className={`tab-btn ${activeTab === "diffs" ? "active" : ""}`}
                    onClick={() => setActiveTab("diffs")}
                  >
                    Balances & State Diffs ({report.balanceDeltas.length + report.simulation.stateChanges.length})
                  </button>
                  <button
                    type="button"
                    className={`tab-btn ${activeTab === "auth" ? "active" : ""}`}
                    onClick={() => setActiveTab("auth")}
                  >
                    Auth Tree & Ops ({effectiveAuth.length})
                  </button>
                  <button
                    type="button"
                    className={`tab-btn ${activeTab === "raw" ? "active" : ""}`}
                    onClick={() => setActiveTab("raw")}
                  >
                    JSON / Markdown Receipt
                  </button>
                </div>

                {activeTab === "findings" && (
                  <div>
                    {report.findings.length === 0 ? (
                      <div style={{ color: "var(--allow)", fontSize: 14, padding: "12px 4px" }}>
                        No security warnings or policy violations found. Safe to proceed.
                      </div>
                    ) : (
                      report.findings.map((f, i) => (
                        <div key={i} className={`finding-item ${f.severity}`}>
                          <div className="finding-head">
                            <span className={`badge ${f.severity}`}>{f.severity}</span>
                            <span className="badge" style={{ background: "var(--bg)", color: "var(--accent)", border: "1px solid var(--border)" }}>
                              {f.id}
                            </span>
                            <span className="finding-title">{f.title}</span>
                          </div>
                          <p className="finding-summary">{f.summary}</p>
                          <p className="finding-rec">Recommendation: {f.recommendation}</p>
                        </div>
                      ))
                    )}
                  </div>
                )}

                {activeTab === "diffs" && (
                  <div>
                    <h4 className="card-title" style={{ marginBottom: 8 }}>Balance Changes</h4>
                    {report.balanceDeltas.length === 0 ? (
                      <p style={{ color: "var(--muted)", fontSize: 13 }}>No direct balance changes detected.</p>
                    ) : (
                      <table className="mono-table" style={{ marginBottom: 18 }}>
                        <thead>
                          <tr>
                            <th>Account / Address</th>
                            <th>Asset</th>
                            <th>Delta</th>
                            <th>Source</th>
                          </tr>
                        </thead>
                        <tbody>
                          {report.balanceDeltas.map((d, idx) => (
                            <tr key={idx}>
                              <td>{shortAddr(d.address)}</td>
                              <td>{d.asset}</td>
                              <td className={d.deltaFormatted.startsWith("-") ? "delta-neg" : "delta-pos"}>
                                {d.deltaFormatted}
                              </td>
                              <td>{d.source}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    )}

                    <h4 className="card-title" style={{ marginBottom: 8 }}>
                      Soroban Ledger State Changes ({report.simulation.stateChanges.length})
                    </h4>
                    {report.simulation.stateChanges.length === 0 ? (
                      <p style={{ color: "var(--muted)", fontSize: 13 }}>
                        No Soroban contract state changes (classic transaction or simulation skipped).
                      </p>
                    ) : (
                      <table className="mono-table">
                        <thead>
                          <tr>
                            <th>Kind</th>
                            <th>Ledger Key</th>
                            <th>Before</th>
                            <th>After</th>
                          </tr>
                        </thead>
                        <tbody>
                          {report.simulation.stateChanges.map((sc, idx) => (
                            <tr key={idx}>
                              <td>{sc.kind}</td>
                              <td>
                                <div>{sc.ledgerKeyType}</div>
                                <div style={{ color: "var(--muted)" }}>{sc.keySummary.slice(0, 64)}</div>
                              </td>
                              <td>{sc.before !== undefined ? JSON.stringify(sc.before) : "-"}</td>
                              <td>{sc.after !== undefined ? JSON.stringify(sc.after) : "-"}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    )}
                  </div>
                )}

                {activeTab === "auth" && (
                  <div>
                    <h4 className="card-title" style={{ marginBottom: 8 }}>
                      Decoded Operations ({report.transaction.operations.length})
                    </h4>
                    <table className="mono-table" style={{ marginBottom: 18 }}>
                      <thead>
                        <tr>
                          <th>#</th>
                          <th>Type</th>
                          <th>Summary</th>
                        </tr>
                      </thead>
                      <tbody>
                        {report.transaction.operations.map((op) => (
                          <tr key={op.index}>
                            <td>{op.index}</td>
                            <td>{op.type}</td>
                            <td>{op.summary}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>

                    <h4 className="card-title" style={{ marginBottom: 8 }}>
                      <GitBranch size={13} /> Soroban Authorization Tree ({effectiveAuth.length})
                    </h4>
                    {effectiveAuth.length === 0 ? (
                      <p style={{ color: "var(--muted)", fontSize: 13 }}>
                        No Soroban authorization entries in this transaction.
                      </p>
                    ) : (
                      effectiveAuth.map((entry, idx) => (
                        <div key={idx} className="auth-tree" style={{ marginBottom: 10 }}>
                          <div style={{ color: "var(--muted)", marginBottom: 6 }}>
                            Entry #{idx} | credentials: {entry.credentialsType}
                            {entry.signerAddress ? ` (${shortAddr(entry.signerAddress)})` : ""}
                            {entry.signatureExpirationLedger
                              ? ` | expires ledger ${entry.signatureExpirationLedger}`
                              : ""}
                          </div>
                          <AuthTreeView node={entry.rootInvocation} />
                        </div>
                      ))
                    )}
                  </div>
                )}

                {activeTab === "raw" && (
                  <div>
                    <h4 className="card-title" style={{ marginBottom: 8 }}>Markdown Audit Receipt</h4>
                    <pre className="code-block">{markdown}</pre>
                    <h4 className="card-title" style={{ margin: "14px 0 8px" }}>Transaction Metadata</h4>
                    <pre className="code-block">
                      {JSON.stringify(
                        {
                          txHash: report.transaction.txHash,
                          sourceAccount: report.transaction.sourceAccount,
                          sequence: report.transaction.sequence,
                          timebounds: report.transaction.timebounds,
                          resources: report.simulation.resources,
                        },
                        null,
                        2
                      )}
                    </pre>
                  </div>
                )}
              </section>
            </>
          )}
        </main>
      </div>
    </div>
  );
}
