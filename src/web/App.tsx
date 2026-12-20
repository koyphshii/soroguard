import React, { useEffect, useState } from "react";
import {
  AlertTriangle,
  ArrowUpRight,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Copy,
  ExternalLink,
  FileCode2,
  GitBranch,
  Play,
  RefreshCw,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sliders,
  Terminal,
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

const ASCII_WATERMARK = `01001100  CCIWLQY7WKCIDIB4KZK6QYYHFB7QSSB5XTRQVMQNYRH4P7PEET2RN4AF  10110010
00110101  simulateTransaction() -> footprint -> auth_tree -> scval_diff  010110
11001010  SG-01..SG-12 deterministic rules  |  Protocol 30 Soroban RPC   100101
01101001  SEP-41 approve() cap  |  SetOptions hijack  |  AccountMerge    001110`;

function shortAddr(addr?: string): string {
  if (!addr) return "-";
  if (addr.length <= 16) return addr;
  return `${addr.slice(0, 6)}...${addr.slice(-5)}`;
}

function shortHash(hash?: string): string {
  if (!hash) return "-";
  if (hash.length <= 14) return hash;
  return `${hash.slice(0, 8)}...${hash.slice(-4)}`;
}

function AuthTreeView({ node, depth = 0 }: { node: AuthInvocationNode; depth?: number }) {
  return (
    <div className="auth-node" style={{ marginLeft: depth * 12 }}>
      <div>
        <span className="auth-fn">{node.functionName || node.kind}()</span>
        {node.contractId && (
          <span className="auth-contract"> @ {shortAddr(node.contractId)}</span>
        )}
      </div>
      {node.args.length > 0 && (
        <div className="auth-args">args: {JSON.stringify(node.args)}</div>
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
  const [syncingPolicy, setSyncingPolicy] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [report, setReport] = useState<FirewallReport | null>(null);
  const [markdown, setMarkdown] = useState<string>("");
  const [copied, setCopied] = useState<boolean>(false);
  const [activeTab, setActiveTab] = useState<"findings" | "diffs" | "auth" | "raw">("findings");
  const [proofs, setProofs] = useState<ProofRecord | null>(null);
  const [registryStatus, setRegistryStatus] = useState<string>("");
  const [syncedLedger, setSyncedLedger] = useState<number | null>(null);
  const [showGuards, setShowGuards] = useState<boolean>(false);
  const [showProofs, setShowProofs] = useState<boolean>(false);

  async function loadOnChainPolicy() {
    const reg = proofs?.policyRegistryContract;
    if (!reg) return;
    setSyncingPolicy(true);
    setRegistryStatus("Reading Soroban PolicyRegistry on Testnet...");
    try {
      const data = await loadOnChainPolicyApi(reg.contractId, reg.deployerAccount, "testnet");
      if (data.found && data.policy) {
        setPolicy(data.policy);
        setSyncedLedger(data.updatedLedger ?? null);
        setRegistryStatus(
          `Synced live on-chain policy from ${shortAddr(reg.contractId)}: outflow cap ${data.policy.maxOutflowXlm} XLM, approval cap ${data.policy.maxApprovalTokens} tokens (ledger #${data.updatedLedger ?? "?"})`
        );
      } else {
        setRegistryStatus("No policy registered for this account yet.");
      }
    } catch (e) {
      setRegistryStatus(e instanceof Error ? e.message : String(e));
    } finally {
      setSyncingPolicy(false);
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

  const riskColor =
    report?.verdict === "BLOCK"
      ? "var(--block)"
      : report?.verdict === "WARN"
      ? "var(--warn)"
      : "var(--allow)";

  const verdictLabel =
    report?.verdict === "BLOCK"
      ? "Transaction Blocked"
      : report?.verdict === "WARN"
      ? "Policy Warning"
      : "Verified Safe";

  return (
    <>
      <div className="topbar-wrap">
        <header className="topbar">
          <div className="brand">
            <div className="brand-mark">
              <Shield size={14} strokeWidth={2.4} />
            </div>
            <div className="brand-name">
              <h1>SoroGuard</h1>
              <span className="proto-tag">PROTOCOL 30</span>
            </div>
          </div>

          <div className="topbar-right">
            {proofs?.policyRegistryContract && (
              <div className="contract-chip" data-testid="contract-chip">
                <span className="live-dot" />
                <span>Registry</span>
                <span className="contract-addr">
                  {shortAddr(proofs.policyRegistryContract.contractId)}
                </span>
                <span className="chip-divider" />
                <button
                  type="button"
                  className="btn-chip"
                  onClick={loadOnChainPolicy}
                  disabled={syncingPolicy}
                >
                  <RefreshCw size={11} />
                  {syncingPolicy ? "Syncing..." : "Sync On-Chain Policy"}
                </button>
                <a
                  className="chip-link"
                  href={proofs.policyRegistryContract.explorerContractUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  title="Open contract on Stellar Expert"
                >
                  <ExternalLink size={11} />
                </a>
              </div>
            )}

            <div className="network-toggle">
              <button
                className={network === "testnet" ? "active" : ""}
                onClick={() => setNetwork("testnet")}
                type="button"
              >
                testnet
              </button>
              <button
                className={network === "mainnet" ? "active" : ""}
                onClick={() => setNetwork("mainnet")}
                type="button"
              >
                mainnet
              </button>
            </div>
          </div>
        </header>
      </div>

      {registryStatus && (
        <div className="sync-banner">
          <div className="sync-banner-inner">
            <span>{registryStatus}</span>
            <button
              type="button"
              className="btn-tiny"
              style={{ color: "var(--lime)", borderColor: "var(--lime-border)" }}
              onClick={() => setRegistryStatus("")}
            >
              dismiss
            </button>
          </div>
        </div>
      )}

      <div className="app-shell">
        <div className="layout">
          <aside className="sidebar">
            <section className="panel">
              <div className="panel-header">
                <h3 className="panel-title">
                  <Play size={11} /> Testnet Scenarios
                </h3>
                <span className="panel-meta">{scenarios.length} live</span>
              </div>
              <div className="scenario-list">
                {scenarios.map((sc) => {
                  const isActive = activeScenario === sc.id;
                  return (
                    <button
                      key={sc.id}
                      type="button"
                      className={`scenario-btn ${isActive ? "active" : ""}`}
                      onClick={() => runScenario(sc.id)}
                      disabled={loading}
                    >
                      <div className="scenario-top">
                        <span className="scenario-name">{sc.label}</span>
                        <span className={`badge ${sc.expectedVerdict}`}>{sc.expectedVerdict}</span>
                      </div>
                      {isActive && <div className="scenario-desc">{sc.description}</div>}
                    </button>
                  );
                })}
              </div>
            </section>

            <section className="panel">
              <div className="panel-header">
                <h3 className="panel-title">
                  <Sliders size={11} /> Policy Caps
                </h3>
                <button
                  type="button"
                  className="btn-tiny"
                  onClick={() => setShowGuards((v) => !v)}
                >
                  {showGuards ? "hide guards" : "guards"}
                </button>
              </div>
              <div className="panel-body">
                <div className="policy-caps">
                  <div className="field">
                    <label>Outflow (XLM)</label>
                    <input
                      type="number"
                      value={policy.maxOutflowXlm}
                      onChange={(e) =>
                        setPolicy({ ...policy, maxOutflowXlm: Math.max(0, Number(e.target.value)) })
                      }
                    />
                  </div>
                  <div className="field">
                    <label>Approval Cap</label>
                    <input
                      type="number"
                      value={policy.maxApprovalTokens}
                      onChange={(e) =>
                        setPolicy({
                          ...policy,
                          maxApprovalTokens: Math.max(0, Number(e.target.value)),
                        })
                      }
                    />
                  </div>
                </div>

                {showGuards && (
                  <div className="toggle-list">
                    <label className="toggle-row">
                      <span>Block SetOptions signer hijacks</span>
                      <input
                        type="checkbox"
                        checked={policy.blockSignerChanges}
                        onChange={(e) =>
                          setPolicy({ ...policy, blockSignerChanges: e.target.checked })
                        }
                      />
                    </label>
                    <label className="toggle-row">
                      <span>Block AccountMerge drains</span>
                      <input
                        type="checkbox"
                        checked={policy.blockAccountMerge}
                        onChange={(e) =>
                          setPolicy({ ...policy, blockAccountMerge: e.target.checked })
                        }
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
                      <span>Require finite timebounds</span>
                      <input
                        type="checkbox"
                        checked={policy.requireTimebounds}
                        onChange={(e) =>
                          setPolicy({ ...policy, requireTimebounds: e.target.checked })
                        }
                      />
                    </label>
                  </div>
                )}
              </div>
            </section>

            {proofs?.generated && proofs.transactions.length > 0 && (
              <section className="panel">
                <button
                  type="button"
                  className={`panel-header-btn ${showProofs ? "open" : ""}`}
                  onClick={() => setShowProofs((v) => !v)}
                >
                  <span className="panel-title">
                    <CheckCircle2 size={11} /> Verified Testnet Proofs
                  </span>
                  <span className="panel-meta">
                    {proofs.transactions.length} txs
                    {showProofs ? <ChevronDown size={12} /> : <ChevronRight size={12} />}
                  </span>
                </button>
                {showProofs && (
                  <div>
                    {proofs.transactions.map((tx) => (
                      <div key={tx.hash} className="proof-row">
                        <div className="proof-label">{tx.label}</div>
                        <div className="proof-actions">
                          <div className="proof-left">
                            <span className={`badge ${tx.verdict}`}>{tx.verdict}</span>
                            <span className="proof-hash">{shortHash(tx.hash)}</span>
                          </div>
                          <div className="proof-left">
                            <button
                              type="button"
                              className="btn-tiny"
                              onClick={() => {
                                setNetwork("testnet");
                                setInputText(tx.hash);
                              }}
                            >
                              load
                            </button>
                            <a
                              className="proof-link"
                              href={tx.explorerUrl}
                              target="_blank"
                              rel="noopener noreferrer"
                            >
                              tx <ExternalLink size={10} />
                            </a>
                          </div>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </section>
            )}
          </aside>

          <main className="main-col">
            <form className="cmd-bar" onSubmit={analyzeInput}>
              <span className="cmd-icon">
                <FileCode2 size={14} />
              </span>
              <input
                type="text"
                className="cmd-input"
                placeholder="Paste base64 Stellar TransactionEnvelope XDR or a 64-char Testnet/Mainnet tx hash..."
                value={inputText}
                onChange={(e) => setInputText(e.target.value)}
              />
              <button className="btn-primary" type="submit" disabled={loading}>
                <Terminal size={12} />
                {loading ? "Simulating..." : "Run Pre-Flight Check"}
              </button>
            </form>

            {error && <div className="error-box">{error}</div>}

            {!report && !loading && (
              <div className="aztec-grid">
                <div className="deck-wrap">
                  <div className="deck-ghost-2" />
                  <div className="deck-ghost-1" />
                  <div className="deck-front">
                    <div className="deck-top">
                      <h2 className="deck-headline">
                        Pre-sign firewall
                        <br />
                        for Soroban
                      </h2>
                      <button
                        type="button"
                        className="circle-cta"
                        title="Run live Infinite Approval Attack simulation"
                        onClick={() => runScenario("infinite-approval-attack")}
                      >
                        <ArrowUpRight size={20} strokeWidth={2.2} />
                      </button>
                    </div>

                    <div className="deck-ascii" aria-hidden="true">
                      {ASCII_WATERMARK}
                    </div>

                    <p className="deck-copy">
                      Every transaction envelope is simulated live on Stellar RPC before signing.
                      SoroGuard expands nested authorization trees, decodes ledger state diffs, and
                      blocks wallet drains before they hit the chain.
                    </p>
                  </div>
                </div>

                <div className="aztec-right">
                  <div className="metric-card">
                    <div className="metric-kicker">SOROBAN POLICY REGISTRY</div>
                    <div className="metric-value">Protocol 30</div>
                    <div className="metric-sub">Live Testnet WASM policy contract</div>
                  </div>

                  <div className="metric-card" data-testid="cap-metric-card">
                    <div className="metric-kicker">ACTIVE SPEND CAP</div>
                    <div className="metric-value">{policy.maxOutflowXlm} XLM</div>
                    <div className="metric-sub">
                      {syncedLedger
                        ? `Synced live from Testnet ledger #${syncedLedger}`
                        : "Sync on-chain policy or tune caps on the left"}
                    </div>
                  </div>

                  <div className="metric-card">
                    <div className="metric-kicker">DETERMINISTIC ENGINE</div>
                    <div className="metric-value">12 Rules</div>
                    <div className="metric-sub">SEP-41 approvals, signer hijacks &amp; diffs</div>
                  </div>

                  <div className="aztec-btn-row">
                    <button
                      type="button"
                      className="aztec-action-btn"
                      onClick={() => runScenario("infinite-approval-attack")}
                    >
                      TEST ATTACK
                      <br />
                      SCENARIO
                    </button>
                    <button
                      type="button"
                      className="aztec-action-btn"
                      onClick={() => runScenario("safe-soroban-transfer")}
                    >
                      TEST SAFE
                      <br />
                      5 XLM TX
                    </button>
                  </div>
                </div>
              </div>
            )}

            {report && (
              <>
                <div className={`verdict-banner ${report.verdict}`}>
                  <div className="verdict-left">
                    {report.verdict === "ALLOW" && <ShieldCheck size={28} color="var(--allow)" />}
                    {report.verdict === "WARN" && <AlertTriangle size={28} color="var(--warn)" />}
                    {report.verdict === "BLOCK" && <ShieldAlert size={28} color="var(--block)" />}
                    <div>
                      <div className="verdict-kicker">VERDICT: {report.verdict}</div>
                      <h2 className={`verdict-title ${report.verdict}`}>{verdictLabel}</h2>
                      <div className="verdict-sub">
                        {report.findings.length === 0
                          ? `Passed all 12 security checks on ${report.network}. Safe to sign.`
                          : `${report.findings.length} security finding(s) triggered on ${report.network}.`}
                      </div>
                    </div>
                  </div>

                  <div className="verdict-right">
                    <button type="button" className="btn-secondary" onClick={copyReceipt}>
                      <Copy size={12} />
                      {copied ? "Copied Markdown" : "Copy Audit Receipt"}
                    </button>
                    <div className="risk-meter">
                      <div className="risk-label">Risk Score</div>
                      <div className="risk-score">{report.riskScore}/100</div>
                      <div className="risk-bar">
                        <div
                          className="risk-bar-fill"
                          style={{
                            width: `${Math.min(100, Math.max(report.riskScore > 0 ? 6 : 0, report.riskScore))}%`,
                            background: riskColor,
                          }}
                        />
                      </div>
                    </div>
                  </div>
                </div>

                <div className="stats-strip">
                  <div className="stat-cell">
                    <div className="stat-label">Simulation</div>
                    <div className="stat-value">
                      {report.simulation.status}
                      {report.simulation.resources.latestLedger
                        ? ` #${report.simulation.resources.latestLedger}`
                        : ""}
                    </div>
                  </div>
                  <div className="stat-cell">
                    <div className="stat-label">Declared / Min Fee</div>
                    <div className="stat-value">
                      {report.transaction.feeStroops}
                      {report.simulation.resources.minResourceFeeStroops
                        ? ` / ${report.simulation.resources.minResourceFeeStroops}`
                        : ""}{" "}
                      stroops
                    </div>
                  </div>
                  <div className="stat-cell">
                    <div className="stat-label">State Diffs / Events</div>
                    <div className="stat-value">
                      {report.simulation.stateChanges.length} diffs / {report.simulation.events.length} events
                    </div>
                  </div>
                  <div className="stat-cell">
                    <div className="stat-label">Operations / Auth</div>
                    <div className="stat-value">
                      {report.transaction.operations.length} ops / {effectiveAuth.length} auth
                    </div>
                  </div>
                </div>

                <section className="panel" data-testid="inspector-panel">
                  <div className="tabs">
                    <button
                      type="button"
                      className={`tab-btn ${activeTab === "findings" ? "active" : ""}`}
                      onClick={() => setActiveTab("findings")}
                    >
                      Findings <span className="tab-count">{report.findings.length}</span>
                    </button>
                    <button
                      type="button"
                      className={`tab-btn ${activeTab === "diffs" ? "active" : ""}`}
                      onClick={() => setActiveTab("diffs")}
                    >
                      Balances &amp; State Diffs{" "}
                      <span className="tab-count">
                        {report.balanceDeltas.length + report.simulation.stateChanges.length}
                      </span>
                    </button>
                    <button
                      type="button"
                      className={`tab-btn ${activeTab === "auth" ? "active" : ""}`}
                      onClick={() => setActiveTab("auth")}
                    >
                      Auth Tree &amp; Ops <span className="tab-count">{effectiveAuth.length}</span>
                    </button>
                    <button
                      type="button"
                      className={`tab-btn ${activeTab === "raw" ? "active" : ""}`}
                      onClick={() => setActiveTab("raw")}
                    >
                      Receipt &amp; JSON
                    </button>
                  </div>

                  <div className="panel-body">
                    {activeTab === "findings" && (
                      <div>
                        {report.findings.length === 0 ? (
                          <div className="ok-box">
                            <CheckCircle2 size={15} />
                            <span>No policy violations or attack patterns detected. Safe to proceed.</span>
                          </div>
                        ) : (
                          report.findings.map((f, i) => (
                            <div key={i} className={`finding-item ${f.severity}`}>
                              <div className="finding-head">
                                <span className={`badge ${f.severity}`}>{f.severity}</span>
                                <span className="badge badge-rule">{f.id}</span>
                                <span className="finding-title">{f.title}</span>
                              </div>
                              <p className="finding-summary">{f.summary}</p>
                              <p className="finding-rec">Fix: {f.recommendation}</p>
                            </div>
                          ))
                        )}
                      </div>
                    )}

                    {activeTab === "diffs" && (
                      <div>
                        <h4 className="section-subhead">Balance Changes</h4>
                        {report.balanceDeltas.length === 0 ? (
                          <p style={{ color: "var(--muted)", fontSize: 12, marginTop: 0 }}>
                            No direct balance changes detected.
                          </p>
                        ) : (
                          <table className="mono-table" data-testid="balances-table" style={{ marginBottom: 16 }}>
                            <thead>
                              <tr>
                                <th>Account</th>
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

                        <h4 className="section-subhead">
                          Soroban Ledger State Changes ({report.simulation.stateChanges.length})
                        </h4>
                        {report.simulation.stateChanges.length === 0 ? (
                          <p style={{ color: "var(--muted)", fontSize: 12, margin: 0 }}>
                            No Soroban contract state changes (classic transaction or simulation skipped).
                          </p>
                        ) : (
                          <div className="table-wrap" data-testid="state-table-wrap">
                            <table className="mono-table state-table">
                              <thead>
                                <tr>
                                  <th style={{ width: "10%" }}>Kind</th>
                                  <th style={{ width: "30%" }}>Ledger Key</th>
                                  <th style={{ width: "30%" }}>Before</th>
                                  <th style={{ width: "30%" }}>After</th>
                                </tr>
                              </thead>
                              <tbody>
                                {report.simulation.stateChanges.map((sc, idx) => (
                                  <tr key={idx}>
                                    <td>{sc.kind}</td>
                                    <td>
                                      <div>{sc.ledgerKeyType}</div>
                                      <div style={{ color: "var(--muted)", fontSize: 10.5 }}>
                                        {sc.keySummary.slice(0, 48)}
                                      </div>
                                    </td>
                                    <td style={{ fontSize: 10.5, color: "var(--text-2)" }}>
                                      {sc.before !== undefined ? JSON.stringify(sc.before) : "-"}
                                    </td>
                                    <td style={{ fontSize: 10.5, color: "var(--text)" }}>
                                      {sc.after !== undefined ? JSON.stringify(sc.after) : "-"}
                                    </td>
                                  </tr>
                                ))}
                              </tbody>
                            </table>
                          </div>
                        )}
                      </div>
                    )}

                    {activeTab === "auth" && (
                      <div>
                        <h4 className="section-subhead">
                          Decoded Operations ({report.transaction.operations.length})
                        </h4>
                        <table className="mono-table" style={{ marginBottom: 16 }}>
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

                        <h4 className="section-subhead">
                          <GitBranch size={12} /> Soroban Authorization Tree ({effectiveAuth.length})
                        </h4>
                        {effectiveAuth.length === 0 ? (
                          <p style={{ color: "var(--muted)", fontSize: 12, margin: 0 }}>
                            No Soroban authorization entries in this transaction.
                          </p>
                        ) : (
                          effectiveAuth.map((entry, idx) => (
                            <div key={idx} className="auth-tree" style={{ marginBottom: 8 }}>
                              <div className="auth-entry-meta">
                                entry #{idx} | credentials: {entry.credentialsType}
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
                        <h4 className="section-subhead">Markdown Audit Receipt</h4>
                        <pre className="code-block" style={{ marginBottom: 14 }}>
                          {markdown}
                        </pre>
                        <h4 className="section-subhead">Transaction Metadata</h4>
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
                  </div>
                </section>
              </>
            )}
          </main>
        </div>
      </div>
    </>
  );
}
