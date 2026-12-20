import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  analyzeTransactionHash,
  analyzeTransactionXdr,
  fetchOnChainPolicy,
  fetchOnChainReceipt,
  formatAuditReceiptMarkdown,
  POLICY_PRESETS,
  DEFAULT_POLICY,
  type NetworkName,
  type PolicyConfig,
} from "../core/index.js";
import { buildScenarioXdr, SCENARIOS } from "./scenarios.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, "../..");
const PROOFS_FILE = path.join(ROOT_DIR, "testnet-proofs.json");
const STATIC_DIR = path.join(ROOT_DIR, "dist/web");

const PORT = Number(process.env.PORT || 8787);
const SERVE_STATIC = process.argv.includes("--serve-static") || process.env.SERVE_STATIC === "1";

const MIME: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
};

function sendJson(res: http.ServerResponse, status: number, body: unknown): void {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
  });
  res.end(payload);
}

async function readBody(req: http.IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  const raw = Buffer.concat(chunks).toString("utf-8").trim();
  if (!raw) return {};
  return JSON.parse(raw) as Record<string, unknown>;
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url || "/", `http://${req.headers.host || "localhost"}`);
  const pathname = url.pathname;

  if (req.method === "OPTIONS") {
    res.writeHead(204, {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type",
    });
    res.end();
    return;
  }

  try {
    if (req.method === "GET" && pathname === "/api/health") {
      sendJson(res, 200, {
        ok: true,
        service: "soroguard",
        version: "1.0.0",
        defaultPolicy: DEFAULT_POLICY,
        presets: Object.keys(POLICY_PRESETS),
      });
      return;
    }

    if (req.method === "GET" && pathname === "/api/scenarios") {
      sendJson(res, 200, { scenarios: SCENARIOS });
      return;
    }

    if (req.method === "GET" && pathname === "/api/proofs") {
      if (fs.existsSync(PROOFS_FILE)) {
        const proofs = JSON.parse(fs.readFileSync(PROOFS_FILE, "utf-8"));
        sendJson(res, 200, proofs);
      } else {
        sendJson(res, 200, { generated: false, transactions: [] });
      }
      return;
    }

    if (req.method === "GET" && pathname === "/api/registry/policy") {
      const contractId = url.searchParams.get("contractId") || "";
      const owner = url.searchParams.get("owner") || "";
      const network: NetworkName = url.searchParams.get("network") === "mainnet" ? "mainnet" : "testnet";
      if (!contractId || !owner) {
        sendJson(res, 400, { error: "Provide contractId and owner query parameters." });
        return;
      }
      const data = await fetchOnChainPolicy(contractId, owner, network);
      sendJson(res, 200, data);
      return;
    }

    if (req.method === "GET" && pathname === "/api/registry/receipt") {
      const contractId = url.searchParams.get("contractId") || "";
      const txHash = url.searchParams.get("txHash") || "";
      const network: NetworkName = url.searchParams.get("network") === "mainnet" ? "mainnet" : "testnet";
      if (!contractId || !txHash) {
        sendJson(res, 400, { error: "Provide contractId and txHash query parameters." });
        return;
      }
      const data = await fetchOnChainReceipt(contractId, txHash, network);
      sendJson(res, 200, data);
      return;
    }

    if (req.method === "POST" && pathname === "/api/analyze") {
      const body = await readBody(req);
      const network: NetworkName = body.network === "mainnet" ? "mainnet" : "testnet";
      const policy = (body.policy as Partial<PolicyConfig> | undefined) || undefined;
      const skipSimulation = body.skipSimulation === true;

      let report;
      if (typeof body.xdr === "string" && body.xdr.trim().length > 0) {
        report = await analyzeTransactionXdr(body.xdr.trim(), {
          network,
          policy,
          skipSimulation,
        });
      } else if (typeof body.txHash === "string" && body.txHash.trim().length > 0) {
        report = await analyzeTransactionHash(body.txHash.trim(), {
          network,
          policy,
          skipSimulation,
        });
      } else {
        sendJson(res, 400, { error: "Provide either 'xdr' (base64) or 'txHash' (64-char hex)." });
        return;
      }

      sendJson(res, 200, {
        report,
        markdown: formatAuditReceiptMarkdown(report),
      });
      return;
    }

    const scenarioMatch = /^\/api\/scenarios\/([a-z0-9-]+)\/run$/.exec(pathname);
    if (req.method === "POST" && scenarioMatch) {
      const scenarioId = scenarioMatch[1];
      const body = await readBody(req);
      const policy = (body.policy as Partial<PolicyConfig> | undefined) || undefined;
      const built = await buildScenarioXdr(scenarioId);
      const report = await analyzeTransactionXdr(built.xdr, {
        network: "testnet",
        policy,
        skipSimulation: !built.descriptor.usesLiveRpc,
      });

      sendJson(res, 200, {
        scenario: built.descriptor,
        liveFunded: built.liveFunded,
        report,
        markdown: formatAuditReceiptMarkdown(report),
      });
      return;
    }

    // Serve built static frontend when --serve-static is enabled
    if (SERVE_STATIC && req.method === "GET") {
      const safePath = pathname === "/" ? "index.html" : pathname.replace(/^\/+/, "");
      const candidate = path.resolve(STATIC_DIR, safePath);
      if (candidate.startsWith(STATIC_DIR) && fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
        const ext = path.extname(candidate);
        res.writeHead(200, { "Content-Type": MIME[ext] || "application/octet-stream" });
        fs.createReadStream(candidate).pipe(res);
        return;
      }
      const indexHtml = path.join(STATIC_DIR, "index.html");
      if (fs.existsSync(indexHtml)) {
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        fs.createReadStream(indexHtml).pipe(res);
        return;
      }
    }

    sendJson(res, 404, { error: "Not found" });
  } catch (err) {
    sendJson(res, 400, {
      error: err instanceof Error ? err.message : String(err),
    });
  }
});

server.listen(PORT, "127.0.0.1", () => {
  console.log(`[SoroGuard API] listening on http://127.0.0.1:${PORT}`);
});
