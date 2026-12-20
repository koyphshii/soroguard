import { spawn } from "node:child_process";

const children = [
  spawn("npx", ["tsx", "src/server/index.ts"], { stdio: "inherit", shell: true }),
  spawn("npx", ["vite"], { stdio: "inherit", shell: true }),
];

function shutdown() {
  for (const c of children) {
    if (!c.killed) c.kill("SIGTERM");
  }
  process.exit(0);
}

process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);

for (const c of children) {
  c.on("exit", (code) => {
    if (code && code !== 0) {
      shutdown();
    }
  });
}
