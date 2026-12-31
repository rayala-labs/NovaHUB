/**
 * Smoke: API health + MCP tools/list (+ helpdesk_health tool call) via official SDK client.
 */
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { apiFetch, getBaseUrl } from "./client.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const serverPath = path.join(__dirname, "index.js");

async function main() {
  console.log("HELPDESK_API_BASE =", getBaseUrl());
  try {
    const health = await apiFetch("/api/health", { requireAuth: false });
    console.log("http health:", JSON.stringify(health.data));
  } catch (e) {
    console.error("http health FAILED:", e.message);
    process.exitCode = 1;
  }

  try {
    const me = await apiFetch("/api/auth/me", { requireAuth: false });
    console.log("http auth/me:", JSON.stringify(me.data));
  } catch (e) {
    console.error("http auth/me FAILED:", e.message);
  }

  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [serverPath],
    env: process.env,
  });
  const client = new Client({ name: "nova-hub-smoke", version: "1.0.0" });
  await client.connect(transport);
  const listed = await client.listTools();
  const names = listed.tools.map((t) => t.name);
  console.log("mcp tools (" + names.length + "):");
  for (const n of names) console.log(" -", n);

  const call = await client.callTool({ name: "helpdesk_health", arguments: {} });
  console.log("mcp helpdesk_health:", JSON.stringify(call.content?.[0] ?? call).slice(0, 400));

  await client.close();
  if (names.length < 10) process.exitCode = 1;
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
