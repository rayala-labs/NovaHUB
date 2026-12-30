import assert from "node:assert/strict";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

const server = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "src", "index.js");

test("the server starts, lists its tools and survives an unreachable Hub", async () => {
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [server],
    env: { ...process.env, HELPDESK_API_BASE: "http://127.0.0.1:9" },
  });
  const client = new Client({ name: "nova-hub-test", version: "1.0.0" });
  await client.connect(transport);
  try {
    const { tools } = await client.listTools();
    assert.ok(tools.length >= 10, `only ${tools.length} tools`);
    assert.ok(tools.every((t) => t.name && t.description && t.inputSchema));
    const answer = await client.callTool({ name: "helpdesk_health", arguments: {} });
    assert.ok(answer.content?.length);
  } finally {
    await client.close();
  }
});
