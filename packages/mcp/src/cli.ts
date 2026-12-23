#!/usr/bin/env node
import { createInterface } from "node:readline";
import { initSdkNode } from "@anomapay/core";
import { MAX_JSONRPC_LINE_BYTES, handleJsonRpcLine } from "./server.js";

async function main(): Promise<void> {
  await initSdkNode();
  const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on("line", line => {
    const trimmed = line.trim();
    if (!trimmed) return;
    if (Buffer.byteLength(trimmed, "utf8") > MAX_JSONRPC_LINE_BYTES) {
      process.stdout.write(
        `${JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid Request: line too long." } })}\n`,
      );
      return;
    }
    const out = handleJsonRpcLine(trimmed);
    if (out !== null) {
      process.stdout.write(`${out}\n`);
    }
  });
}

main().catch(err => {
  process.stderr.write(`shhongbao-mcp startup failed: ${err instanceof Error ? err.message : String(err)}\n`);
  process.exit(1);
});
