#!/usr/bin/env node
/**
 * Solidity Contract Audit MCP Server
 *
 * Static security analysis of Solidity smart contract source code.
 * Checks for reentrancy, access control, tx.origin, unchecked returns,
 * timestamp dependence, delegatecall, integer safety, gas optimizations,
 * and missing events. No API key needed — runs entirely offline.
 */

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";

import { auditContract } from "./tools/contract-audit.js";

const server = new McpServer({
  name: "solidity-contract-audit",
  version: "1.0.0",
});

server.tool(
  "solidity_contract_audit",
  "Static security analysis of Solidity smart contract source code. Checks for reentrancy, access control, tx.origin, unchecked returns, timestamp dependence, delegatecall, integer safety, gas optimizations, and missing events. No API key needed -- runs entirely offline.",
  {
    source_code: z.string().describe("Solidity smart contract source code"),
  },
  async ({ source_code }) => {
    try {
      const result = auditContract(source_code);
      return { content: [{ type: "text", text: result }] };
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      return { content: [{ type: "text", text: `Error auditing contract: ${message}` }], isError: true };
    }
  }
);

async function main() {
  const transport = new StdioServerTransport();
  await server.connect(transport);
  console.error("Solidity Contract Audit MCP server running on stdio");
}

main().catch((err) => {
  console.error("Fatal error:", err);
  process.exit(1);
});
