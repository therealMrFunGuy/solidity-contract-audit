#!/usr/bin/env node
/**
 * Solidity Contract Audit MCP Server
 *
 * Static security analysis of Solidity smart contract source code.
 * Checks for reentrancy, access control, tx.origin, unchecked returns,
 * timestamp dependence, delegatecall, integer safety, gas optimizations,
 * and missing events. No API key needed — runs entirely offline.
 *
 * Supports both stdio (local) and Streamable HTTP (cloud) transports.
 */

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { z } from "zod";
import { createServer } from "node:http";
import { randomUUID } from "node:crypto";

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
  const port = process.env.PORT;

  if (port) {
    // Cloud mode: Streamable HTTP transport
    const transport = new StreamableHTTPServerTransport({
      sessionIdGenerator: () => randomUUID(),
    });

    await server.connect(transport);

    const httpServer = createServer((req, res) => {
      const url = new URL(req.url ?? "/", `http://${req.headers.host}`);

      if (url.pathname === "/health" || url.pathname === "/") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ status: "ok", server: "solidity-contract-audit" }));
        return;
      }

      if (url.pathname === "/mcp") {
        transport.handleRequest(req, res);
        return;
      }

      res.writeHead(404);
      res.end("Not found");
    });

    httpServer.listen(Number(port), "0.0.0.0", () => {
      console.error(`Solidity Contract Audit MCP server listening on port ${port}`);
    });
  } else {
    // Local mode: stdio transport
    const transport = new StdioServerTransport();
    await server.connect(transport);
    console.error("Solidity Contract Audit MCP server running on stdio");
  }
}

main().catch((err) => {
  console.error("Fatal error:", err);
  process.exit(1);
});
