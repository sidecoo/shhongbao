import { ZeroKeyViolationError, assertZeroKeyInput } from "./guards.js";
import {
  SHHONGBAO_MCP_TOOLS,
  runCheckAnonymityBuckets,
  runPlanPacket,
  runVerifyPayAddress,
  runVerifyReceiptAndRecovery,
} from "./tools.js";

export interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: unknown;
}

export interface JsonRpcSuccess {
  jsonrpc: "2.0";
  id: string | number | null;
  result: unknown;
}

export interface JsonRpcError {
  jsonrpc: "2.0";
  id: string | number | null;
  error: {
    code: number;
    message: string;
    data?: Record<string, unknown>;
  };
}

export type JsonRpcResponse = JsonRpcSuccess | JsonRpcError;

export const MCP_SERVER_INFO = Object.freeze({
  name: "@shhongbao/mcp",
  version: "3.0.0",
  protocolVersion: "2024-11-05",
  zeroKeyBoundary: true,
});

export const MAX_JSONRPC_LINE_BYTES = 65_536;

function okResponse(id: string | number | null, result: unknown): JsonRpcSuccess {
  return { jsonrpc: "2.0", id, result };
}

function errResponse(
  id: string | number | null,
  code: number,
  message: string,
  data?: Record<string, unknown>,
): JsonRpcError {
  return {
    jsonrpc: "2.0",
    id,
    error: data ? { code, message, data } : { code, message },
  };
}

function isValidJsonRpcId(v: unknown): v is string | number | null {
  return v === null || typeof v === "string" || (typeof v === "number" && Number.isFinite(v));
}

/**
 * Pure JSON-RPC 2.0 MCP message handler (stateless, zero-key, zero-network).
 * Strictly compliant with JSON-RPC 2.0:
 * - Notifications (any valid request without `id`) produce `null` (no response).
 * - Invalid `id` types (e.g., object/array/boolean) return `-32600 Invalid Request`.
 * - Unknown tool names are rejected without echoing untrusted input.
 */
export function handleJsonRpcMessage(raw: unknown): JsonRpcResponse | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return errResponse(null, -32600, "Invalid Request: expected a JSON-RPC 2.0 object.");
  }

  const req = raw as Record<string, unknown>;
  const hasId = Object.prototype.hasOwnProperty.call(req, "id");
  if (hasId && !isValidJsonRpcId(req.id)) {
    return errResponse(null, -32600, "Invalid Request: id must be a string, finite number, or null.");
  }
  const id: string | number | null = hasId ? (req.id as string | number | null) : null;

  if (req.jsonrpc !== "2.0" || typeof req.method !== "string" || req.method.length === 0) {
    return errResponse(id, -32600, "Invalid Request: jsonrpc must be '2.0' and method must be a non-empty string.");
  }

  // JSON-RPC 2.0 §4.1: any valid request without `id` is a notification and MUST NOT receive a response.
  if (!hasId) {
    return null;
  }

  switch (req.method) {
    case "initialize":
      return okResponse(id, {
        protocolVersion: MCP_SERVER_INFO.protocolVersion,
        capabilities: { tools: {} },
        serverInfo: {
          name: MCP_SERVER_INFO.name,
          version: MCP_SERVER_INFO.version,
        },
        instructions:
          "Strictly zero-key AnomaPay red-packet planner & offline verifier. Never pass private keys, seeds, mnemonics, or live #v2. bearer links.",
      });

    case "ping":
      return okResponse(id, {});

    case "tools/list":
      return okResponse(id, { tools: SHHONGBAO_MCP_TOOLS });

    case "tools/call": {
      if (!req.params || typeof req.params !== "object" || Array.isArray(req.params)) {
        return errResponse(id, -32602, "Invalid params: expected { name, arguments }.");
      }
      const p = req.params as { name?: unknown; arguments?: unknown };
      if (typeof p.name !== "string" || p.name.length === 0) {
        return errResponse(id, -32602, "Invalid params: tool name must be a non-empty string.");
      }
      const toolArgs = p.arguments === undefined ? {} : p.arguments;
      if (!toolArgs || typeof toolArgs !== "object" || Array.isArray(toolArgs)) {
        return errResponse(id, -32602, "Invalid params: tool arguments must be a JSON object.");
      }

      try {
        assertZeroKeyInput(toolArgs, "arguments");
      } catch (err) {
        if (err instanceof ZeroKeyViolationError) {
          return okResponse(id, {
            isError: true,
            content: [{ type: "text", text: JSON.stringify({ error: err.code, message: err.message }) }],
            structuredContent: { error: err.code, message: err.message, zeroKeyBoundary: true },
          });
        }
        return errResponse(id, -32602, "Invalid tool arguments.");
      }

      const argsObj = toolArgs as Record<string, unknown>;
      try {
        let output: unknown;
        switch (p.name) {
          case "shhongbao_check_anonymity_buckets":
            output = runCheckAnonymityBuckets(argsObj);
            break;
          case "shhongbao_plan_packet":
            output = runPlanPacket(argsObj);
            break;
          case "shhongbao_verify_pay_address":
            output = runVerifyPayAddress(argsObj);
            break;
          case "shhongbao_verify_receipt_and_recovery":
            output = runVerifyReceiptAndRecovery(argsObj);
            break;
          default:
            return errResponse(id, -32601, "Unknown tool.");
        }
        return okResponse(id, {
          isError: false,
          content: [{ type: "text", text: JSON.stringify(output, null, 2) }],
          structuredContent: output,
        });
      } catch (err) {
        if (err instanceof ZeroKeyViolationError) {
          return okResponse(id, {
            isError: true,
            content: [{ type: "text", text: JSON.stringify({ error: err.code, message: err.message }) }],
            structuredContent: { error: err.code, message: err.message, zeroKeyBoundary: true },
          });
        }
        const msg = err instanceof Error ? err.message : "Tool execution failed.";
        return okResponse(id, {
          isError: true,
          content: [{ type: "text", text: JSON.stringify({ error: "TOOL_VALIDATION_ERROR", message: msg }) }],
          structuredContent: { error: "TOOL_VALIDATION_ERROR", message: msg, zeroKeyBoundary: true },
        });
      }
    }

    default:
      return errResponse(id, -32601, "Method not found.");
  }
}

/** Parses a raw JSON-RPC 2.0 text line and returns a serialized response line (or `null` for notifications). */
export function handleJsonRpcLine(line: string): string | null {
  if (Buffer.byteLength(line, "utf8") > MAX_JSONRPC_LINE_BYTES) {
    return JSON.stringify(errResponse(null, -32600, `Invalid Request: line exceeds ${MAX_JSONRPC_LINE_BYTES} bytes.`));
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(line);
  } catch {
    return JSON.stringify(errResponse(null, -32700, "Parse error: invalid JSON."));
  }
  const res = handleJsonRpcMessage(parsed);
  return res === null ? null : JSON.stringify(res);
}
