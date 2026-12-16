import {
  createDepsFromEnv,
  handleConfigError,
  handleMcpRequest,
} from "../src/vercel/handlers.js";

function methodNotAllowed(): Response {
  return new Response(
    JSON.stringify(
      {
        error: "METHOD_NOT_ALLOWED",
        message: "Stateless MCP endpoint accepts POST only.",
      },
      null,
      2
    ),
    {
      status: 405,
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store",
        Allow: "POST",
      },
    }
  );
}

export async function POST(request: Request): Promise<Response> {
  try {
    return await handleMcpRequest(request, createDepsFromEnv());
  } catch (err) {
    return handleConfigError(err);
  }
}

export async function GET(): Promise<Response> {
  return methodNotAllowed();
}

export async function DELETE(): Promise<Response> {
  return methodNotAllowed();
}
