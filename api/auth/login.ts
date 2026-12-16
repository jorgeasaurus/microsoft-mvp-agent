import {
  createDepsFromEnv,
  handleAuthLoginGet,
  handleAuthLoginRequest,
  handleConfigError,
} from "../../src/vercel/handlers.js";

export async function GET(): Promise<Response> {
  return handleAuthLoginGet();
}

export async function POST(request: Request): Promise<Response> {
  try {
    return await handleAuthLoginRequest(request, createDepsFromEnv());
  } catch (err) {
    return handleConfigError(err);
  }
}
