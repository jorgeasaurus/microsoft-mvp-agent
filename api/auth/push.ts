import {
  createDepsFromEnv,
  handleAuthPushRequest,
  handleConfigError,
} from "../../src/vercel/handlers.js";

export async function POST(request: Request): Promise<Response> {
  try {
    return await handleAuthPushRequest(request, createDepsFromEnv());
  } catch (err) {
    return handleConfigError(err);
  }
}
