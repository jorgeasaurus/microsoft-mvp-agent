import {
  createDepsFromEnv,
  handleAuthPushRequest,
  handleConfigError,
} from "../../src/vercel/handlers.js";

async function dispatch(request: Request): Promise<Response> {
  try {
    return await handleAuthPushRequest(request, createDepsFromEnv());
  } catch (err) {
    return handleConfigError(err);
  }
}

export async function POST(request: Request): Promise<Response> {
  return dispatch(request);
}

export async function DELETE(request: Request): Promise<Response> {
  return dispatch(request);
}
