import { handleMetadataRequest } from "../src/vercel/handlers.js";

export async function GET(request: Request): Promise<Response> {
  return handleMetadataRequest(request);
}
