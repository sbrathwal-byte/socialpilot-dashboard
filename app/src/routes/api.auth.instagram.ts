import { createFileRoute } from "@tanstack/react-router";
import process from "node:process";
import { redirect, sessionUser } from "../lib/api/social-oauth";
export const Route = createFileRoute("/api/auth/instagram")({ server: { handlers: { GET: async ({ request }) => {
  const origin = new URL(request.url).origin;
  if (!await sessionUser(request)) return redirect(origin + "/?auth=required");
  const clientId = process.env.META_APP_ID;
  const configId = process.env.META_LOGIN_CONFIG_ID;
  const callback = process.env.META_REDIRECT_URI || origin + "/api/auth/instagram/callback";
  if (!clientId || !configId) return new Response("Instagram OAuth credentials are not configured.", { status: 503 });
  const state = crypto.randomUUID() + crypto.randomUUID();
  const auth = new URL("https://www.facebook.com/v27.0/dialog/oauth");
  auth.search = new URLSearchParams({ client_id: clientId, redirect_uri: callback, config_id: configId, response_type: "code", override_default_response_type: "true", state }).toString();
  return redirect(auth.toString(), "sp_oauth_instagram=" + state + "; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=600");
} } } });
