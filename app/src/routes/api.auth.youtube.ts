import { createFileRoute } from "@tanstack/react-router";
import process from "node:process";
import { neon } from "@neondatabase/serverless";
import { clearState, cookie, encryptToken, redirect, sessionUser } from "../../../lib/api/social-oauth";
export const Route = createFileRoute("/api/auth/youtube")({ server: { handlers: { GET: async ({ request }) => {
  const url = new URL(request.url), origin = url.origin, stateName = "sp_oauth_youtube";
  const userId = await sessionUser(request);
  if (!userId) return redirect(origin + "/?auth=required");
  const clientId = process.env.YOUTUBE_CLIENT_ID, clientSecret = process.env.YOUTUBE_CLIENT_SECRET;
  const callback = process.env.YOUTUBE_REDIRECT_URI || origin + "/api/auth/youtube";
  if (!clientId || !clientSecret) return new Response("YouTube OAuth credentials are not configured.", { status: 503 });
  if (!url.searchParams.has("code")) {
    const state = crypto.randomUUID() + crypto.randomUUID();
    const auth = new URL("https://accounts.google.com/o/oauth2/v2/auth");
    auth.search = new URLSearchParams({ client_id: clientId, redirect_uri: callback, response_type: "code", scope: "https://www.googleapis.com/auth/youtube.upload https://www.googleapis.com/auth/youtube.readonly", access_type: "offline", prompt: "consent", state }).toString();
    return redirect(auth.toString(), stateName + "=" + state + "; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=600");
  }
  const state = url.searchParams.get("state") || "";
  if (!state || state !== cookie(request, stateName)) return redirect(origin + "/?connection_error=state", clearState("youtube"));
  if (url.searchParams.get("error")) return redirect(origin + "/?connection_error=denied", clearState("youtube"));
  const tokenResponse = await fetch("https://oauth2.googleapis.com/token", { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ code: url.searchParams.get("code")!, client_id: clientId, client_secret: clientSecret, redirect_uri: callback, grant_type: "authorization_code" }) });
  if (!tokenResponse.ok) return redirect(origin + "/?connection_error=token", clearState("youtube"));
  const tokens = await tokenResponse.json() as { access_token: string; refresh_token?: string; expires_in?: number; scope?: string };
  const infoResponse = await fetch("https://www.googleapis.com/youtube/v3/channels?part=snippet&mine=true", { headers: { Authorization: "Bearer " + tokens.access_token } });
  const info = await infoResponse.json() as { items?: Array<{ id: string; snippet?: { title?: string } }> };
  const channel = info.items?.[0];
  if (!channel) return redirect(origin + "/?connection_error=no_channel", clearState("youtube"));
  const db = neon(process.env.DATABASE_URL!);
  await db`CREATE TABLE IF NOT EXISTS sp_social_connections (user_id TEXT NOT NULL REFERENCES sp_users(id) ON DELETE CASCADE, provider TEXT NOT NULL, account_id TEXT NOT NULL, account_name TEXT NOT NULL, access_token TEXT NOT NULL, refresh_token TEXT, expires_at BIGINT, scopes TEXT NOT NULL DEFAULT '', updated_at BIGINT NOT NULL, PRIMARY KEY(user_id, provider))`;
  await db`INSERT INTO sp_social_connections (user_id,provider,account_id,account_name,access_token,refresh_token,expires_at,scopes,updated_at) VALUES (${userId},'youtube',${channel.id},${channel.snippet?.title || "YouTube channel"},${await encryptToken(tokens.access_token)},${tokens.refresh_token ? await encryptToken(tokens.refresh_token) : null},${tokens.expires_in ? Math.floor(Date.now()/1000)+tokens.expires_in : null},${tokens.scope || ""},${Math.floor(Date.now()/1000)}) ON CONFLICT (user_id,provider) DO UPDATE SET account_id=EXCLUDED.account_id,account_name=EXCLUDED.account_name,access_token=EXCLUDED.access_token,refresh_token=COALESCE(EXCLUDED.refresh_token,sp_social_connections.refresh_token),expires_at=EXCLUDED.expires_at,scopes=EXCLUDED.scopes,updated_at=EXCLUDED.updated_at`;
  return redirect(origin + "/?connection=YouTube", clearState("youtube"));
} } } });
