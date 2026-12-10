import { createFileRoute } from "@tanstack/react-router";
import process from "node:process";
import { redirect, sessionUser } from "../lib/api/social-oauth";
export const Route = createFileRoute("/api/auth/youtube")({ server: { handlers: { GET: async ({ request }) => {
  const origin = new URL(request.url).origin;
  if (!await sessionUser(request)) return redirect(origin + "/?auth=required");
  const clientId = process.env.YOUTUBE_CLIENT_ID;
  const callback = process.env.YOUTUBE_REDIRECT_URI || origin + "/api/auth/youtube/callback";
  if (!clientId) return new Response("YouTube OAuth credentials are not configured.", { status: 503 });
  const state = crypto.randomUUID() + crypto.randomUUID();
  const auth = new URL("https://accounts.google.com/o/oauth2/v2/auth");
  auth.search = new URLSearchParams({ client_id: clientId, redirect_uri: callback, response_type: "code", scope: "https://www.googleapis.com/auth/youtube.upload https://www.googleapis.com/auth/youtube.readonly", access_type: "offline", prompt: "consent", state }).toString();
  return redirect(auth.toString(), "sp_oauth_youtube=" + state + "; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=600");
} } } });
