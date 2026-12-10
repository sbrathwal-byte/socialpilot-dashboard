import { neon } from "@neondatabase/serverless";
import process from "node:process";
const SESSION_COOKIE = "__Host-socialpilot-session";
const encoder = new TextEncoder();
const hex = (bytes: Uint8Array) => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
export async function sessionUser(request: Request) {
  const token = request.headers.get("cookie")?.match(new RegExp("(^|;\\s*)" + SESSION_COOKIE + "=([^;]+)"))?.[2];
  const url = process.env.DATABASE_URL;
  if (!token || !url) return null;
  const db = neon(url);
  const hash = hex(new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(decodeURIComponent(token)))));
  const [row] = await db`SELECT u.id FROM sp_sessions s JOIN sp_users u ON u.id=s.user_id WHERE s.token_hash=${hash} AND s.expires_at>${Math.floor(Date.now()/1000)} LIMIT 1`;
  return row?.id as string | undefined;
}
export async function encryptToken(token: string) {
  const encoded = process.env.SOCIAL_TOKEN_ENCRYPTION_KEY;
  if (!encoded) throw new Error("Social account encryption is not configured.");
  const key = await crypto.subtle.importKey("raw", Uint8Array.from(atob(encoded), c => c.charCodeAt(0)), "AES-GCM", false, ["encrypt"]);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encrypted = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, encoder.encode(token));
  return btoa(String.fromCharCode(...iv)) + "." + btoa(String.fromCharCode(...new Uint8Array(encrypted)));
}
export function cookie(request: Request, name: string) {
  const raw = request.headers.get("cookie")?.match(new RegExp("(^|;\\s*)" + name + "=([^;]+)"))?.[2];
  return raw ? decodeURIComponent(raw) : "";
}
export function redirect(url: string, cookieHeader?: string) {
  const headers = new Headers({ Location: url });
  if (cookieHeader) headers.set("Set-Cookie", cookieHeader);
  return new Response(null, { status: 302, headers });
}
export function clearState(provider: string) {
  return "sp_oauth_" + provider + "=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0";
}
