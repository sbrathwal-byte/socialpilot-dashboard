import { createServerFn } from "@tanstack/react-start";
import { getCookie, setCookie, deleteCookie } from "@tanstack/react-start/server";
import { z } from "zod";
import { bindings } from "../bindings.server";

const COOKIE = "__Host-socialpilot-session";
const SESSION_SECONDS = 60 * 60 * 24 * 7;
const credentials = z.object({ email: z.string().trim().email().max(254), password: z.string().min(10).max(128), name: z.string().trim().min(1).max(80).optional() });
const hex = (bytes: Uint8Array) => Array.from(bytes, b => b.toString(16).padStart(2, "0")).join("");
async function digest(value: string) { return hex(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value)))); }
async function passwordHash(password: string, salt: string) {
  const material = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt: new TextEncoder().encode(salt), iterations: 210000, hash: "SHA-256" }, material, 256);
  return hex(new Uint8Array(bits));
}
function database() { const DB = bindings().DB; if (!DB) throw new Error("Login database is not enabled. Please redeploy the app."); return DB; }
async function issueSession(userId: string) {
  const raw = new Uint8Array(32); crypto.getRandomValues(raw); const token = hex(raw); const tokenHash = await digest(token);
  const expires = Math.floor(Date.now() / 1000) + SESSION_SECONDS;
  await database().prepare("INSERT INTO sp_sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)").bind(tokenHash, userId, expires).run();
  setCookie(COOKIE, token, { httpOnly: true, secure: true, sameSite: "lax", path: "/", maxAge: SESSION_SECONDS });
}
export const getCurrentUser = createServerFn({ method: "GET" }).handler(async () => {
  const token = getCookie(COOKIE); if (!token) return null;
  const row = await database().prepare("SELECT u.id, u.email, u.name FROM sp_sessions s JOIN sp_users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>? LIMIT 1").bind(await digest(token), Math.floor(Date.now()/1000)).first<{id:string;email:string;name:string}>();
  return row ? { id: row.id, email: row.email, name: row.name } : null;
});
export const createOwnerAccount = createServerFn({ method: "POST" }).inputValidator(credentials).handler(async ({data}) => {
  const DB = database(); const count = await DB.prepare("SELECT COUNT(*) AS n FROM sp_users").first<{n:number}>();
  if ((count?.n ?? 0) > 0) throw new Error("An owner account already exists. Please sign in.");
  if (!data.name) throw new Error("Please enter your name.");
  const id = crypto.randomUUID(); const saltBytes = new Uint8Array(16); crypto.getRandomValues(saltBytes); const salt=hex(saltBytes);
  const hash=await passwordHash(data.password,salt); const email=data.email.toLowerCase();
  await DB.prepare("INSERT INTO sp_users (id,email,name,password_hash,password_salt,created_at) VALUES (?,?,?,?,?,?)").bind(id,email,data.name,hash,salt,Math.floor(Date.now()/1000)).run();
  await issueSession(id); return {id,email,name:data.name};
});
export const signIn = createServerFn({ method: "POST" }).inputValidator(z.object({email:z.string().trim().email().max(254),password:z.string().min(1).max(128)})).handler(async ({data}) => {
  const row=await database().prepare("SELECT id,email,name,password_hash,password_salt FROM sp_users WHERE email=? LIMIT 1").bind(data.email.toLowerCase()).first<{id:string;email:string;name:string;password_hash:string;password_salt:string}>();
  if(!row || await passwordHash(data.password,row.password_salt)!==row.password_hash) throw new Error("Email or password is incorrect.");
  await issueSession(row.id); return {id:row.id,email:row.email,name:row.name};
});
export const signOut = createServerFn({ method: "POST" }).handler(async () => {
  const token=getCookie(COOKIE); if(token) await database().prepare("DELETE FROM sp_sessions WHERE token_hash=?").bind(await digest(token)).run();
  deleteCookie(COOKIE,{httpOnly:true,secure:true,sameSite:"lax",path:"/"}); return {ok:true};
});
