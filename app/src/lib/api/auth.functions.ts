import { createServerFn } from "@tanstack/react-start";
import { getCookie, setCookie, deleteCookie } from "@tanstack/react-start/server";
import { neon } from "@neondatabase/serverless";
import process from "node:process";
import { z } from "zod";

const COOKIE = "__Host-socialpilot-session";
const SESSION_SECONDS = 60 * 60 * 24 * 7;
const credentials = z.object({
  email: z.string().trim().email().max(254),
  password: z.string().min(10).max(128),
  name: z.string().trim().min(1).max(80).optional(),
});
const hex = (bytes: Uint8Array) =>
  Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");

async function digest(value: string) {
  return hex(
    new Uint8Array(
      await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value)),
    ),
  );
}

async function passwordHash(password: string, salt: string) {
  const material = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveBits"],
  );
  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt: new TextEncoder().encode(salt),
      iterations: 210000,
      hash: "SHA-256",
    },
    material,
    256,
  );
  return hex(new Uint8Array(bits));
}

let client: ReturnType<typeof neon> | undefined;
let schemaReady: Promise<ReturnType<typeof neon>> | undefined;

function database() {
  if (!client) {
    const connectionString = process.env.DATABASE_URL;
    if (!connectionString) {
      throw new Error(
        "Database is not configured. Add DATABASE_URL to the Vercel project.",
      );
    }
    client = neon(connectionString);
  }
  return client;
}

function ensureSchema() {
  if (!schemaReady) {
    const db = database();
    schemaReady = (async () => {
      await db`CREATE TABLE IF NOT EXISTS sp_users (
        id TEXT PRIMARY KEY,
        email TEXT NOT NULL UNIQUE,
        name TEXT NOT NULL,
        password_hash TEXT NOT NULL,
        password_salt TEXT NOT NULL,
        created_at BIGINT NOT NULL
      )`;
      await db`CREATE TABLE IF NOT EXISTS sp_sessions (
        token_hash TEXT PRIMARY KEY,
        user_id TEXT NOT NULL REFERENCES sp_users(id) ON DELETE CASCADE,
        expires_at BIGINT NOT NULL
      )`;
      await db`CREATE INDEX IF NOT EXISTS sp_sessions_user_id_idx ON sp_sessions(user_id)`;
      await db`CREATE INDEX IF NOT EXISTS sp_sessions_expires_at_idx ON sp_sessions(expires_at)`;
      await db`CREATE TABLE IF NOT EXISTS sp_owner_guard (
        id SMALLINT PRIMARY KEY CHECK (id = 1)
      )`;
      return db;
    })().catch((error) => {
      schemaReady = undefined;
      throw error;
    });
  }
  return schemaReady;
}

async function issueSession(
  db: Awaited<ReturnType<typeof ensureSchema>>,
  userId: string,
) {
  const raw = new Uint8Array(32);
  crypto.getRandomValues(raw);
  const token = hex(raw);
  const tokenHash = await digest(token);
  const expires = Math.floor(Date.now() / 1000) + SESSION_SECONDS;

  await db`INSERT INTO sp_sessions (token_hash, user_id, expires_at)
    VALUES (${tokenHash}, ${userId}, ${expires})`;
  setCookie(COOKIE, token, {
    httpOnly: true,
    secure: true,
    sameSite: "lax",
    path: "/",
    maxAge: SESSION_SECONDS,
  });
}

export const getCurrentUser = createServerFn({ method: "GET" }).handler(
  async () => {
    const db = await ensureSchema();
    const token = getCookie(COOKIE);
    if (!token) return null;

    const [row] = await db`SELECT u.id, u.email, u.name
      FROM sp_sessions s
      JOIN sp_users u ON u.id = s.user_id
      WHERE s.token_hash = ${await digest(token)}
        AND s.expires_at > ${Math.floor(Date.now() / 1000)}
      LIMIT 1`;
    return row ? { id: row.id, email: row.email, name: row.name } : null;
  },
);

export const createOwnerAccount = createServerFn({ method: "POST" })
  .validator(credentials)
  .handler(async ({ data }) => {
    const db = await ensureSchema();
    if (!data.name) throw new Error("Please enter your name.");

    const id = crypto.randomUUID();
    const saltBytes = new Uint8Array(16);
    crypto.getRandomValues(saltBytes);
    const salt = hex(saltBytes);
    const hash = await passwordHash(data.password, salt);
    const email = data.email.toLowerCase();

    const [user] = await db`WITH claim AS (
      INSERT INTO sp_owner_guard (id) VALUES (1)
      ON CONFLICT DO NOTHING
      RETURNING id
    )
    INSERT INTO sp_users (id, email, name, password_hash, password_salt, created_at)
    SELECT ${id}, ${email}, ${data.name}, ${hash}, ${salt}, ${Math.floor(Date.now() / 1000)}
    FROM claim
    RETURNING id, email, name`;

    if (!user) {
      throw new Error("An owner account already exists. Please sign in.");
    }

    await issueSession(db, id);
    return { id: user.id, email: user.email, name: user.name };
  });

export const signIn = createServerFn({ method: "POST" })
  .validator(
    z.object({
      email: z.string().trim().email().max(254),
      password: z.string().min(1).max(128),
    }),
  )
  .handler(async ({ data }) => {
    const db = await ensureSchema();
    const [row] = await db`SELECT id, email, name, password_hash, password_salt
      FROM sp_users
      WHERE email = ${data.email.toLowerCase()}
      LIMIT 1`;

    if (!row || (await passwordHash(data.password, row.password_salt)) !== row.password_hash) {
      throw new Error("Email or password is incorrect.");
    }

    await issueSession(db, row.id);
    return { id: row.id, email: row.email, name: row.name };
  });

export const signOut = createServerFn({ method: "POST" }).handler(async () => {
  const token = getCookie(COOKIE);
  if (token) {
    const db = await ensureSchema();
    await db`DELETE FROM sp_sessions WHERE token_hash = ${await digest(token)}`;
  }
  deleteCookie(COOKIE, {
    httpOnly: true,
    secure: true,
    sameSite: "lax",
    path: "/",
  });
  return { ok: true };
});
