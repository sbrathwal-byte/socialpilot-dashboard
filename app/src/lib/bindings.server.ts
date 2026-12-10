// Optional platform bindings. Cloudflare Workers expose bindings as an
// imported `env`, while other runtimes (including Vercel Node.js) do not.
// Keep module loading portable so pages can render on Vercel even when no
// Cloudflare database is configured.
import type {
  D1Database,
  DurableObjectNamespace,
  KVNamespace,
  R2Bucket,
} from "@cloudflare/workers-types";

type AppEnv = {
  DB?: D1Database;
  STORAGE?: R2Bucket;
  KV?: KVNamespace;
  CONTAINER?: DurableObjectNamespace;
  HF_ENV?: string;
  APP_SLUG?: string;
};

export function bindings(): AppEnv {
  return ((globalThis as typeof globalThis & { env?: AppEnv }).env ?? {});
}
