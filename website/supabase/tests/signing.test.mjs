// The licence server signs nothing without a secret of its own.
//
//   node --test website/supabase/tests/signing.test.mjs   (Node 22.18 or later, no packages)
//
// Runs the real functions against a pretend database and environment.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { registerHooks } from "node:module";

const SECRET = "a-secret-only-this-test-knows-0123456789";
const OLD_PUBLIC_FALLBACK = "dev-unsigned-secret-change-me";

// supabase-js comes from a URL in Deno. Here it is a client for `db` below.
registerHooks({
  resolve: (what, context, next) =>
    what.startsWith("https://esm.sh/")
      ? { url: "data:text/javascript,export const createClient = () => globalThis.db;", shortCircuit: true }
      : next(what, context),
});

const env = new Map([["SUPABASE_URL", "http://db"], ["SUPABASE_SERVICE_ROLE_KEY", "k"]]);
let handler;
globalThis.Deno = { env: { get: (name) => env.get(name) }, serve: (h) => (handler = h) };

let licence, writes;
globalThis.db = {
  from: (table) => ({
    select: () => ({ eq: () => ({ maybeSingle: async () => ({ data: licence, error: null }) }) }),
    insert: async (row) => (writes.push([table, row]), { error: null }),
    update: (row) => ({ eq: async () => (writes.push([table, row]), { error: null }) }),
  }),
};

async function load(name) {
  await import(`../functions/${name}/index.ts`);
  return handler;
}

async function ask(fn, secret) {
  if (secret === undefined) env.delete("LICENSE_SIGNING_SECRET");
  else env.set("LICENSE_SIGNING_SECRET", secret);
  writes = [];
  const reply = await fn(new Request("http://x", {
    method: "POST",
    body: JSON.stringify({ license_key: "UFW-TEST", machine_id: "m1" }),
  }));
  return { status: reply.status, body: await reply.json() };
}

for (const name of ["activate", "validate"]) {
  const fn = await load(name);
  const fresh = () => {
    licence = {
      id: 1, plan: "pro", status: "active", expires_at: "2099-01-01T00:00:00Z",
      machine_id: name === "validate" ? "m1" : null,
    };
  };

  test(`${name} refuses to run without a signing secret`, async () => {
    for (const secret of [undefined, "", "   ", OLD_PUBLIC_FALLBACK]) {
      fresh();
      const { status, body } = await ask(fn, secret);
      assert.equal(status, 503, `secret: ${JSON.stringify(secret)}`);
      assert.deepEqual(body, { error: "signing_not_configured" });
      // Above all, the key is not tied to a machine that got no licence for it.
      assert.deepEqual(writes, []);
    }
  });

  test(`${name} signs with the secret it was given`, async () => {
    fresh();
    const { status, body } = await ask(fn, SECRET);
    assert.equal(status, 200);
    const [payload, signature] = body.token.split(".");
    const signed = (key) => createHmac("sha256", key).update(payload).digest("base64url");
    assert.equal(signature, signed(SECRET));
    assert.notEqual(signature, signed(OLD_PUBLIC_FALLBACK));
  });
}
