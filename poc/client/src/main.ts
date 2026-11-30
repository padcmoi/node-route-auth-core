import { createHttpSignedFetchClient } from "@naskot/node-hmac-auth-core";

function required(name: string) {
  const value = process.env[name];
  if (!value) {
    throw new Error(`${name} is not set`);
  }
  return value;
}

const TARGET_BASE_URL = required("TARGET_BASE_URL");
const TARGET_INTERNAL_URL = required("TARGET_INTERNAL_URL");
const HMAC_SECRET_TOKEN = required("HMAC_SECRET_TOKEN");
const KEY_SAME = required("POC_KEY_SAME");
const SVC_APP_SECRET = required("SVC_APP_SECRET");

// The prefix of KEY_SAME is known to the target, a secret made up on it is not.
const SAME_PREFIX = KEY_SAME.slice(0, KEY_SAME.lastIndexOf("."));

type JsonBody = Record<string, unknown>;

/** Who calls, and through which door. */
interface Caller {
  name: string;
  send: (method: string, path: string, body?: JsonBody) => Promise<Response>;
}

function keyCaller(name: string, key: string) {
  return {
    name,
    send: (method: string, path: string, body?: JsonBody) => {
      const headers: Record<string, string> = { "x-api-key": key };
      if (body !== undefined) {
        headers["content-type"] = "application/json";
      }
      return fetch(`${TARGET_BASE_URL}${path}`, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
    },
  } satisfies Caller;
}

function signedCaller(name: string, clientId: string, secret: string, fetchImpl?: typeof fetch) {
  const signedFetch = createHttpSignedFetchClient({ clientId, secret, hashToken: HMAC_SECRET_TOKEN, fetchImpl });
  return {
    name,
    send: (method: string, path: string, body?: JsonBody) => signedFetch(`${TARGET_BASE_URL}${path}`, { method, body }),
  } satisfies Caller;
}

const nothing = {
  name: "nothing",
  send: (method: string, path: string) => fetch(`${TARGET_BASE_URL}${path}`, { method }),
} satisfies Caller;

// No key and no signature: the internal listener is the only credential.
const internalPort = {
  name: "internal port",
  send: (method: string, path: string) => fetch(`${TARGET_INTERNAL_URL}${path}`, { method }),
} satisfies Caller;

const keySame = keyCaller("KEY_SAME", KEY_SAME);
const keyLess = keyCaller("KEY_LESS", required("POC_KEY_LESS"));
const keyMore = keyCaller("KEY_MORE", required("POC_KEY_MORE"));
const keyOrphan = keyCaller("KEY_ORPHAN", required("POC_KEY_ORPHAN"));
const wrongSecret = keyCaller(`wrong secret on ${SAME_PREFIX}`, `${SAME_PREFIX}.not-the-secret`);

const svcApp = signedCaller("svc_app signed", "svc_app", SVC_APP_SECRET);
const otherApp = signedCaller("other_app signed", "other_app", required("OTHER_APP_SECRET"));
// Signs one body and sends another, as a man in the middle would.
const tamperingSvcApp = signedCaller(
  "svc_app signed, tampered body",
  "svc_app",
  SVC_APP_SECRET,
  (input: string | URL | Request, init?: RequestInit) => fetch(input, { ...init, body: JSON.stringify({ name: "everything" }) })
);

/** What the body must hold besides the status, printed as `says`. */
interface BodyCheck {
  says: string;
  holds: (body: unknown) => boolean;
}

interface Step {
  label: string;
  /** "200", or "<status> <code>" for a refusal. */
  expected: string;
  call: () => Promise<Response>;
  bodyCheck?: BodyCheck;
}

function step(
  caller: Caller,
  method: string,
  path: string,
  expected: string,
  extra: { body?: JsonBody; note?: string; bodyCheck?: BodyCheck } = {}
) {
  const note = extra.note === undefined ? "" : `, ${extra.note}`;
  return {
    label: `${caller.name} -> ${method} ${path}${note}`,
    expected,
    call: () => caller.send(method, path, extra.body),
    bodyCheck: extra.bodyCheck,
  } satisfies Step;
}

function fieldOf(body: unknown, name: string) {
  if (typeof body !== "object" || body === null) {
    return undefined;
  }
  const value: unknown = Reflect.get(body, name);
  return value;
}

const DATABASE = { name: "orders" };
// The right svc_app takes from alice, then gives back.
const ALICE_SERVERS = { account: "alice", right: "servers:::view-servers" };
const aliceServers = `${ALICE_SERVERS.account} ${ALICE_SERVERS.right}`;

const sections = [
  {
    letter: "A",
    title: "A route protected by an API key and by HMAC",
    steps: [
      step(nothing, "GET", "/protected", "401 API_KEY_MISSING"),
      step(keySame, "GET", "/protected", "200"),
      step(svcApp, "GET", "/protected", "200"),
    ],
  },
  {
    letter: "B",
    title: "A permission the key was not given: the key is refused, HMAC passes",
    steps: [
      step(keyLess, "POST", "/databases", "403 ACCOUNT_RIGHT_MISSING", { body: DATABASE }),
      step(svcApp, "POST", "/databases", "200", { body: DATABASE }),
    ],
  },
  {
    letter: "C",
    title: "A permission the key was given: the key passes, HMAC too",
    steps: [
      step(keySame, "POST", "/databases", "200", { body: DATABASE }),
      step(svcApp, "POST", "/databases", "200", { body: DATABASE }),
    ],
  },
  {
    letter: "D",
    title: "Every key belongs to an account; HMAC belongs to none and is root",
    steps: [
      step(keySame, "GET", "/me", "200", {
        bodyCheck: {
          says: 'via === "api-key" and accountId === "alice"',
          holds: (body) => fieldOf(body, "via") === "api-key" && fieldOf(body, "accountId") === "alice",
        },
      }),
      step(keyOrphan, "GET", "/protected", "403 API_KEY_WITHOUT_ACCOUNT"),
      step(svcApp, "GET", "/me", "200", {
        bodyCheck: {
          says: 'via === "hmac", fullAccess === true and no accountId',
          holds: (body) =>
            fieldOf(body, "via") === "hmac" && fieldOf(body, "fullAccess") === true && fieldOf(body, "accountId") === undefined,
        },
      }),
      step(svcApp, "POST", "/system/shutdown", "200"),
      step(keySame, "POST", "/system/shutdown", "403 ACCOUNT_RIGHT_MISSING"),
    ],
  },
  {
    letter: "E",
    title: "A key holds its account's rights or fewer, never more",
    steps: [
      step(keyMore, "GET", "/servers", "200"),
      step(keyMore, "POST", "/databases", "403 ACCOUNT_RIGHT_MISSING", { body: DATABASE }),
      step(keySame, "POST", "/databases", "200", { body: DATABASE }),
      step(keyLess, "GET", "/servers", "200"),
      step(keyLess, "POST", "/databases", "403 ACCOUNT_RIGHT_MISSING", { body: DATABASE }),
      step(keySame, "POST", "/poc/accounts/revoke", "403 ACCOUNT_RIGHT_MISSING", { body: ALICE_SERVERS, note: aliceServers }),
      step(svcApp, "POST", "/poc/accounts/revoke", "200", { body: ALICE_SERVERS, note: aliceServers }),
      step(keySame, "GET", "/servers", "403 ACCOUNT_RIGHT_MISSING", { note: "alice no longer holds it" }),
      step(svcApp, "POST", "/poc/accounts/grant", "200", { body: ALICE_SERVERS, note: aliceServers }),
      step(keySame, "GET", "/servers", "200", { note: "alice holds it again" }),
    ],
  },
  {
    letter: "F",
    title: "Signed calls and keys that do not verify",
    steps: [
      step(otherApp, "POST", "/databases", "403 SIGNED_CLIENT_NOT_ALLOWED", { body: DATABASE }),
      step(tamperingSvcApp, "POST", "/databases", "401 SIGNATURE_INVALID", { body: DATABASE }),
      step(wrongSecret, "GET", "/protected", "401 API_KEY_INVALID"),
    ],
  },
  {
    letter: "G",
    title: "The internal door",
    steps: [step(keySame, "GET", "/internal/ping", "403 INTERNAL_ONLY"), step(internalPort, "GET", "/internal/ping", "200")],
  },
  {
    letter: "H",
    title: "A rule on the controller and another on the handler",
    steps: [step(svcApp, "GET", "/reports/export", "200"), step(keySame, "GET", "/reports/export", "200")],
  },
];

function jsonOf(text: string) {
  try {
    const body: unknown = JSON.parse(text);
    return body;
  } catch {
    // Not JSON: no code and no field to read.
    return undefined;
  }
}

// A step passes when its status, the code of a refusal and its body check all match.
async function play(entry: Step) {
  const response = await entry.call();
  const text = await response.text();
  const body = jsonOf(text);
  const code = response.status >= 400 ? fieldOf(body, "code") : undefined;
  const actual = typeof code === "string" ? `${response.status} ${code}` : String(response.status);
  const bodyHolds = entry.bodyCheck?.holds(body) ?? true;
  const pass = actual === entry.expected && bodyHolds;
  console.info(`[client] ${pass ? "PASS" : "FAIL"} ${entry.label}: expected ${entry.expected}, actual ${actual}`);
  if (entry.bodyCheck) {
    console.info(`[client]      body check ${entry.bodyCheck.says}: ${bodyHolds ? "met" : "not met"}, body ${text}`);
  } else if (!pass) {
    console.info(`[client]      body ${text}`);
  }
  return pass;
}

async function run() {
  let passed = 0;
  let total = 0;
  for (const section of sections) {
    console.info(`[client] == ${section.letter}. ${section.title}`);
    for (const entry of section.steps) {
      total += 1;
      if (await play(entry)) {
        passed += 1;
      }
    }
  }
  console.info(`[client] done: ${passed}/${total} as expected`);
  process.exit(passed === total ? 0 : 1);
}

run().catch((error: unknown) => {
  console.error("[client] FATAL", error);
  process.exit(1);
});
