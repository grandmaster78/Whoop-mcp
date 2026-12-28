// WHOOP Streamable HTTP MCP Server (Cloudflare Worker)
// Strictly read-only personal WHOOP v2 API bridge with full OAuth 2.1 + PKCE + DCR.
// Secrets (configured in Cloudflare Dashboard, never hardcoded):
//   - WHOOP_CLIENT_ID
//   - WHOOP_CLIENT_SECRET
//   - MCP_BEARER_TOKEN (optional static bearer fallback)
// KV Binding:
//   - WHOOP_KV

const WHOOP_AUTH_URL = "https://api.prod.whoop.com/oauth/oauth2/auth";
const WHOOP_TOKEN_URL = "https://api.prod.whoop.com/oauth/oauth2/token";
const WHOOP_API_BASE = "https://api.prod.whoop.com/developer";
const WHOOP_SCOPES = [
  "offline",
  "read:profile",
  "read:recovery",
  "read:sleep",
  "read:cycles",
  "read:workout",
  "read:body_measurement",
].join(" ");
// WHOOP's refresh grant requires scope=offline only. Sending the full read-scope
// list is rejected as invalid_request. See:
// https://developer.whoop.com/docs/developing/oauth/
const WHOOP_REFRESH_SCOPE = "offline";
const WHOOP_TOKEN_REFRESH_SKEW_MS = 120_000;
const WHOOP_REFRESH_LOCK_KEY = "whoop_refresh_lock";
// Cloudflare KV expirationTtl minimum is 60 seconds.
const WHOOP_REFRESH_LOCK_TTL_SEC = 60;
const WHOOP_REFRESH_RECENT_MS = 30_000;

// Isolate-local coalescing for WHOOP's single-use rotating refresh tokens.
// Concurrent tool calls in the same isolate share one in-flight refresh.
let whoopRefreshInFlight = null;

const SERVER_INFO = {
  name: "whoop-mcp",
  version: "1.0.0",
};

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers":
    "Authorization, Content-Type, Accept, Mcp-Session-Id, MCP-Protocol-Version",
  "Access-Control-Max-Age": "86400",
};

// --- Crypto & Encoding Helpers ---

function base64UrlEncode(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function randomToken(byteLength = 32) {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return base64UrlEncode(bytes);
}

async function sha256Bytes(input) {
  const data = new TextEncoder().encode(input);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return new Uint8Array(digest);
}

async function sha256Hex(input) {
  const bytes = await sha256Bytes(input);
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

async function sha256Base64Url(input) {
  const bytes = await sha256Bytes(input);
  return base64UrlEncode(bytes);
}

function timingSafeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const aBytes = new TextEncoder().encode(a);
  const bBytes = new TextEncoder().encode(b);
  if (aBytes.length !== bBytes.length) return false;
  let diff = 0;
  for (let i = 0; i < aBytes.length; i++) {
    diff |= aBytes[i] ^ bBytes[i];
  }
  return diff === 0;
}

// --- Response Helpers ---

function jsonResponse(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...CORS_HEADERS,
      ...extraHeaders,
    },
  });
}

function htmlResponse(html, status = 200) {
  return new Response(html, {
    status,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "no-referrer",
    },
  });
}

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

// --- WHOOP Token Management ---

async function exchangeWhoopCode(env, origin, code) {
  const body = new URLSearchParams({
    grant_type: "authorization_code",
    code,
    redirect_uri: `${origin}/callback`,
    client_id: env.WHOOP_CLIENT_ID,
    client_secret: env.WHOOP_CLIENT_SECRET,
  });

  const resp = await fetch(WHOOP_TOKEN_URL, {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
      Accept: "application/json",
    },
    body: body.toString(),
  });

  if (!resp.ok) {
    const errText = await resp.text();
    throw new Error(`WHOOP token exchange failed (HTTP ${resp.status}): ${errText.slice(0, 300)}`);
  }

  const data = await resp.json();
  if (!data.access_token) {
    throw new Error("WHOOP token response missing access_token");
  }

  const expiresInSec = Number(data.expires_in) || 3600;
  const record = {
    access_token: data.access_token,
    refresh_token: data.refresh_token || null,
    token_type: data.token_type || "bearer",
    scope: data.scope || WHOOP_SCOPES,
    expires_at: Date.now() + expiresInSec * 1000,
    updated_at: new Date().toISOString(),
  };

  await env.WHOOP_KV.put("whoop_tokens", JSON.stringify(record));
  return record;
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function parseWhoopTokens(raw) {
  if (!raw) return null;
  try {
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

async function readWhoopTokens(env) {
  // Prefer a short cache TTL so a just-rotated token pair is visible quickly.
  return parseWhoopTokens(await env.WHOOP_KV.get("whoop_tokens", { cacheTtl: 30 }));
}

function whoopTokensNeedRefresh(tokens, forceRefresh = false) {
  return (
    forceRefresh ||
    !tokens?.access_token ||
    !tokens.expires_at ||
    Date.now() >= Number(tokens.expires_at) - WHOOP_TOKEN_REFRESH_SKEW_MS
  );
}

function whoopAccessTokenStillValid(tokens) {
  return Boolean(
    tokens?.access_token &&
      tokens.expires_at &&
      Date.now() < Number(tokens.expires_at) - 5_000
  );
}

function whoopTokensWereRotated(previous, latest) {
  if (!latest?.access_token) return false;
  if (
    previous?.refresh_token &&
    latest.refresh_token &&
    latest.refresh_token !== previous.refresh_token
  ) {
    return true;
  }
  if (previous?.access_token && latest.access_token !== previous.access_token) {
    return true;
  }
  if (previous?.updated_at && latest.updated_at && latest.updated_at !== previous.updated_at) {
    return true;
  }
  return false;
}

function whoopTokensRecentlyUpdated(tokens) {
  if (!tokens?.updated_at) return false;
  const updatedAt = Date.parse(tokens.updated_at);
  return Number.isFinite(updatedAt) && Date.now() - updatedAt < WHOOP_REFRESH_RECENT_MS;
}

async function recoverRotatedWhoopTokens(env, previous) {
  // KV is eventually consistent, so poll briefly if another isolate just wrote
  // a rotated token pair after our refresh failed.
  for (const delayMs of [0, 150, 400, 800, 1200]) {
    if (delayMs) await sleep(delayMs);
    const latest = await readWhoopTokens(env);
    if (whoopTokensWereRotated(previous, latest) && whoopAccessTokenStillValid(latest)) {
      return latest;
    }
  }
  return null;
}

async function acquireWhoopRefreshLock(env) {
  const lockId = randomToken(12);
  const current = await env.WHOOP_KV.get(WHOOP_REFRESH_LOCK_KEY, { cacheTtl: 30 });
  if (current) {
    return { acquired: false, lockId: current };
  }
  await env.WHOOP_KV.put(WHOOP_REFRESH_LOCK_KEY, lockId, {
    expirationTtl: WHOOP_REFRESH_LOCK_TTL_SEC,
  });
  const confirmed = await env.WHOOP_KV.get(WHOOP_REFRESH_LOCK_KEY, { cacheTtl: 30 });
  return { acquired: !confirmed || confirmed === lockId, lockId };
}

async function releaseWhoopRefreshLock(env, lockId) {
  try {
    const current = await env.WHOOP_KV.get(WHOOP_REFRESH_LOCK_KEY, { cacheTtl: 30 });
    if (!current || current === lockId) {
      await env.WHOOP_KV.delete(WHOOP_REFRESH_LOCK_KEY);
    }
  } catch {
    // Lock expires via TTL if delete fails.
  }
}

async function refreshWhoopTokens(env, existing) {
  if (!existing?.refresh_token) {
    throw new Error("No WHOOP refresh token stored. Re-authorize via /auth or reconnect the MCP client.");
  }
  if (!env.WHOOP_CLIENT_ID || !env.WHOOP_CLIENT_SECRET) {
    throw new Error("WHOOP_CLIENT_ID / WHOOP_CLIENT_SECRET are not configured in Cloudflare Worker Secrets.");
  }

  const body = new URLSearchParams({
    grant_type: "refresh_token",
    refresh_token: existing.refresh_token,
    client_id: env.WHOOP_CLIENT_ID,
    client_secret: env.WHOOP_CLIENT_SECRET,
    scope: WHOOP_REFRESH_SCOPE,
  });

  const resp = await fetch(WHOOP_TOKEN_URL, {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
      Accept: "application/json",
    },
    body: body.toString(),
  });

  if (!resp.ok) {
    const errText = await resp.text();
    throw new Error(`WHOOP token refresh failed (HTTP ${resp.status}): ${errText.slice(0, 300)}`);
  }

  const data = await resp.json();
  if (!data.access_token) {
    throw new Error("WHOOP refresh response missing access_token");
  }

  const expiresInSec = Number(data.expires_in) || 3600;
  const updated = {
    access_token: data.access_token,
    refresh_token: data.refresh_token || existing.refresh_token,
    token_type: data.token_type || "bearer",
    scope: data.scope || existing.scope || WHOOP_SCOPES,
    expires_at: Date.now() + expiresInSec * 1000,
    updated_at: new Date().toISOString(),
  };

  await env.WHOOP_KV.put("whoop_tokens", JSON.stringify(updated));
  return updated;
}

async function refreshWhoopTokensSerialized(env, forceRefresh) {
  let tokens = await readWhoopTokens(env);
  if (!tokens) {
    throw new Error("WHOOP is not authorized yet. Complete OAuth sign-in via your MCP client or /auth.");
  }

  if (!forceRefresh && !whoopTokensNeedRefresh(tokens, false)) {
    return tokens;
  }

  // A 401 can mean another isolate already rotated tokens. Prefer the KV pair
  // when it is newer than the one that just failed.
  if (forceRefresh && whoopTokensRecentlyUpdated(tokens) && whoopAccessTokenStillValid(tokens)) {
    return tokens;
  }

  const lock = await acquireWhoopRefreshLock(env);
  if (!lock.acquired) {
    const waited = await recoverRotatedWhoopTokens(env, tokens);
    if (waited) return waited;
    tokens = (await readWhoopTokens(env)) || tokens;
    if (!whoopTokensNeedRefresh(tokens, forceRefresh) && whoopAccessTokenStillValid(tokens)) {
      return tokens;
    }
  }

  try {
    const latest = await readWhoopTokens(env);
    if (latest) {
      if (!forceRefresh && !whoopTokensNeedRefresh(latest, false)) {
        return latest;
      }
      if (
        forceRefresh &&
        whoopTokensWereRotated(tokens, latest) &&
        whoopAccessTokenStillValid(latest)
      ) {
        return latest;
      }
      tokens = latest;
    }

    try {
      return await refreshWhoopTokens(env, tokens);
    } catch (err) {
      const recovered = await recoverRotatedWhoopTokens(env, tokens);
      if (recovered) return recovered;
      throw err;
    }
  } finally {
    if (lock.acquired) {
      await releaseWhoopRefreshLock(env, lock.lockId);
    }
  }
}

function followSharedWhoopRefresh(shared) {
  // Waiters must resume in their own request context. Wrapping the isolate-
  // shared promise avoids Workers "I/O on behalf of a different request" errors.
  if (typeof Promise.withResolvers === "function") {
    const { promise, resolve, reject } = Promise.withResolvers();
    shared.then(resolve, reject);
    return promise;
  }
  return new Promise((resolve, reject) => {
    shared.then(resolve, reject);
  });
}

function coalesceWhoopTokenRefresh(env, forceRefresh) {
  if (whoopRefreshInFlight) {
    return followSharedWhoopRefresh(whoopRefreshInFlight);
  }
  const refreshPromise = refreshWhoopTokensSerialized(env, forceRefresh).finally(() => {
    if (whoopRefreshInFlight === refreshPromise) {
      whoopRefreshInFlight = null;
    }
  });
  whoopRefreshInFlight = refreshPromise;
  return refreshPromise;
}

async function getValidWhoopAccessToken(env, forceRefresh = false) {
  const tokens = await readWhoopTokens(env);
  if (!tokens) {
    throw new Error("WHOOP is not authorized yet. Complete OAuth sign-in via your MCP client or /auth.");
  }

  if (!whoopTokensNeedRefresh(tokens, forceRefresh)) {
    return tokens.access_token;
  }

  try {
    const refreshed = await coalesceWhoopTokenRefresh(env, forceRefresh);
    return refreshed.access_token;
  } catch (err) {
    const recovered = await recoverRotatedWhoopTokens(env, tokens);
    if (recovered) return recovered.access_token;
    throw err;
  }
}

async function whoopGet(env, path, params = {}) {
  const url = new URL(`${WHOOP_API_BASE}${path}`);
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && v !== "") {
      url.searchParams.set(k, String(v));
    }
  }

  let accessToken = await getValidWhoopAccessToken(env, false);
  let resp = await fetch(url.toString(), {
    method: "GET",
    headers: {
      Authorization: `Bearer ${accessToken}`,
      Accept: "application/json",
    },
  });

  if (resp.status === 401) {
    accessToken = await getValidWhoopAccessToken(env, true);
    resp = await fetch(url.toString(), {
      method: "GET",
      headers: {
        Authorization: `Bearer ${accessToken}`,
        Accept: "application/json",
      },
    });
  }

  if (!resp.ok) {
    const errText = await resp.text();
    throw new Error(`WHOOP API GET ${path} failed (HTTP ${resp.status}): ${errText.slice(0, 300)}`);
  }

  return resp.json();
}

function sortRecordsNewestFirst(data) {
  if (data && Array.isArray(data.records)) {
    const sorted = [...data.records].sort((a, b) => {
      const ta = Date.parse(a?.created_at || a?.start || a?.updated_at || 0) || 0;
      const tb = Date.parse(b?.created_at || b?.start || b?.updated_at || 0) || 0;
      return tb - ta;
    });
    return { ...data, records: sorted };
  }
  return data;
}

function clampLimit(val, defaultVal, maxVal = 25) {
  if (val === undefined || val === null) return defaultVal;
  const n = Number(val);
  if (!Number.isFinite(n)) return defaultVal;
  return Math.max(1, Math.min(maxVal, Math.floor(n)));
}

function round2(n) {
  return typeof n === "number" && Number.isFinite(n) ? Math.round(n * 100) / 100 : null;
}

function avg(nums) {
  const valid = nums.filter((n) => typeof n === "number" && Number.isFinite(n));
  if (!valid.length) return null;
  return round2(valid.reduce((s, x) => s + x, 0) / valid.length);
}

// --- MCP Tools ---

const MCP_TOOLS = [
  {
    name: "whoop_get_profile",
    description: "Get the authenticated WHOOP user's basic profile (user_id, email, first_name, last_name). Read-only.",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "whoop_get_body_measurement",
    description: "Get the WHOOP user's body measurements (height_meter, weight_kilogram, max_heart_rate). Read-only.",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "whoop_get_recovery",
    description: "Get WHOOP recovery records (recovery score %, HRV RMSSD ms, resting HR, SpO2, skin temp), sorted newest-first by created_at. Read-only.",
    inputSchema: {
      type: "object",
      properties: {
        limit: { type: "integer", minimum: 1, maximum: 25, default: 7, description: "Number of records to return (default 7, max 25)." },
        start: { type: "string", description: "ISO 8601 start timestamp filter (optional)." },
        end: { type: "string", description: "ISO 8601 end timestamp filter (optional)." },
        nextToken: { type: "string", description: "Pagination token from a previous response (optional)." },
      },
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "whoop_get_sleep",
    description: "Get WHOOP sleep records (sleep performance %, efficiency, consistency, stages, respiratory rate), sorted newest-first by created_at. Read-only.",
    inputSchema: {
      type: "object",
      properties: {
        limit: { type: "integer", minimum: 1, maximum: 25, default: 7, description: "Number of records to return (default 7, max 25)." },
        start: { type: "string", description: "ISO 8601 start timestamp filter (optional)." },
        end: { type: "string", description: "ISO 8601 end timestamp filter (optional)." },
        nextToken: { type: "string", description: "Pagination token from a previous response (optional)." },
      },
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "whoop_get_cycles",
    description: "Get WHOOP physiological cycle records (day strain, kilojoules, avg/max HR), sorted newest-first by created_at. Read-only.",
    inputSchema: {
      type: "object",
      properties: {
        limit: { type: "integer", minimum: 1, maximum: 25, default: 7, description: "Number of records to return (default 7, max 25)." },
        start: { type: "string", description: "ISO 8601 start timestamp filter (optional)." },
        end: { type: "string", description: "ISO 8601 end timestamp filter (optional)." },
        nextToken: { type: "string", description: "Pagination token from a previous response (optional)." },
      },
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "whoop_get_workouts",
    description: "Get WHOOP workout records (sport, strain, HR zones, distance, calories), sorted newest-first by created_at. Read-only.",
    inputSchema: {
      type: "object",
      properties: {
        limit: { type: "integer", minimum: 1, maximum: 25, default: 10, description: "Number of records to return (default 10, max 25)." },
        start: { type: "string", description: "ISO 8601 start timestamp filter (optional)." },
        end: { type: "string", description: "ISO 8601 end timestamp filter (optional)." },
        nextToken: { type: "string", description: "Pagination token from a previous response (optional)." },
      },
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "whoop_get_daily_summary",
    description: "Get a combined WHOOP daily snapshot (latest recovery %, HRV ms, RHR bpm, sleep performance/duration, day strain, body measurements, and 7-day averages). Read-only.",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
];

async function executeTool(env, name, args = {}) {
  switch (name) {
    case "whoop_get_profile":
      return whoopGet(env, "/v2/user/profile/basic");

    case "whoop_get_body_measurement":
      return whoopGet(env, "/v2/user/measurement/body");

    case "whoop_get_recovery":
      return sortRecordsNewestFirst(
        await whoopGet(env, "/v2/recovery", {
          limit: clampLimit(args.limit, 7),
          start: args.start,
          end: args.end,
          nextToken: args.nextToken,
        })
      );

    case "whoop_get_sleep":
      return sortRecordsNewestFirst(
        await whoopGet(env, "/v2/activity/sleep", {
          limit: clampLimit(args.limit, 7),
          start: args.start,
          end: args.end,
          nextToken: args.nextToken,
        })
      );

    case "whoop_get_cycles":
      return sortRecordsNewestFirst(
        await whoopGet(env, "/v2/cycle", {
          limit: clampLimit(args.limit, 7),
          start: args.start,
          end: args.end,
          nextToken: args.nextToken,
        })
      );

    case "whoop_get_workouts":
      return sortRecordsNewestFirst(
        await whoopGet(env, "/v2/activity/workout", {
          limit: clampLimit(args.limit, 10),
          start: args.start,
          end: args.end,
          nextToken: args.nextToken,
        })
      );

    case "whoop_get_daily_summary": {
      const [recRaw, sleepRaw, cycleRaw, body] = await Promise.all([
        whoopGet(env, "/v2/recovery", { limit: 7 }),
        whoopGet(env, "/v2/activity/sleep", { limit: 7 }),
        whoopGet(env, "/v2/cycle", { limit: 7 }),
        whoopGet(env, "/v2/user/measurement/body"),
      ]);

      const recoveries = sortRecordsNewestFirst(recRaw).records || [];
      const sleeps = sortRecordsNewestFirst(sleepRaw).records || [];
      const cycles = sortRecordsNewestFirst(cycleRaw).records || [];

      const latestRec = recoveries[0] || null;
      const latestMainSleep = sleeps.find((s) => !s?.nap) || sleeps[0] || null;
      const latestCycle = cycles[0] || null;

      const msToHours = (ms) => (typeof ms === "number" ? round2(ms / 3_600_000) : null);
      const stage = latestMainSleep?.score?.stage_summary;
      const asleepMs =
        stage && typeof stage.total_in_bed_time_milli === "number" && typeof stage.total_awake_time_milli === "number"
          ? stage.total_in_bed_time_milli - stage.total_awake_time_milli
          : null;

      return {
        fetched_at: new Date().toISOString(),
        latest_recovery: latestRec
          ? {
              created_at: latestRec.created_at,
              score_state: latestRec.score_state,
              recovery_score_pct: latestRec.score?.recovery_score ?? null,
              hrv_rmssd_ms: round2(latestRec.score?.hrv_rmssd_milli),
              resting_heart_rate_bpm: latestRec.score?.resting_heart_rate ?? null,
              spo2_pct: round2(latestRec.score?.spo2_percentage),
              skin_temp_c: round2(latestRec.score?.skin_temp_celsius),
            }
          : null,
        latest_sleep: latestMainSleep
          ? {
              created_at: latestMainSleep.created_at,
              start: latestMainSleep.start,
              end: latestMainSleep.end,
              nap: Boolean(latestMainSleep.nap),
              score_state: latestMainSleep.score_state,
              sleep_performance_pct: latestMainSleep.score?.sleep_performance_percentage ?? null,
              sleep_efficiency_pct: round2(latestMainSleep.score?.sleep_efficiency_percentage),
              sleep_consistency_pct: latestMainSleep.score?.sleep_consistency_percentage ?? null,
              respiratory_rate: round2(latestMainSleep.score?.respiratory_rate),
              total_in_bed_hours: msToHours(stage?.total_in_bed_time_milli),
              total_asleep_hours: msToHours(asleepMs),
              rem_hours: msToHours(stage?.total_rem_sleep_time_milli),
              deep_sws_hours: msToHours(stage?.total_slow_wave_sleep_time_milli),
              light_hours: msToHours(stage?.total_light_sleep_time_milli),
            }
          : null,
        latest_cycle: latestCycle
          ? {
              created_at: latestCycle.created_at,
              start: latestCycle.start,
              end: latestCycle.end,
              score_state: latestCycle.score_state,
              day_strain: round2(latestCycle.score?.strain),
              kilojoule: round2(latestCycle.score?.kilojoule),
              average_heart_rate_bpm: latestCycle.score?.average_heart_rate ?? null,
              max_heart_rate_bpm: latestCycle.score?.max_heart_rate ?? null,
            }
          : null,
        body_measurement: body || null,
        recent_7d_averages: {
          recovery_score_pct: avg(recoveries.map((r) => r?.score?.recovery_score)),
          hrv_rmssd_ms: avg(recoveries.map((r) => r?.score?.hrv_rmssd_milli)),
          resting_heart_rate_bpm: avg(recoveries.map((r) => r?.score?.resting_heart_rate)),
          sleep_performance_pct: avg(
            sleeps.filter((s) => !s?.nap).map((s) => s?.score?.sleep_performance_percentage)
          ),
          day_strain: avg(cycles.map((c) => c?.score?.strain)),
        },
        record_counts: {
          recoveries: recoveries.length,
          sleeps: sleeps.length,
          cycles: cycles.length,
        },
      };
    }

    default:
      throw new Error(`Unknown tool: ${name}`);
  }
}

// --- MCP Auth Check ---

async function authenticateMcpRequest(request, env) {
  const authHeader = request.headers.get("Authorization") || "";
  if (!authHeader.startsWith("Bearer ")) {
    return false;
  }
  const token = authHeader.slice(7).trim();
  if (!token) return false;

  if (env.MCP_BEARER_TOKEN && timingSafeEqual(token, env.MCP_BEARER_TOKEN)) {
    return true;
  }

  const tokenHash = await sha256Hex(token);
  const stored = await env.WHOOP_KV.get(`mcp_token:${tokenHash}`);
  return Boolean(stored);
}

// --- JSON-RPC Handler ---

async function handleJsonRpcMessage(msg, env) {
  if (!msg || typeof msg !== "object" || msg.jsonrpc !== "2.0" || typeof msg.method !== "string") {
    return {
      jsonrpc: "2.0",
      id: msg?.id ?? null,
      error: { code: -32600, message: "Invalid JSON-RPC 2.0 Request" },
    };
  }

  const isNotification = msg.id === undefined || msg.id === null;

  if (msg.method === "notifications/initialized" || msg.method === "notifications/cancelled") {
    return null;
  }

  if (msg.method === "initialize") {
    const clientVersion =
      typeof msg.params?.protocolVersion === "string"
        ? msg.params.protocolVersion
        : "2025-03-26";
    return {
      jsonrpc: "2.0",
      id: msg.id,
      result: {
        protocolVersion: clientVersion,
        capabilities: {
          tools: {},
        },
        serverInfo: SERVER_INFO,
      },
    };
  }

  if (msg.method === "ping") {
    return { jsonrpc: "2.0", id: msg.id, result: {} };
  }

  if (msg.method === "tools/list") {
    return {
      jsonrpc: "2.0",
      id: msg.id,
      result: { tools: MCP_TOOLS },
    };
  }

  if (msg.method === "tools/call") {
    const toolName = msg.params?.name;
    const toolArgs = msg.params?.arguments || {};
    if (typeof toolName !== "string") {
      return {
        jsonrpc: "2.0",
        id: msg.id,
        error: { code: -32602, message: "Missing tool name" },
      };
    }

    try {
      const result = await executeTool(env, toolName, toolArgs);
      return {
        jsonrpc: "2.0",
        id: msg.id,
        result: {
          content: [{ type: "text", text: JSON.stringify(result, null, 2) }],
        },
      };
    } catch (err) {
      return {
        jsonrpc: "2.0",
        id: msg.id,
        result: {
          isError: true,
          content: [{ type: "text", text: `Error: ${err?.message || String(err)}` }],
        },
      };
    }
  }

  if (isNotification) {
    return null;
  }

  return {
    jsonrpc: "2.0",
    id: msg.id,
    error: { code: -32601, message: `Method not found: ${msg.method}` },
  };
}

// --- HTML Pages ---

function renderPrivacyHtml() {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Privacy Policy — Personal WHOOP MCP</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; max-width: 720px; margin: 48px auto; padding: 0 20px; line-height: 1.65; color: #1a1a1a; background: #fafafa; }
    h1 { font-size: 1.75rem; margin-bottom: 0.25rem; }
    h2 { font-size: 1.15rem; margin-top: 1.75rem; }
    .meta { color: #555; font-size: 0.92rem; margin-bottom: 2rem; }
    .card { background: #fff; border: 1px solid #e5e5e5; border-radius: 10px; padding: 28px 32px; }
    ul { padding-left: 1.25rem; }
    code { background: #f2f2f2; padding: 2px 5px; border-radius: 4px; font-size: 0.9em; }
  </style>
</head>
<body>
  <div class="card">
    <h1>Privacy Policy</h1>
    <div class="meta">Application: <strong>Personal WHOOP Read-Only MCP Bridge</strong> · Effective: December 25, 2026</div>

    <h2>1. Purpose &amp; Personal Use</h2>
    <p>This application is a private, single-user personal health telemetry integration operated exclusively by its owner. It connects the owner's own WHOOP account to their personal AI assistants via a private Cloudflare Worker using the official WHOOP Developer API.</p>

    <h2>2. Data Accessed (Strictly Read-Only)</h2>
    <p>With explicit OAuth 2.0 authorization, the application reads only the following WHOOP data categories:</p>
    <ul>
      <li>Basic user profile (name, email, user ID)</li>
      <li>Body measurements (height, weight, max heart rate)</li>
      <li>Recovery metrics (recovery score, HRV, resting heart rate, SpO2, skin temperature)</li>
      <li>Sleep metrics (sleep stages, efficiency, performance, respiratory rate)</li>
      <li>Physiological cycles and workouts (strain, heart rate, duration, distance)</li>
    </ul>
    <p>The application does not modify, delete, or write any data to WHOOP.</p>

    <h2>3. Storage &amp; Security</h2>
    <p>OAuth access and refresh tokens are stored solely in the owner's private Cloudflare Workers KV namespace (<code>WHOOP_KV</code>), encrypted at rest by Cloudflare, and transmitted exclusively over HTTPS/TLS. Health telemetry is fetched live on demand and is not persisted in external databases.</p>

    <h2>4. No Third-Party Sharing or Sale</h2>
    <p>No WHOOP data or credentials are sold, rented, disclosed to advertisers, or shared with any third parties. Data is surfaced only to authenticated personal AI clients explicitly authorized by the account owner.</p>

    <h2>5. Revocation &amp; Data Deletion</h2>
    <p>You may revoke access at any time in your WHOOP account settings under connected applications, or by deleting the stored OAuth token in Cloudflare Workers KV. Upon revocation, all API access ceases immediately.</p>

    <h2>6. Contact</h2>
    <p>For any privacy questions regarding this personal application, contact the application owner directly via their WHOOP Developer account.</p>
  </div>
</body>
</html>`;
}

function renderStatusHtml(origin, configured, authorized) {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>whoop-mcp — Personal WHOOP MCP Server</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; max-width: 680px; margin: 48px auto; padding: 0 20px; line-height: 1.6; color: #1a1a1a; background: #fafafa; }
    .card { background: #fff; border: 1px solid #e5e5e5; border-radius: 10px; padding: 28px 32px; }
    code { background: #f2f2f2; padding: 2px 6px; border-radius: 4px; font-size: 0.9em; word-break: break-all; }
    .badge { display: inline-block; padding: 2px 9px; border-radius: 999px; font-size: 0.82rem; font-weight: 600; }
    .ok { background: #e6f6ec; color: #156d38; }
    .warn { background: #fff3d6; color: #8a5600; }
  </style>
</head>
<body>
  <div class="card">
    <h1>whoop-mcp</h1>
    <p>Personal read-only Streamable HTTP MCP server for WHOOP v2.</p>
    <p>
      Secrets configured: <span class="badge ${configured ? "ok" : "warn"}">${configured ? "Yes" : "Pending"}</span>
      &nbsp;·&nbsp;
      WHOOP authorized: <span class="badge ${authorized ? "ok" : "warn"}">${authorized ? "Connected" : "Not yet"}</span>
    </p>
    <ul>
      <li><strong>MCP Endpoint:</strong> <code>${escapeHtml(origin)}/mcp</code></li>
      <li><strong>WHOOP Redirect URI:</strong> <code>${escapeHtml(origin)}/callback</code></li>
      <li><strong>Privacy Policy:</strong> <a href="/privacy"><code>${escapeHtml(origin)}/privacy</code></a></li>
      <li><strong>Health Check:</strong> <a href="/health"><code>${escapeHtml(origin)}/health</code></a></li>
      <li><strong>Standalone WHOOP Sign-In:</strong> <a href="/auth"><code>${escapeHtml(origin)}/auth</code></a></li>
    </ul>
  </div>
</body>
</html>`;
}

// --- Main Worker Fetch Handler ---

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const origin = url.origin;
    const path = url.pathname;
    const method = request.method.toUpperCase();

    if (method === "OPTIONS") {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    // 1. Public Utility Routes
    if (method === "GET" && path === "/") {
      const configured = Boolean(env.WHOOP_CLIENT_ID && env.WHOOP_CLIENT_SECRET);
      const authorized = Boolean(await env.WHOOP_KV.get("whoop_tokens"));
      return htmlResponse(renderStatusHtml(origin, configured, authorized));
    }

    if (method === "GET" && path === "/privacy") {
      return htmlResponse(renderPrivacyHtml());
    }

    if (method === "GET" && path === "/health") {
      const configured = Boolean(env.WHOOP_CLIENT_ID && env.WHOOP_CLIENT_SECRET);
      const authorized = Boolean(await env.WHOOP_KV.get("whoop_tokens"));
      return jsonResponse({
        ok: true,
        service: SERVER_INFO.name,
        version: SERVER_INFO.version,
        configured,
        whoop_authorized: authorized,
      });
    }

    // 2. OAuth 2.1 Discovery Metadata (RFC 9728 & RFC 8414)
    if (
      method === "GET" &&
      (path === "/.well-known/oauth-protected-resource" ||
        path === "/.well-known/oauth-protected-resource/mcp")
    ) {
      return jsonResponse({
        resource: `${origin}/mcp`,
        authorization_servers: [origin],
        bearer_methods_supported: ["header"],
        scopes_supported: ["whoop:read"],
      });
    }

    if (method === "GET" && path === "/.well-known/oauth-authorization-server") {
      return jsonResponse({
        issuer: origin,
        authorization_endpoint: `${origin}/oauth/authorize`,
        token_endpoint: `${origin}/oauth/token`,
        registration_endpoint: `${origin}/oauth/register`,
        response_types_supported: ["code"],
        grant_types_supported: ["authorization_code", "refresh_token"],
        code_challenge_methods_supported: ["S256"],
        token_endpoint_auth_methods_supported: ["none", "client_secret_post"],
        scopes_supported: ["whoop:read"],
      });
    }

    // 3. Dynamic Client Registration (RFC 7591)
    if (method === "POST" && path === "/oauth/register") {
      let body;
      try {
        body = await request.json();
      } catch {
        return jsonResponse({ error: "invalid_client_metadata", error_description: "Invalid JSON body" }, 400);
      }

      const redirectUris = Array.isArray(body.redirect_uris) ? body.redirect_uris.filter((u) => typeof u === "string") : [];
      if (redirectUris.length === 0) {
        return jsonResponse(
          { error: "invalid_redirect_uri", error_description: "At least one redirect_uri is required" },
          400
        );
      }

      const clientId = `mcp_${randomToken(18)}`;
      const authMethod =
        body.token_endpoint_auth_method === "client_secret_post" ? "client_secret_post" : "none";
      const clientSecret = authMethod === "client_secret_post" ? `mcps_${randomToken(24)}` : undefined;
      const clientSecretHash = clientSecret ? await sha256Hex(clientSecret) : undefined;

      const issuedAt = Math.floor(Date.now() / 1000);
      const clientRecord = {
        client_id: clientId,
        client_name: typeof body.client_name === "string" ? body.client_name.slice(0, 120) : "MCP Client",
        redirect_uris: redirectUris,
        grant_types: Array.isArray(body.grant_types) ? body.grant_types : ["authorization_code", "refresh_token"],
        response_types: Array.isArray(body.response_types) ? body.response_types : ["code"],
        token_endpoint_auth_method: authMethod,
        client_secret_hash: clientSecretHash,
        client_id_issued_at: issuedAt,
      };

      await env.WHOOP_KV.put(`oauth_client:${clientId}`, JSON.stringify(clientRecord));

      const responsePayload = {
        client_id: clientId,
        client_id_issued_at: issuedAt,
        client_name: clientRecord.client_name,
        redirect_uris: clientRecord.redirect_uris,
        grant_types: clientRecord.grant_types,
        response_types: clientRecord.response_types,
        token_endpoint_auth_method: clientRecord.token_endpoint_auth_method,
      };
      if (clientSecret) {
        responsePayload.client_secret = clientSecret;
        responsePayload.client_secret_expires_at = 0;
      }

      return jsonResponse(responsePayload, 201);
    }

    // 4. OAuth Authorize (MCP client -> WHOOP OAuth)
    if (method === "GET" && path === "/oauth/authorize") {
      if (!env.WHOOP_CLIENT_ID || !env.WHOOP_CLIENT_SECRET) {
        return htmlResponse(
          "<h1>WHOOP secrets not configured</h1><p>Set <code>WHOOP_CLIENT_ID</code> and <code>WHOOP_CLIENT_SECRET</code> in Cloudflare Worker Secrets first.</p>",
          503
        );
      }

      const clientId = url.searchParams.get("client_id") || "";
      const redirectUri = url.searchParams.get("redirect_uri") || "";
      const state = url.searchParams.get("state") || "";
      const codeChallenge = url.searchParams.get("code_challenge") || "";
      const codeChallengeMethod = url.searchParams.get("code_challenge_method") || "";
      const responseType = url.searchParams.get("response_type") || "code";
      const scope = url.searchParams.get("scope") || "whoop:read";

      if (responseType !== "code" || !clientId || !redirectUri) {
        return jsonResponse(
          { error: "invalid_request", error_description: "Missing response_type=code, client_id, or redirect_uri" },
          400
        );
      }

      const clientRaw = await env.WHOOP_KV.get(`oauth_client:${clientId}`);
      if (clientRaw) {
        const client = JSON.parse(clientRaw);
        if (!client.redirect_uris.includes(redirectUri)) {
          return jsonResponse(
            { error: "invalid_request", error_description: "redirect_uri is not registered for this client_id" },
            400
          );
        }
      }

      if (codeChallenge && codeChallengeMethod && codeChallengeMethod !== "S256") {
        return jsonResponse(
          { error: "invalid_request", error_description: "Only S256 code_challenge_method is supported" },
          400
        );
      }

      const whoopState = randomToken(24);
      await env.WHOOP_KV.put(
        `whoop_state:${whoopState}`,
        JSON.stringify({
          type: "mcp",
          client_id: clientId,
          redirect_uri: redirectUri,
          state,
          code_challenge: codeChallenge,
          code_challenge_method: codeChallengeMethod || (codeChallenge ? "S256" : ""),
          scope,
          created_at: Date.now(),
        }),
        { expirationTtl: 600 }
      );

      const whoopAuthUrl = new URL(WHOOP_AUTH_URL);
      whoopAuthUrl.searchParams.set("response_type", "code");
      whoopAuthUrl.searchParams.set("client_id", env.WHOOP_CLIENT_ID);
      whoopAuthUrl.searchParams.set("redirect_uri", `${origin}/callback`);
      whoopAuthUrl.searchParams.set("scope", WHOOP_SCOPES);
      whoopAuthUrl.searchParams.set("state", whoopState);

      return Response.redirect(whoopAuthUrl.toString(), 302);
    }

    // 5. Standalone WHOOP Sign-In (/auth)
    if (method === "GET" && path === "/auth") {
      if (!env.WHOOP_CLIENT_ID || !env.WHOOP_CLIENT_SECRET) {
        return htmlResponse(
          "<h1>WHOOP secrets not configured</h1><p>Set <code>WHOOP_CLIENT_ID</code> and <code>WHOOP_CLIENT_SECRET</code> in Cloudflare Worker Secrets first.</p>",
          503
        );
      }

      const whoopState = randomToken(24);
      await env.WHOOP_KV.put(
        `whoop_state:${whoopState}`,
        JSON.stringify({ type: "standalone", created_at: Date.now() }),
        { expirationTtl: 600 }
      );

      const whoopAuthUrl = new URL(WHOOP_AUTH_URL);
      whoopAuthUrl.searchParams.set("response_type", "code");
      whoopAuthUrl.searchParams.set("client_id", env.WHOOP_CLIENT_ID);
      whoopAuthUrl.searchParams.set("redirect_uri", `${origin}/callback`);
      whoopAuthUrl.searchParams.set("scope", WHOOP_SCOPES);
      whoopAuthUrl.searchParams.set("state", whoopState);

      return Response.redirect(whoopAuthUrl.toString(), 302);
    }

    // 6. WHOOP OAuth Callback (/callback)
    if (method === "GET" && path === "/callback") {
      const error = url.searchParams.get("error");
      if (error) {
        const desc = url.searchParams.get("error_description") || error;
        return htmlResponse(
          `<h1>WHOOP Authorization Failed</h1><p>${escapeHtml(desc)}</p>`,
          400
        );
      }

      const code = url.searchParams.get("code");
      const state = url.searchParams.get("state");
      if (!code || !state) {
        return htmlResponse("<h1>Invalid Callback</h1><p>Missing code or state parameter.</p>", 400);
      }

      const stateKey = `whoop_state:${state}`;
      const stateRaw = await env.WHOOP_KV.get(stateKey);
      if (!stateRaw) {
        return htmlResponse(
          "<h1>Expired or Invalid State</h1><p>Please restart the sign-in flow.</p>",
          400
        );
      }
      await env.WHOOP_KV.delete(stateKey);
      const stateData = JSON.parse(stateRaw);

      try {
        await exchangeWhoopCode(env, origin, code);
      } catch (err) {
        return htmlResponse(
          `<h1>WHOOP Token Exchange Failed</h1><p>${escapeHtml(err?.message || String(err))}</p>`,
          502
        );
      }

      if (stateData.type === "mcp" && stateData.redirect_uri) {
        const mcpCode = `mcp_code_${randomToken(24)}`;
        await env.WHOOP_KV.put(
          `mcp_code:${mcpCode}`,
          JSON.stringify({
            client_id: stateData.client_id,
            redirect_uri: stateData.redirect_uri,
            code_challenge: stateData.code_challenge || "",
            code_challenge_method: stateData.code_challenge_method || "",
            scope: stateData.scope || "whoop:read",
            created_at: Date.now(),
          }),
          { expirationTtl: 300 }
        );

        const redirectTarget = new URL(stateData.redirect_uri);
        redirectTarget.searchParams.set("code", mcpCode);
        if (stateData.state) {
          redirectTarget.searchParams.set("state", stateData.state);
        }
        return Response.redirect(redirectTarget.toString(), 302);
      }

      return htmlResponse(`<!doctype html>
<html lang="en">
<head><meta charset="utf-8" /><title>WHOOP Connected</title>
<style>body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;max-width:560px;margin:64px auto;padding:0 20px;color:#1a1a1a;}.card{border:1px solid #e5e5e5;border-radius:10px;padding:28px;}</style>
</head>
<body><div class="card"><h1>WHOOP Connected</h1><p>Your WHOOP OAuth access and refresh tokens are securely stored in Cloudflare KV. You can close this window and use <code>${escapeHtml(origin)}/mcp</code> from any MCP client.</p></div></body>
</html>`);
    }

    // 7. MCP OAuth Token Endpoint (/oauth/token)
    if (method === "POST" && path === "/oauth/token") {
      const contentType = request.headers.get("Content-Type") || "";
      let params = {};
      try {
        if (contentType.includes("application/json")) {
          params = await request.json();
        } else {
          const text = await request.text();
          params = Object.fromEntries(new URLSearchParams(text).entries());
        }
      } catch {
        return jsonResponse({ error: "invalid_request", error_description: "Malformed token request body" }, 400);
      }

      const grantType = params.grant_type;

      if (grantType === "authorization_code") {
        const code = params.code || "";
        const clientId = params.client_id || "";
        const redirectUri = params.redirect_uri || "";
        const codeVerifier = params.code_verifier || "";

        if (!code) {
          return jsonResponse({ error: "invalid_request", error_description: "Missing code" }, 400);
        }

        const codeKey = `mcp_code:${code}`;
        const codeRaw = await env.WHOOP_KV.get(codeKey);
        if (!codeRaw) {
          return jsonResponse({ error: "invalid_grant", error_description: "Invalid or expired authorization code" }, 400);
        }
        await env.WHOOP_KV.delete(codeKey);
        const codeData = JSON.parse(codeRaw);

        if (clientId && codeData.client_id && clientId !== codeData.client_id) {
          return jsonResponse({ error: "invalid_grant", error_description: "client_id mismatch" }, 400);
        }
        if (redirectUri && codeData.redirect_uri && redirectUri !== codeData.redirect_uri) {
          return jsonResponse({ error: "invalid_grant", error_description: "redirect_uri mismatch" }, 400);
        }

        if (codeData.code_challenge) {
          if (!codeVerifier) {
            return jsonResponse({ error: "invalid_grant", error_description: "Missing code_verifier" }, 400);
          }
          const computed = await sha256Base64Url(codeVerifier);
          if (!timingSafeEqual(computed, codeData.code_challenge)) {
            return jsonResponse({ error: "invalid_grant", error_description: "PKCE verification failed" }, 400);
          }
        }

        const accessToken = `wmcp_at_${randomToken(32)}`;
        const refreshToken = `wmcp_rt_${randomToken(32)}`;
        const accessTtl = 60 * 60 * 24 * 30; // 30 days
        const refreshTtl = 60 * 60 * 24 * 180; // 180 days

        await Promise.all([
          env.WHOOP_KV.put(
            `mcp_token:${await sha256Hex(accessToken)}`,
            JSON.stringify({
              client_id: codeData.client_id,
              scope: codeData.scope || "whoop:read",
              created_at: Date.now(),
            }),
            { expirationTtl: accessTtl }
          ),
          env.WHOOP_KV.put(
            `mcp_refresh:${await sha256Hex(refreshToken)}`,
            JSON.stringify({
              client_id: codeData.client_id,
              scope: codeData.scope || "whoop:read",
              created_at: Date.now(),
            }),
            { expirationTtl: refreshTtl }
          ),
        ]);

        return jsonResponse({
          access_token: accessToken,
          token_type: "Bearer",
          expires_in: accessTtl,
          refresh_token: refreshToken,
          scope: codeData.scope || "whoop:read",
        });
      }

      if (grantType === "refresh_token") {
        const refreshToken = params.refresh_token || "";
        if (!refreshToken) {
          return jsonResponse({ error: "invalid_request", error_description: "Missing refresh_token" }, 400);
        }

        const refreshKey = `mcp_refresh:${await sha256Hex(refreshToken)}`;
        const refreshRaw = await env.WHOOP_KV.get(refreshKey);
        if (!refreshRaw) {
          return jsonResponse({ error: "invalid_grant", error_description: "Invalid or expired refresh_token" }, 400);
        }
        const refreshData = JSON.parse(refreshRaw);
        await env.WHOOP_KV.delete(refreshKey);

        const newAccessToken = `wmcp_at_${randomToken(32)}`;
        const newRefreshToken = `wmcp_rt_${randomToken(32)}`;
        const accessTtl = 60 * 60 * 24 * 30;
        const refreshTtl = 60 * 60 * 24 * 180;

        await Promise.all([
          env.WHOOP_KV.put(
            `mcp_token:${await sha256Hex(newAccessToken)}`,
            JSON.stringify({
              client_id: refreshData.client_id,
              scope: refreshData.scope || "whoop:read",
              created_at: Date.now(),
            }),
            { expirationTtl: accessTtl }
          ),
          env.WHOOP_KV.put(
            `mcp_refresh:${await sha256Hex(newRefreshToken)}`,
            JSON.stringify({
              client_id: refreshData.client_id,
              scope: refreshData.scope || "whoop:read",
              created_at: Date.now(),
            }),
            { expirationTtl: refreshTtl }
          ),
        ]);

        return jsonResponse({
          access_token: newAccessToken,
          token_type: "Bearer",
          expires_in: accessTtl,
          refresh_token: newRefreshToken,
          scope: refreshData.scope || "whoop:read",
        });
      }

      return jsonResponse({ error: "unsupported_grant_type" }, 400);
    }

    // 8. Streamable HTTP MCP Endpoint (/mcp)
    if (path === "/mcp") {
      if (method === "GET") {
        return new Response("Method Not Allowed: use POST for Streamable HTTP MCP requests", {
          status: 405,
          headers: { Allow: "POST, OPTIONS", ...CORS_HEADERS },
        });
      }

      if (method !== "POST") {
        return new Response("Method Not Allowed", {
          status: 405,
          headers: { Allow: "POST, OPTIONS", ...CORS_HEADERS },
        });
      }

      const isAuthorized = await authenticateMcpRequest(request, env);
      if (!isAuthorized) {
        return jsonResponse(
          {
            error: "unauthorized",
            error_description: "Bearer token required. Discover OAuth metadata via WWW-Authenticate header.",
          },
          401,
          {
            "WWW-Authenticate": `Bearer resource_metadata="${origin}/.well-known/oauth-protected-resource"`,
          }
        );
      }

      let payload;
      try {
        payload = await request.json();
      } catch {
        return jsonResponse(
          { jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error: invalid JSON" } },
          400
        );
      }

      if (Array.isArray(payload)) {
        const responses = (await Promise.all(payload.map((m) => handleJsonRpcMessage(m, env)))).filter(Boolean);
        if (responses.length === 0) {
          return new Response(null, { status: 202, headers: CORS_HEADERS });
        }
        return jsonResponse(responses, 200);
      }

      const response = await handleJsonRpcMessage(payload, env);
      if (!response) {
        return new Response(null, { status: 202, headers: CORS_HEADERS });
      }
      return jsonResponse(response, 200);
    }

    return jsonResponse({ error: "not_found" }, 404);
  },
};
