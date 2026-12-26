# whoop-mcp — Personal WHOOP Read-Only Streamable HTTP MCP Server

Cloudflare Worker exposing a personal WHOOP Developer App as a standard **Streamable HTTP MCP** server with **OAuth 2.1 + PKCE + Dynamic Client Registration**, so Grok Bot, Claude, ChatGPT, Cursor, and any other MCP-capable agent can connect using one shared URL.

## Endpoints (after deploying to Cloudflare Workers)
- **MCP Endpoint:** `https://whoop-mcp.<your-subdomain>.workers.dev/mcp`
- **WHOOP OAuth Redirect URI:** `https://whoop-mcp.<your-subdomain>.workers.dev/callback`
- **Permanent Privacy Policy:** `https://whoop-mcp.<your-subdomain>.workers.dev/privacy`
- **Health Check:** `https://whoop-mcp.<your-subdomain>.workers.dev/health`
- **Standalone WHOOP Sign-In:** `https://whoop-mcp.<your-subdomain>.workers.dev/auth`

## Setup (One-Time)
1. **Copy config and create a KV namespace:**
   ```bash
   cp wrangler.toml.example wrangler.toml
   npx wrangler kv namespace create WHOOP_KV
   ```
   Paste the returned KV namespace ID into `wrangler.toml` (keep `wrangler.toml` uncommitted).
2. **Deploy and add secrets (never commit secrets):**
   ```bash
   npx wrangler deploy
   npx wrangler secret put WHOOP_CLIENT_ID
   npx wrangler secret put WHOOP_CLIENT_SECRET
   # Optional static bearer token for non-OAuth clients:
   npx wrangler secret put MCP_BEARER_TOKEN
   ```
3. **WHOOP Developer Dashboard → your app:**
   - **Redirect URI:** `https://whoop-mcp.<your-subdomain>.workers.dev/callback`
   - **Privacy Policy URL:** `https://whoop-mcp.<your-subdomain>.workers.dev/privacy`
4. **Connect any MCP agent** (Grok Bot, Claude, ChatGPT, Cursor) to:
   `https://whoop-mcp.<your-subdomain>.workers.dev/mcp`
   and approve WHOOP sign-in once.

## Tools (Strictly Read-Only WHOOP v2)
1. `whoop_get_profile` — `GET /v2/user/profile/basic`
2. `whoop_get_body_measurement` — `GET /v2/user/measurement/body`
3. `whoop_get_recovery` — `GET /v2/recovery` (sorted newest-first by `created_at`)
4. `whoop_get_sleep` — `GET /v2/activity/sleep` (sorted newest-first by `created_at`)
5. `whoop_get_cycles` — `GET /v2/cycle` (sorted newest-first by `created_at`)
6. `whoop_get_workouts` — `GET /v2/activity/workout` (sorted newest-first by `created_at`)
7. `whoop_get_daily_summary` — Combined latest recovery, sleep, cycle, body measurement, and 7-day averages.
