# taz-faucet

Open-source, self-hosted **Zcash testnet (`TAZ`) shielded faucet** with optional browser Proof-of-Work — inspired by `sepolia-faucet.pk910.de`.

**Live instance:** https://taz-faucet.mkcarl.com/  
**Stack:** Go 1.26 · React 19 + TypeScript + Vite · SQLite (`modernc.org/sqlite`, WAL/`STRICT`) · `zebrad` + `zallet` · Cloudflare Tunnel & Turnstile · MIT License

---

## Highlights

- **Single static binary (`CGO_ENABLED=0`)** embedding the compiled React SPA, Web Workers, and optional Go/WASM Argon2id module via `embed.FS`.
- **Shielded Orchard payouts** via `zebrad` + `zallet` JSON-RPC (`WALLET_DRIVER=rpc`) or `zingo-cli` + lightwalletd (`WALLET_DRIVER=zingo`), plus a built-in deterministic `mock` driver with fault injection for local development and automated testing.
- **Pure-Go Zcash testnet address validation:** supports `tm…` (P2PKH), `t2…` (P2SH), `ztestsapling1…` (Sapling), and ZIP-316 Unified Addresses (`utest1…`) with full `F4Jumble⁻¹` decoding and TLV receiver checks; rejects mainnet, regtest, TEX, Sprout, viewing keys, and transparent-only UAs.
- **Crash-safe payout worker:** sequential lease-fenced state machine (`queued` → `sending` → `sent` / `failed` / `manual_review`), independent heartbeat goroutine, instant channel wakeups, unconfirmed-change requeue, and idle-only `AUTO_SPLIT_NOTES`.
- **Optional browser Proof-of-Work (`POW_ENABLED`):** supports direct claims (`false`) or Web Worker mining (`true`) with `sha256-v1` (pure-JS) or `argon2id-v1` (memory-hard Go/WASM), server-side time floor, linear reward ramp, `sessionStorage` resume, and IPv6 `/48` aggregate cap.
- **Privacy-first & hardened:** zero ads, zero third-party analytics, HMAC-SHA256 IP and receiver keys (no raw IP logging or storage), fail-closed Cloudflare Turnstile (omitting `remoteip`), strict CSP, and trusted-proxy CIDR enforcement.
- **Flexible deployment:** runs as a single monolith (`--mode=all`) or split-host (`--mode=api` + `--mode=worker` with bearer auth and `lease_epoch` fencing).

---

## Architecture

```mermaid
flowchart TB
    Browser["Browser (React SPA + PoW Web Workers)"]
    CF["Cloudflare (DNS, TLS, Turnstile)"]

    subgraph NetNS["Shared Network Namespace (network_mode: service:faucet)"]
        Tunnel["cloudflared (dedicated sidecar)"]
        API["Public HTTP Server (127.0.0.1:8080)<br/>Embedded SPA + /api/* + /healthz + /readyz"]
    end

    subgraph Core["Single Go Binary (--mode=all | --mode=api | --mode=worker)"]
        Queue["ClaimQueue Interface"]
        DB[("SQLite (WAL, STRICT, BEGIN IMMEDIATE)<br/>1-conn writer + 4-conn RO pool")]
        Worker["Sequential Payout Worker<br/>(channel-woken + poll fallback)"]
        HB["Independent Heartbeat Goroutine"]
    end

    Node["zebrad (Testnet Full Node)<br/>+ zallet (Shielded Wallet)<br/>or mock driver"]

    Browser -->|HTTPS| CF --> Tunnel -->|127.0.0.1:8080| API
    API --> Queue --> DB
    Worker --> Queue
    Worker -->|JSON-RPC| Node
    HB -->|JSON-RPC| Node
    HB --> DB
```

`cloudflared` shares `faucet`'s loopback namespace so port `8080` is never exposed on the host network. Requests to `/api/*` require a single valid `CF-Connecting-IP` header arriving from `TRUSTED_PROXY_CIDRS`.

---

## Quickstart (Local `WALLET_DRIVER=mock`)

### Prerequisites

- Go `1.26+`
- Node.js `22+` and `npm`

### 1. Build WASM, Frontend SPA, and Go Binary

```bash
GOOS=js GOARCH=wasm go build -trimpath -ldflags="-s -w" -o web/public/argon2id.wasm ./cmd/argon2wasm
cp "$(go env GOROOT)/lib/wasm/wasm_exec.js" web/public/wasm_exec.js

cd web && npm ci && npm run build && cd ..

CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/faucet ./cmd/faucet
```

### 2. Create Minimal Local `.env`

```dotenv
APP_MODE=all
LISTEN_ADDR=127.0.0.1:8080
DB_PATH=./data/faucet.db

WALLET_DRIVER=mock
MOCK_INITIAL_BALANCE_TAZ=10.0
MOCK_READY_NOTES=10

POW_ENABLED=true
POW_ALGORITHM=sha256-v1

# Required >= 64 hex chars (32 bytes): openssl rand -hex 32
IP_HMAC_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef

# Local dev only (Turnstile is fail-closed unless explicitly disabled)
TURNSTILE_DISABLED=true
TRUSTED_PROXY_HEADER=CF-Connecting-IP
TRUSTED_PROXY_CIDRS=127.0.0.1/32,::1/128
```

### 3. Run & Smoke Test

```bash
set -a && source .env && set +a
./bin/faucet
```

Simulate a trusted Cloudflare proxy header locally:

```bash
curl -H "CF-Connecting-IP: 203.0.113.10" http://127.0.0.1:8080/api/stats
```

Requests missing `CF-Connecting-IP` return `400 invalid_client_ip`; requests from untrusted peers return `403 proxy_untrusted`.

---

## Production Deployment (Docker Compose + Cloudflare Tunnel)

`docker-compose.yml` runs:
- **`faucet`** (`gcr.io/distroless/cc-debian12:nonroot`, UID `65532`), bundling `zingo-cli` for optional lightwalletd payouts, mounting named volume `faucet_data:/data` and external volume `${ZINGO_VOLUME:-taz_faucet_zingo_data}:/data/zingo`, attached to private bridge `faucet_internal` and external network `${ZEBRA_NETWORK}` (default `zcash-testnet-miner_mining`).
- **`cloudflared`** as a dedicated sidecar (`network_mode: "service:faucet"`, no hardcoded `container_name` so it won't collide with other host tunnels).
- **`zallet`** (`zodlinc/zallet:v0.1.0-beta.6`, behind Compose profile `zallet`), mounting `zallet_data:/var/lib/zallet`, with zero host ports exposed.

### Optional: Lightwalletd Wallet (`WALLET_DRIVER=zingo`)

When you want to keep your local `zebrad` untouched (or lack the `indexer` feature required by `zallet-zebra`), build the `zingo-cli` image once via `Dockerfile.zingo` and initialize a dedicated testnet wallet volume against a public lightwalletd (e.g. `https://testnet.zec.rocks:443`):

```bash
docker build -f Dockerfile.zingo -t taz-faucet-zingo-cli:v9.0.0-rc.0 .
docker volume create taz_faucet_zingo_data
```

Set in `.env`:

```dotenv
WALLET_DRIVER=zingo
ZINGO_CLI_BIN=/usr/local/bin/zingo-cli
ZINGO_SERVER_URL=https://testnet.zec.rocks:443
ZINGO_DATA_DIR=/data/zingo
ZINGO_VOLUME=taz_faucet_zingo_data
# Optional: set ZCASH_NODE_RPC_URL to keep using local zebrad for chain tip age checks
```

Fund the wallet's Unified Address with testnet TAZ, back up the mnemonic outside git, then run `docker compose up -d --build`.

### Setup Steps

1. **Cloudflare Tunnel:** In Zero Trust → *Networks → Tunnels*, create a dedicated tunnel and route your hostname (e.g. `taz-faucet.mkcarl.com`) to `http://127.0.0.1:8080`. Put the token in `CLOUDFLARE_TUNNEL_TOKEN`.
2. **Cloudflare Turnstile:** Create a Managed widget for your hostname and set `TURNSTILE_SITE_KEY`, `TURNSTILE_SECRET_KEY`, and `TURNSTILE_DISABLED=false`.
3. **Cloudflare CSP hygiene:** On the faucet hostname, disable **Rocket Loader**, **Email Address Obfuscation**, and **Web Analytics** auto-injection so Cloudflare does not inject scripts blocked by `script-src 'self'`.
4. **Configure `.env`:** Copy `.env.example` → `.env`, generate `IP_HMAC_KEY` (`openssl rand -hex 32`), and configure `ZEBRA_NETWORK`, `ZCASH_NODE_RPC_URL` (e.g. `http://zebra:18232`), `ZCASH_WALLET_RPC_URL` (e.g. `http://zallet:28232`), `ZCASH_RPC_USER`, and `ZCASH_RPC_PASS`.
5. **Initialize `zallet` (when using `WALLET_DRIVER=rpc`):** Verify config fields against the pulled image and initialize `zallet.toml` (see `deploy/zallet.toml.example`), age encryption identity, and a dedicated testnet hot-wallet seed funded shielded to Orchard:

```bash
docker run --rm zodlinc/zallet:v0.1.0-beta.6 example-config
```

6. **Launch:**

```bash
# Mock mode or external wallet already running:
docker compose up -d --build

# With the managed zallet container:
docker compose --profile zallet up -d --build
```

> **Note:** Live `zebrad` (`zfnd/zebra:8.0.1`) `getblockchaininfo` omits `time`/`mediantime`; `internal/wallet/rpc.go` automatically falls back to `getblockheader([bestblockhash, true])`. `z_getoperationstatus` / `z_getoperationresult` also support Zallet's `result.txids` array.

---

## Split-Host Deployment (`--mode=api` & `--mode=worker`)

Isolate the hot wallet (`zebrad` + `zallet`) from the public internet:

- **Public API host (`--mode=api`):** needs `DB_PATH`, `LISTEN_ADDR`, `INTERNAL_LISTEN_ADDR` (bind addr), `INTERNAL_AUTH_TOKEN` (`>= 32` chars), `IP_HMAC_KEY`, and `TURNSTILE_*`. Holds no wallet RPC credentials.
- **Wallet worker host (`--mode=worker`):** needs `INTERNAL_LISTEN_ADDR` (base URL over private network/WireGuard/mTLS), `INTERNAL_AUTH_TOKEN`, `WALLET_DRIVER=rpc`, and `ZCASH_*`. Needs no `DB_PATH`, `IP_HMAC_KEY`, or `TURNSTILE_*`. Uses `lease_epoch` and `lease_token` fencing so stale workers can never overwrite an active lease.

---

## HTTP API

All `/api/*`, `/healthz`, and `/readyz` responses set `Cache-Control: no-store`. Errors use `{ "error": { "code", "message", "retryAfterSeconds?" } }`.

| Method | Endpoint | Auth / Guard | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/healthz` | Public | Minimal process liveness check. |
| `GET` | `/readyz` | Public | `200` when DB, heartbeat, and node sync are healthy; `503` otherwise. |
| `GET` | `/api/stats` | Trusted proxy header | Live sync state, hot-wallet spendable balance, daily cap, rules, and queue depth. |
| `POST` | `/api/claim` | `POW_ENABLED=false`: Turnstile · `true`: `X-Session-Token` | Enqueues a direct or PoW-earned payout (`202`). |
| `GET` | `/api/claim/:id` | Capability ID (`>= 128`-bit) | Polls claim status (`queued`, `sending`, `sent`, `failed`, `manual_review`) and `txid`. |
| `POST` | `/api/session/start` | `POW_ENABLED=true`, Turnstile | Starts a PoW mining session (`201`) with `sessionId`, `sessionToken`, `challengeHex`, and `work`. |
| `GET` | `/api/session/:id` | `POW_ENABLED=true`, `X-Session-Token` | Resumes session state after page reload. |
| `POST` | `/api/session/:id/share` | `POW_ENABLED=true`, `X-Session-Token` | Verifies and records a PoW share (`{ challengeHex, nonce }`). |

---

## Configuration & Operations

See [`.env.example`](./.env.example) for every setting. Currency values use strict decimal parsing (never `float64`), and secret env vars support `<VAR>_FILE` for Docker secrets.

### Online Backup (`VACUUM INTO`)

```bash
DB_PATH=./data/faucet.db ./bin/faucet backup --out ./backups/faucet-$(date -u +%Y%m%dT%H%M%SZ).db

# Inside Docker:
docker compose exec faucet /usr/local/bin/faucet backup --out /data/faucet-backup.db
```

### Manual Reconciliation (`manual_review` claims)

```bash
DB_PATH=./data/faucet.db ./bin/faucet reconcile list --status=manual_review

DB_PATH=./data/faucet.db ./bin/faucet reconcile mark-sent \
  --id <claim_id> --txid <txid> --opid <opid> --note "verified in zallet"

DB_PATH=./data/faucet.db ./bin/faucet reconcile mark-failed \
  --id <claim_id> --reason "never broadcast" --note "checked zallet logs"
```

### Zero-Downtime `IP_HMAC_KEY` Rotation

1. Move the current `IP_HMAC_KEY` to `IP_HMAC_PREV_KEY`.
2. Generate a new 32-byte key (`openssl rand -hex 32`) for `IP_HMAC_KEY`.
3. Recreate `faucet` (new rows use the new key; cooldowns and session checks match both keys).
4. Remove `IP_HMAC_PREV_KEY` after `CLAIM_COOLDOWN_SECONDS` (default 24h).

### Healthcheck Subcommand

```bash
./bin/faucet healthcheck
```

---

## Testing

```bash
# Frontend typecheck, unit tests (PoW + availability/address hints), and build
cd web && npx tsc --noEmit && npm test && npm run build && cd ..

# Go unit, integration, compiled-binary acceptance, and adversarial challenger tests
go test -count=1 ./...

# Race detector
go test -race -count=1 ./...

# Address validator fuzz smoke
go test -fuzz=FuzzValidateTestnetAddress -fuzztime=3s ./internal/zcash
```

---

## Privacy & Threat Model

- **Privacy:** Zero ads or third-party tracking scripts. Client IPs are normalized (`netip.Addr.Unmap()`) and stored only as `HMAC-SHA256(IP_HMAC_KEY, ip_bytes)` digests (plus `/48` prefix digests for IPv6). Turnstile `siteverify` omits `remoteip`.
- **Strict CSP:** `default-src 'self'`, `worker-src 'self'` (compiled module workers, no `blob:` workers), `frame-ancestors 'none'`. `'wasm-unsafe-eval'` is added only when `POW_ALGORITHM=argon2id-v1`; `challenges.cloudflare.com` is added only when Turnstile is enabled.
- **Honest Threat Model:** The **rolling daily cap (`DAILY_CAP_TAZ`), server-side time floor (`MIN_MAX_CLAIM_SECONDS`), cooldowns, IPv6 `/48` limit, and Turnstile** are the hard security boundary. Browser SHA-256 PoW (`sha256-v1`) is a rate-limiting speed bump against casual abuse; switching to `POW_ALGORITHM=argon2id-v1` (16 MiB memory-hard Argon2id in WASM) raises GPU/ASIC cost substantially.

---

## Project Structure

```text
cmd/faucet/        CLI entrypoint (server, backup, reconcile, healthcheck)
cmd/argon2wasm/    Go/WASM memory-hard PoW hasher (argon2id-v1)
internal/          api, config, pow, security, storage, wallet, worker, zcash, alerts
web/               Vite + React + TypeScript SPA, Web Workers, embedded via web/embed.go
deploy/            Example cloudflared and zallet configs
acceptance/        Black-box tests against the compiled static binary
challenger/        Adversarial edge-case and race-condition test suite
```

---

## License

MIT — see [`LICENSE`](./LICENSE).
