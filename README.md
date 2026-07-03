# BartholFidel

**BartholFidel** is a professional behavioral anomaly detection and threat prevention platform ([bartholfidel.com](https://bartholfidel.com)). It ingests entity telemetry, establishes statistical baselines, scores anomalies, and escalates correlated signals into actionable incidents.

This repository is the Week 1 project foundation: infrastructure, database schema, API health check, and operational dashboard.

## Monorepo structure

```
bartholfidel/
├── apps/
│   ├── api/          Express + TypeScript backend
│   └── web/          Next.js 14 + TypeScript frontend
├── packages/
│   └── shared/       Shared TypeScript types
├── docker-compose.yml
├── .env.example
└── README.md
```

## Prerequisites

- [Node.js](https://nodejs.org/) 18+
- [Docker](https://www.docker.com/) and Docker Compose
- npm (included with Node.js)

## Quick start

### 1. Start infrastructure (PostgreSQL, Redis, Neo4j)

```bash
docker-compose up -d
```

### 2. Configure environment

```bash
cp .env.example .env
```

Edit `.env` if you changed default credentials.

### 3. Install dependencies

```bash
npm install
```

### 4. Run database migrations

```bash
npm run migrate
```

### 5. Start API and web (development)

```bash
npm run dev
```

| Service | URL |
|---------|-----|
| Web dashboard | http://localhost:3000/dashboard |
| API health | http://localhost:4000/api/health |

## What each service does

### Docker Compose services

| Service | Ports | Purpose |
|---------|-------|---------|
| **PostgreSQL** | 5432 | Primary relational store for entities, events, baselines, anomaly scores, incidents, and related tables |
| **Redis** | 6379 | Low-latency cache and queue backing for real-time processing (connected at API startup in Week 1) |
| **Neo4j** | 7474 (HTTP), 7687 (Bolt) | Graph database for entity relationship analysis (provisioned in Week 1; application wiring follows in later weeks) |

### Application packages

| Package | Description |
|---------|-------------|
| **apps/api** | Express API with strict TypeScript. Connects to PostgreSQL and Redis on startup. Exposes `GET /api/health`. |
| **apps/web** | Next.js 14 frontend with Tailwind CSS (dark security-product theme). Dashboard at `/dashboard` reflects API health. |
| **packages/shared** | Shared TypeScript types (e.g. health check response) used by API and web. |

## Database schema

Migrations live in `apps/api/migrations/`. Week 1 creates:

- `entities`
- `raw_events`
- `entity_metrics_history`
- `entity_baselines`
- `anomaly_scores`
- `incidents`
- `alert_feedback`
- `suppression_rules`
- `entity_relationships`

Verify tables after migrating:

```bash
docker exec -it bartholfidel-postgres psql -U bartholfidel -d bartholfidel -c "\dt"
```

## Scripts

| Command | Description |
|---------|-------------|
| `npm run dev` | Start API (port 4000) and web (port 3000) concurrently |
| `npm run build` | Build shared, API, and web packages |
| `npm run migrate` | Apply pending SQL migrations to PostgreSQL |

## Week 1 success criteria

- `docker-compose up` starts PostgreSQL, Redis, and Neo4j
- `npm run dev` starts both API and web
- `GET /api/health` returns `{ success: true, platform: "BartholFidel", status: "online", timestamp: "..." }`
- `/dashboard` shows **BartholFidel** with **System Online** when the API is healthy
- All database tables exist and are queryable after `npm run migrate`

## Week 8 — Cross-surface incident correlation

Week 8 correlates signals **across** the web2 and web3 surfaces. A new
`DEPLOYS_TO` relationship (a `github_repo` → a `smart_contract`) bridges the two
surfaces in the graph, and two rules escalate connected activity into
cross-surface incidents:

| Rule | Trigger | Tier |
|------|---------|------|
| **CROSS_001** | Two graph-connected entities on **different** surfaces each have an active incident within 24h | `warning` |
| **CROSS_002** | A **GitHub anomaly** on a repo that `DEPLOYS_TO` a contract, **followed by a deployment** to that contract within **4h** | `critical` |

A cross-surface incident is a normal `incidents` row anchored on the impacted
web3 entity, with `attack_pattern` = `CROSS_001`/`CROSS_002` and the full
evidence chain (both entities + correlated timeline) in `corroborating_signals`.
The relationship **path** in the evidence chain is computed from Neo4j.

### New endpoints

| Method & path | Purpose |
|---------------|---------|
| `GET /api/incidents/:id/evidence` | Evidence chain: entities per surface, Neo4j relationship path, chronological timeline |
| `GET /api/cross-surface/alerts` | Active cross-surface incidents (drives the graph banner + red path) |
| `POST /api/cross-surface/github-anomaly` | Simulate a GitHub anomaly on a repo (`{ entity_id }`) |
| `POST /api/cross-surface/deployment` | Record a deployment to a watched contract (`{ entity_id, tx_hash?, deployer? }`) — evaluates CROSS_002 |

> **Live vs. simulated.** Live on-chain **contract-deployment** detection is not
> wired in this repo (the Web3 stream watches EOA wallets, not contract
> deployments). `POST /api/cross-surface/deployment` is the ingestion hook that a
> real detector *or* the demo calls; recording an event there triggers CROSS_002.
> `POST /api/cross-surface/github-anomaly` injects a repeatable web2 anomaly
> (equivalent to the live GitHub poller/webhook raising `SUPPLY_CHAIN_001`).

### Reproducing the Week 8 success criteria

1. Add a `github_repo` (web2) and a `smart_contract` (web3) entity on `/entities`.
2. On `/graph`, link them with a **`DEPLOYS_TO`** edge (repo → contract) via
   *Link entities*.
3. In the **Cross-surface simulation** panel: **1 · Anomaly** on the repo, then
   **2 · Deploy** on the contract (within 4h).
4. `CROSS_002` fires automatically → a **Cross-Surface Alert** banner appears, the
   repo↔contract edge **pulses red**, and `/incidents` shows the incident with its
   full evidence chain (surfaces, Neo4j path, timeline).

Equivalent via API:

```bash
# 1) link repo -> contract
curl -X POST localhost:4000/api/graph/relationships \
  -H 'content-type: application/json' \
  -d '{"source_entity_id":"<REPO_ID>","target_entity_id":"<CONTRACT_ID>","relationship_type":"DEPLOYS_TO"}'

# 2) GitHub anomaly on the repo
curl -X POST localhost:4000/api/cross-surface/github-anomaly \
  -H 'content-type: application/json' -d '{"entity_id":"<REPO_ID>"}'

# 3) deployment to the contract (within 4h) -> CROSS_002 fires
curl -X POST localhost:4000/api/cross-surface/deployment \
  -H 'content-type: application/json' \
  -d '{"entity_id":"<CONTRACT_ID>","tx_hash":"0xabc"}'
```

## License

Proprietary by BartholFidel. All rights reserved.
