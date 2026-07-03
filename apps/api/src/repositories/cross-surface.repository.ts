import type {
  CrossSurfacePattern,
  Entity,
  Incident,
  IncidentTier,
  TriggeredMetric,
} from "@bartholfidel/shared";
import { getPostgresPool } from "../db/postgres.js";

interface IncidentRow {
  id: string;
  entity_id: string;
  entity_name: string | null;
  composite_score: string;
  tier: string;
  status: string;
  triggered_metrics: TriggeredMetric[];
  corroborating_signals: unknown[];
  surface: string;
  attack_pattern: string | null;
  created_at: Date;
  resolved_at: Date | null;
}

function mapIncident(row: IncidentRow): Incident {
  return {
    id: row.id,
    entity_id: row.entity_id,
    entity_name: row.entity_name ?? undefined,
    composite_score: Number(row.composite_score),
    tier: row.tier as IncidentTier,
    status: row.status as Incident["status"],
    triggered_metrics: row.triggered_metrics ?? [],
    corroborating_signals: row.corroborating_signals ?? [],
    surface: row.surface,
    attack_pattern: row.attack_pattern,
    created_at: row.created_at.toISOString(),
    resolved_at: row.resolved_at?.toISOString() ?? null,
  };
}

/**
 * Creates or refreshes a cross-surface incident, anchored on the impacted
 * (typically web3) entity. Re-firing updates the evidence and re-opens the
 * incident so it resurfaces on the dashboard. Deduplicated on
 * (entity_id, attack_pattern) — the same unique key every incident uses.
 */
export async function upsertCrossSurfaceIncident(params: {
  anchorEntityId: string;
  attackPattern: CrossSurfacePattern;
  tier: IncidentTier;
  compositeScore: number;
  surface: string;
  triggeredMetrics: TriggeredMetric[];
  corroboratingSignals: unknown[];
}): Promise<Incident> {
  const pool = getPostgresPool();
  const result = await pool.query<IncidentRow>(
    `INSERT INTO incidents (
       entity_id, composite_score, tier, status,
       triggered_metrics, corroborating_signals, surface, attack_pattern
     )
     VALUES ($1, $2, $3, 'open', $4::jsonb, $5::jsonb, $6, $7)
     ON CONFLICT (entity_id, attack_pattern) DO UPDATE SET
       composite_score = EXCLUDED.composite_score,
       tier = EXCLUDED.tier,
       status = 'open',
       resolved_at = NULL,
       triggered_metrics = EXCLUDED.triggered_metrics,
       corroborating_signals = EXCLUDED.corroborating_signals,
       surface = EXCLUDED.surface
     RETURNING
       id, entity_id, NULL::text AS entity_name,
       composite_score, tier, status, triggered_metrics,
       corroborating_signals, surface, attack_pattern,
       created_at, resolved_at`,
    [
      params.anchorEntityId,
      params.compositeScore,
      params.tier,
      JSON.stringify(params.triggeredMetrics),
      JSON.stringify(params.corroboratingSignals),
      params.surface,
      params.attackPattern,
    ],
  );
  const row = result.rows[0];
  if (!row) {
    throw new Error("Failed to upsert cross-surface incident");
  }
  return mapIncident(row);
}

/** Active (open/confirmed) cross-surface incidents, newest first. */
export async function listActiveCrossSurfaceIncidents(): Promise<Incident[]> {
  const pool = getPostgresPool();
  const result = await pool.query<IncidentRow>(
    `SELECT
       i.id, i.entity_id, e.name AS entity_name,
       i.composite_score, i.tier, i.status,
       i.triggered_metrics, i.corroborating_signals,
       i.surface, i.attack_pattern, i.created_at, i.resolved_at
     FROM incidents i
     JOIN entities e ON e.id = i.entity_id
     WHERE i.attack_pattern IN ('CROSS_001', 'CROSS_002')
       AND i.status IN ('open', 'confirmed')
     ORDER BY i.created_at DESC`,
  );
  return result.rows.map(mapIncident);
}

interface EntityRow {
  id: string;
  name: string;
  type: string;
  source: string;
  chain_id: number | null;
  address: string | null;
  config: Record<string, unknown>;
  risk_tier: string;
  historically_compromised: boolean;
  last_active_at: Date | null;
  created_at: Date;
  updated_at: Date;
}

function mapEntity(row: EntityRow): Entity {
  return {
    id: row.id,
    name: row.name,
    type: row.type,
    source: row.source as Entity["source"],
    chain_id: row.chain_id,
    address: row.address,
    config: row.config ?? {},
    risk_tier: row.risk_tier,
    historically_compromised: row.historically_compromised,
    last_active_at: row.last_active_at ? row.last_active_at.toISOString() : null,
    created_at: row.created_at.toISOString(),
    updated_at: row.updated_at.toISOString(),
  };
}

/**
 * Direct graph neighbours of an entity via a specific relationship type and
 * direction. Used to resolve the DEPLOYS_TO bridge (repo -> contract).
 */
export async function findNeighborsByRelationship(params: {
  entityId: string;
  relationshipType: string;
  direction: "out" | "in";
}): Promise<Entity[]> {
  const pool = getPostgresPool();
  const joinCol =
    params.direction === "out" ? "target_entity_id" : "source_entity_id";
  const matchCol =
    params.direction === "out" ? "source_entity_id" : "target_entity_id";
  const result = await pool.query<EntityRow>(
    `SELECT e.*
     FROM entity_relationships r
     JOIN entities e ON e.id = r.${joinCol}
     WHERE r.${matchCol} = $1 AND r.relationship_type = $2`,
    [params.entityId, params.relationshipType],
  );
  return result.rows.map(mapEntity);
}

/** All direct neighbours of an entity (either direction), any relationship. */
export async function findDirectNeighbors(entityId: string): Promise<Entity[]> {
  const pool = getPostgresPool();
  const result = await pool.query<EntityRow>(
    `SELECT DISTINCT e.*
     FROM entity_relationships r
     JOIN entities e
       ON e.id = CASE
                   WHEN r.source_entity_id = $1 THEN r.target_entity_id
                   ELSE r.source_entity_id
                 END
     WHERE r.source_entity_id = $1 OR r.target_entity_id = $1`,
    [entityId],
  );
  return result.rows.map(mapEntity);
}

export interface AnomalyHit {
  timestamp: Date;
  detail: string;
}

/**
 * Most recent non-cross incident on an entity within a window, restricted to a
 * surface prefix (e.g. "web2"). Used to detect a "GitHub anomaly" that precedes
 * a deployment (CROSS_002) or a corroborating incident on the other surface.
 */
export async function getMostRecentIncidentSignal(params: {
  entityId: string;
  withinMinutes: number;
  surfacePrefix?: string;
}): Promise<AnomalyHit | null> {
  const pool = getPostgresPool();
  const surfaceClause = params.surfacePrefix ? `AND surface LIKE $3` : "";
  const values: Array<string | number> = [
    params.entityId,
    params.withinMinutes,
  ];
  if (params.surfacePrefix) {
    values.push(`${params.surfacePrefix}%`);
  }
  const result = await pool.query<{
    created_at: Date;
    attack_pattern: string | null;
    tier: string;
  }>(
    `SELECT created_at, attack_pattern, tier
     FROM incidents
     WHERE entity_id = $1
       AND attack_pattern NOT IN ('CROSS_001', 'CROSS_002')
       AND created_at >= NOW() - ($2::int * INTERVAL '1 minute')
       ${surfaceClause}
     ORDER BY created_at DESC
     LIMIT 1`,
    values,
  );
  const row = result.rows[0];
  if (!row) {
    return null;
  }
  return {
    timestamp: row.created_at,
    detail: `${row.tier} incident${row.attack_pattern ? ` (${row.attack_pattern})` : ""}`,
  };
}

/**
 * Most recent GitHub anomaly *metric* on a repo within a window, as a fallback
 * signal when an incident has not (yet) been raised.
 */
export async function getMostRecentGithubAnomalyMetric(
  entityId: string,
  withinMinutes: number,
): Promise<AnomalyHit | null> {
  const pool = getPostgresPool();
  const result = await pool.query<{ timestamp: Date; metric: string }>(
    `SELECT timestamp, metric
     FROM entity_metrics_history
     WHERE entity_id = $1
       AND metric IN (
         'new_collaborator_added', 'action_workflow_changed',
         'permission_change_frequency'
       )
       AND timestamp >= NOW() - ($2::int * INTERVAL '1 minute')
     ORDER BY timestamp DESC
     LIMIT 1`,
    [entityId, withinMinutes],
  );
  const row = result.rows[0];
  if (!row) {
    return null;
  }
  return { timestamp: row.timestamp, detail: `metric ${row.metric}` };
}

export interface RawEventTimelineRow {
  entity_id: string;
  event_type: string;
  source: string;
  timestamp: Date;
  detail: string;
}

/**
 * Raw events for a set of entities since a cutoff, oldest first, for building
 * the correlated incident timeline.
 */
export async function getRawEventsForEntitiesSince(
  entityIds: string[],
  since: Date,
): Promise<RawEventTimelineRow[]> {
  if (entityIds.length === 0) {
    return [];
  }
  const pool = getPostgresPool();
  const result = await pool.query<{
    entity_id: string;
    event_type: string;
    source: string;
    ts: Date;
  }>(
    `SELECT entity_id, event_type, source,
            COALESCE(event_timestamp, ingest_timestamp) AS ts
     FROM raw_events
     WHERE entity_id = ANY($1::uuid[])
       AND COALESCE(event_timestamp, ingest_timestamp) >= $2
     ORDER BY ts ASC
     LIMIT 100`,
    [entityIds, since],
  );
  return result.rows.map((row) => ({
    entity_id: row.entity_id,
    event_type: row.event_type,
    source: row.source,
    timestamp: row.ts,
    detail: row.event_type,
  }));
}

/**
 * Relationship type joining each consecutive pair on an ordered id path
 * (either direction). Returns one entry per gap; "?" when no direct edge.
 */
export async function getRelationshipTypesAlongPath(
  orderedIds: string[],
): Promise<string[]> {
  if (orderedIds.length < 2) {
    return [];
  }
  const pool = getPostgresPool();
  const types: string[] = [];
  for (let i = 0; i < orderedIds.length - 1; i += 1) {
    const a = orderedIds[i];
    const b = orderedIds[i + 1];
    const result = await pool.query<{ relationship_type: string }>(
      `SELECT relationship_type FROM entity_relationships
       WHERE (source_entity_id = $1 AND target_entity_id = $2)
          OR (source_entity_id = $2 AND target_entity_id = $1)
       LIMIT 1`,
      [a, b],
    );
    types.push(result.rows[0]?.relationship_type ?? "?");
  }
  return types;
}
