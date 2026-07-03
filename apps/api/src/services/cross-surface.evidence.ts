import type {
  CrossSurfaceAlert,
  CrossSurfaceEvidence,
  CrossSurfaceParticipant,
  CrossSurfacePattern,
  CrossSurfaceTimelineEntry,
  Entity,
  Incident,
} from "@bartholfidel/shared";
import { isCrossSurfacePattern } from "@bartholfidel/shared";
import { getDriver, shortestPathEntityIds } from "../db/neo4j.js";
import {
  getEntitiesByIds,
  getEntityById,
} from "../repositories/entities.repository.js";
import { getRelationshipTypesAlongPath } from "../repositories/cross-surface.repository.js";

/** Shape of the object stored in a cross-surface incident's corroborating_signals. */
interface StoredSignal {
  rule?: string;
  window_hours?: number;
  web2_entity_id?: string;
  web2_entity_name?: string;
  web2_surface?: string;
  web3_entity_id?: string;
  web3_entity_name?: string;
  web3_surface?: string;
  timeline?: CrossSurfaceTimelineEntry[];
}

function readStoredSignal(incident: Incident): StoredSignal | null {
  const raw = incident.corroborating_signals?.[0];
  if (typeof raw !== "object" || raw === null) {
    return null;
  }
  return raw as StoredSignal;
}

/** True when the Neo4j driver is connected. */
function neo4jAvailable(): boolean {
  try {
    getDriver();
    return true;
  } catch {
    return false;
  }
}

/**
 * Ordered entity ids along the relationship path between the two implicated
 * entities. Uses Neo4j when available (as the spec requires), falling back to
 * the direct two-node path so evidence still renders without a graph DB.
 */
async function resolvePathIds(web2Id: string, web3Id: string): Promise<string[]> {
  if (neo4jAvailable()) {
    try {
      const ids = await shortestPathEntityIds(web2Id, web3Id);
      if (ids.length >= 2) {
        return ids;
      }
    } catch (error) {
      console.error("[cross-surface] neo4j path lookup failed:", error);
    }
  }
  return [web2Id, web3Id];
}

/**
 * Builds the full evidence chain for a cross-surface incident: the entities on
 * each surface, the Neo4j relationship path between them, and the chronological
 * timeline of correlated events.
 */
export async function buildCrossSurfaceEvidence(
  incident: Incident,
): Promise<CrossSurfaceEvidence | null> {
  if (!isCrossSurfacePattern(incident.attack_pattern)) {
    return null;
  }
  const signal = readStoredSignal(incident);
  if (!signal?.web2_entity_id || !signal.web3_entity_id) {
    return null;
  }

  const [web2Entity, web3Entity] = await Promise.all([
    getEntityById(signal.web2_entity_id),
    getEntityById(signal.web3_entity_id),
  ]);

  const participants: CrossSurfaceParticipant[] = [];
  if (web2Entity) {
    participants.push({
      role: "web2",
      surface: signal.web2_surface ?? `${web2Entity.source}/${web2Entity.type}`,
      entity: web2Entity,
    });
  }
  if (web3Entity) {
    participants.push({
      role: "web3",
      surface: signal.web3_surface ?? `${web3Entity.source}/${web3Entity.type}`,
      entity: web3Entity,
    });
  }

  const pathIds = await resolvePathIds(
    signal.web2_entity_id,
    signal.web3_entity_id,
  );
  const hydrated = await getEntitiesByIds(pathIds);
  const byId = new Map(hydrated.map((e) => [e.id, e]));
  const path: Entity[] = pathIds
    .map((id) => byId.get(id))
    .filter((e): e is Entity => Boolean(e));
  const pathEdges = await getRelationshipTypesAlongPath(pathIds);

  const timeline = (signal.timeline ?? [])
    .slice()
    .sort((a, b) => a.timestamp.localeCompare(b.timestamp));

  return {
    incident_id: incident.id,
    rule: incident.attack_pattern as CrossSurfacePattern,
    tier: incident.tier,
    status: incident.status,
    created_at: incident.created_at,
    participants,
    path,
    path_edges: pathEdges,
    timeline,
  };
}

/**
 * Compact alert descriptor for the graph page: the implicated node ids (path)
 * plus the two endpoints, used to draw the pulsing red path and banner.
 */
export async function buildCrossSurfaceAlert(
  incident: Incident,
): Promise<CrossSurfaceAlert | null> {
  if (!isCrossSurfacePattern(incident.attack_pattern)) {
    return null;
  }
  const signal = readStoredSignal(incident);
  if (!signal?.web2_entity_id || !signal.web3_entity_id) {
    return null;
  }

  const nodeIds = await resolvePathIds(
    signal.web2_entity_id,
    signal.web3_entity_id,
  );

  return {
    incident_id: incident.id,
    rule: incident.attack_pattern as CrossSurfacePattern,
    tier: incident.tier,
    status: incident.status,
    created_at: incident.created_at,
    node_ids: nodeIds,
    web2_entity_id: signal.web2_entity_id,
    web2_entity_name: signal.web2_entity_name ?? "",
    web3_entity_id: signal.web3_entity_id,
    web3_entity_name: signal.web3_entity_name ?? "",
  };
}
