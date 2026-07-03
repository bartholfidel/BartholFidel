import type {
  CrossSurfacePattern,
  CrossSurfaceTimelineEntry,
  Entity,
  Incident,
  TriggeredMetric,
} from "@bartholfidel/shared";
import { getEntityById } from "../repositories/entities.repository.js";
import {
  findDirectNeighbors,
  findNeighborsByRelationship,
  getMostRecentGithubAnomalyMetric,
  getMostRecentIncidentSignal,
  upsertCrossSurfaceIncident,
} from "../repositories/cross-surface.repository.js";

/** CROSS_002: a deployment must follow the GitHub anomaly within this window. */
export const CROSS_002_WINDOW_HOURS = 4;
/** CROSS_001: connected-surface incidents must co-occur within this window. */
export const CROSS_001_WINDOW_HOURS = 24;

const DEPLOYS_TO = "DEPLOYS_TO";
const CROSS_SURFACE_LABEL = "cross-surface";

function surfaceLabel(entity: Entity): string {
  return `${entity.source}/${entity.type}`;
}

function syntheticMetric(
  metric: string,
  detail: string,
  severity: TriggeredMetric["severity"],
): TriggeredMetric {
  return {
    metric,
    z_score: 0,
    observed_value: 1,
    baseline_mean: null,
    baseline_std_dev: null,
    severity,
    timestamp: new Date().toISOString(),
  };
}

/**
 * Assembles the `corroborating_signals` payload persisted with a cross-surface
 * incident. The relationship path itself is recomputed from Neo4j when the
 * evidence chain is requested, so only the endpoints + timeline are stored here.
 */
function buildCorroboratingSignal(params: {
  rule: CrossSurfacePattern;
  windowHours: number;
  web2: Entity;
  web3: Entity;
  timeline: CrossSurfaceTimelineEntry[];
}): Record<string, unknown> {
  return {
    rule: params.rule,
    window_hours: params.windowHours,
    web2_entity_id: params.web2.id,
    web2_entity_name: params.web2.name,
    web2_surface: surfaceLabel(params.web2),
    web3_entity_id: params.web3.id,
    web3_entity_name: params.web3.name,
    web3_surface: surfaceLabel(params.web3),
    timeline: params.timeline.slice().sort((a, b) =>
      a.timestamp.localeCompare(b.timestamp),
    ),
  };
}

/**
 * CROSS_002 — compromise → deployment (CRITICAL).
 *
 * Fired when a deployment lands on a contract that a GitHub repo DEPLOYS_TO,
 * and that repo had a GitHub anomaly within the prior {@link CROSS_002_WINDOW_HOURS}.
 * The classic "attacker poisons the source repo, then ships it on-chain" chain.
 *
 * Returns the incident it raised (the most recent, if several repos qualify),
 * or null when no linked repo shows a recent anomaly.
 */
export async function evaluateCrossSurface002ForDeployment(params: {
  contract: Entity;
  deploymentTimestamp: Date;
  txHash?: string;
  deployer?: string;
}): Promise<Incident | null> {
  const { contract } = params;

  // Repos whose code deploys to this contract (DEPLOYS_TO: repo -> contract).
  const repos = await findNeighborsByRelationship({
    entityId: contract.id,
    relationshipType: DEPLOYS_TO,
    direction: "in",
  });
  if (repos.length === 0) {
    return null;
  }

  const windowMinutes = CROSS_002_WINDOW_HOURS * 60;
  let raised: Incident | null = null;

  for (const repo of repos) {
    // A "GitHub anomaly" = a recent web2 incident on the repo, or (fallback) a
    // recent GitHub anomaly metric if no incident was escalated.
    const anomaly =
      (await getMostRecentIncidentSignal({
        entityId: repo.id,
        withinMinutes: windowMinutes,
        surfacePrefix: "web2",
      })) ?? (await getMostRecentGithubAnomalyMetric(repo.id, windowMinutes));

    if (!anomaly) {
      continue;
    }
    // Ordering ("compromise, then ship") is enforced by the recency window
    // above: the anomaly lookup is backward-looking from the DB clock
    // (NOW() - window), so a matched anomaly already precedes this deployment
    // event. We deliberately avoid comparing the anomaly's DB timestamp against
    // a caller-supplied deployment timestamp — those come from different clocks
    // (DB vs Node vs on-chain block time) and skew would cause false negatives.

    const deployDetail = params.txHash
      ? `Deployment ${params.txHash}${params.deployer ? ` by ${params.deployer}` : ""}`
      : "Contract deployment detected";

    const timeline: CrossSurfaceTimelineEntry[] = [
      {
        timestamp: anomaly.timestamp.toISOString(),
        surface: surfaceLabel(repo),
        entity_id: repo.id,
        entity_name: repo.name,
        kind: "github_anomaly",
        detail: `GitHub anomaly: ${anomaly.detail}`,
      },
      {
        timestamp: params.deploymentTimestamp.toISOString(),
        surface: surfaceLabel(contract),
        entity_id: contract.id,
        entity_name: contract.name,
        kind: "contract_deployment",
        detail: deployDetail,
      },
    ];

    const incident = await upsertCrossSurfaceIncident({
      anchorEntityId: contract.id,
      attackPattern: "CROSS_002",
      tier: "critical",
      compositeScore: 0.97,
      surface: CROSS_SURFACE_LABEL,
      triggeredMetrics: [
        syntheticMetric(
          "cross_surface_compromise_to_deployment",
          deployDetail,
          "critical",
        ),
      ],
      corroboratingSignals: [
        buildCorroboratingSignal({
          rule: "CROSS_002",
          windowHours: CROSS_002_WINDOW_HOURS,
          web2: repo,
          web3: contract,
          timeline,
        }),
      ],
    });

    console.log(
      `[cross-surface] CROSS_002 fired: ${repo.name} (anomaly) -> ${contract.name} (deploy) incident=${incident.id}`,
    );
    raised = incident;
  }

  return raised;
}

/**
 * CROSS_001 — connected-surface correlation (WARNING).
 *
 * Fired when the entity that just raised an incident is graph-connected to an
 * entity on the *other* surface that also has an active incident within
 * {@link CROSS_001_WINDOW_HOURS}. Anchored on the web3 side of the pair.
 *
 * Best-effort: called after domain incidents are created; never throws into the
 * caller. Skips cross-surface incidents so it cannot chain off its own output.
 */
export async function evaluateCrossSurface001(entityId: string): Promise<void> {
  try {
    const entity = await getEntityById(entityId);
    if (!entity) {
      return;
    }

    const neighbors = await findDirectNeighbors(entityId);
    const windowMinutes = CROSS_001_WINDOW_HOURS * 60;

    for (const neighbor of neighbors) {
      // Only correlate across surfaces (web2 <-> web3).
      if (neighbor.source === entity.source) {
        continue;
      }

      const neighborSignal = await getMostRecentIncidentSignal({
        entityId: neighbor.id,
        withinMinutes: windowMinutes,
      });
      if (!neighborSignal) {
        continue;
      }

      const selfSignal = await getMostRecentIncidentSignal({
        entityId: entity.id,
        withinMinutes: windowMinutes,
      });
      if (!selfSignal) {
        continue;
      }

      const web2 = entity.source === "web2" ? entity : neighbor;
      const web3 = entity.source === "web3" ? entity : neighbor;
      const web2Signal = entity.source === "web2" ? selfSignal : neighborSignal;
      const web3Signal = entity.source === "web3" ? selfSignal : neighborSignal;

      const timeline: CrossSurfaceTimelineEntry[] = [
        {
          timestamp: web2Signal.timestamp.toISOString(),
          surface: surfaceLabel(web2),
          entity_id: web2.id,
          entity_name: web2.name,
          kind: "incident",
          detail: `Web2 ${web2Signal.detail}`,
        },
        {
          timestamp: web3Signal.timestamp.toISOString(),
          surface: surfaceLabel(web3),
          entity_id: web3.id,
          entity_name: web3.name,
          kind: "incident",
          detail: `Web3 ${web3Signal.detail}`,
        },
      ];

      const incident = await upsertCrossSurfaceIncident({
        anchorEntityId: web3.id,
        attackPattern: "CROSS_001",
        tier: "warning",
        compositeScore: 0.7,
        surface: CROSS_SURFACE_LABEL,
        triggeredMetrics: [
          syntheticMetric(
            "cross_surface_connected_incidents",
            `${web2.name} <-> ${web3.name}`,
            "high",
          ),
        ],
        corroboratingSignals: [
          buildCorroboratingSignal({
            rule: "CROSS_001",
            windowHours: CROSS_001_WINDOW_HOURS,
            web2,
            web3,
            timeline,
          }),
        ],
      });

      console.log(
        `[cross-surface] CROSS_001 fired: ${web2.name} <-> ${web3.name} incident=${incident.id}`,
      );
    }
  } catch (error) {
    console.error("[cross-surface] CROSS_001 evaluation failed:", error);
  }
}
