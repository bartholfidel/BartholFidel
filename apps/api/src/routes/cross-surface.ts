import type {
  ApiErrorResponse,
  ApiSuccessResponse,
  CrossSurfaceAlert,
  Incident,
  RecordDeploymentBody,
  RecordDeploymentResult,
  SimulateGithubAnomalyBody,
} from "@bartholfidel/shared";
import { Router, type Request, type Response } from "express";
import { evaluateSupplyChain001 } from "../alerts/supply-chain.js";
import {
  evaluateCrossSurface001,
  evaluateCrossSurface002ForDeployment,
} from "../alerts/cross-surface.js";
import { getEntityById } from "../repositories/entities.repository.js";
import { listActiveCrossSurfaceIncidents } from "../repositories/cross-surface.repository.js";
import {
  insertEntityMetric,
  insertRawEventIfNew,
} from "../repositories/ingestion.repository.js";
import { buildCrossSurfaceAlert } from "../services/cross-surface.evidence.js";

export const crossSurfaceRouter = Router();

/**
 * GET /api/cross-surface/alerts — active cross-surface incidents as compact
 * alert descriptors for the graph page (red pulsing path + banner).
 */
crossSurfaceRouter.get(
  "/cross-surface/alerts",
  async (
    _req: Request,
    res: Response<ApiSuccessResponse<CrossSurfaceAlert[]> | ApiErrorResponse>,
  ) => {
    try {
      const incidents = await listActiveCrossSurfaceIncidents();
      const alerts = (
        await Promise.all(incidents.map((i) => buildCrossSurfaceAlert(i)))
      ).filter((a): a is CrossSurfaceAlert => a !== null);
      res.json({ success: true, data: alerts });
    } catch (error) {
      console.error("[cross-surface] alerts failed:", error);
      res
        .status(500)
        .json({ success: false, error: "Failed to load cross-surface alerts" });
    }
  },
);

/**
 * POST /api/cross-surface/github-anomaly — simulate a GitHub anomaly on a repo.
 *
 * Records the anomaly metrics and runs the existing supply-chain rule so a real
 * GitHub incident is raised, then evaluates CROSS_001. Provided because the demo
 * needs a repeatable way to inject a web2 anomaly (the live GitHub poller/webhook
 * requires real GitHub traffic).
 */
crossSurfaceRouter.post(
  "/cross-surface/github-anomaly",
  async (
    req: Request<unknown, unknown, Partial<SimulateGithubAnomalyBody>>,
    res: Response<ApiSuccessResponse<{ entity_id: string }> | ApiErrorResponse>,
  ) => {
    const entityId = req.body?.entity_id;
    if (typeof entityId !== "string" || entityId.length === 0) {
      res.status(400).json({ success: false, error: "entity_id is required" });
      return;
    }

    try {
      const entity = await getEntityById(entityId);
      if (!entity) {
        res.status(404).json({ success: false, error: "Entity not found" });
        return;
      }
      if (entity.source !== "web2" || entity.type !== "github_repo") {
        res.status(400).json({
          success: false,
          error: "github-anomaly requires a web2 github_repo entity",
        });
        return;
      }

      const now = new Date();
      await insertRawEventIfNew({
        entityId,
        eventType: "github_simulated_anomaly",
        source: "web2",
        eventTimestamp: now,
        payload: {
          simulated: true,
          at: now.toISOString(),
          reason: "new_collaborator_added + action_workflow_changed",
        },
      });
      // Two correlated GitHub signals within 24h → SUPPLY_CHAIN_001 (warning).
      await insertEntityMetric({
        entityId,
        metric: "new_collaborator_added",
        value: 1,
        timestamp: now,
      });
      await insertEntityMetric({
        entityId,
        metric: "action_workflow_changed",
        value: 1,
        timestamp: now,
      });
      // Best-effort: raising SUPPLY_CHAIN_001 can hit the (entity, pattern)
      // uniqueness constraint on a repeat run — the metrics above are what
      // CROSS_002 keys on, so a duplicate here must not fail the request.
      await evaluateSupplyChain001(entityId).catch((error: unknown) => {
        console.warn(
          "[cross-surface] supply-chain escalation skipped:",
          error instanceof Error ? error.message : error,
        );
      });
      await evaluateCrossSurface001(entityId);

      res.status(201).json({ success: true, data: { entity_id: entityId } });
    } catch (error) {
      console.error("[cross-surface] github-anomaly failed:", error);
      res
        .status(500)
        .json({ success: false, error: "Failed to simulate GitHub anomaly" });
    }
  },
);

/**
 * POST /api/cross-surface/deployment — record a deployment to a watched contract.
 *
 * This is the ingestion hook for a contract deployment/upgrade. A real on-chain
 * detector or the Week 8 demo both call it; recording the event immediately
 * evaluates CROSS_002 (compromise → deployment within 4h).
 */
crossSurfaceRouter.post(
  "/cross-surface/deployment",
  async (
    req: Request<unknown, unknown, Partial<RecordDeploymentBody>>,
    res: Response<ApiSuccessResponse<RecordDeploymentResult> | ApiErrorResponse>,
  ) => {
    const entityId = req.body?.entity_id;
    if (typeof entityId !== "string" || entityId.length === 0) {
      res.status(400).json({ success: false, error: "entity_id is required" });
      return;
    }
    const txHash =
      typeof req.body?.tx_hash === "string" ? req.body.tx_hash : undefined;
    const deployer =
      typeof req.body?.deployer === "string" ? req.body.deployer : undefined;

    try {
      const contract = await getEntityById(entityId);
      if (!contract) {
        res.status(404).json({ success: false, error: "Entity not found" });
        return;
      }
      if (contract.source !== "web3") {
        res.status(400).json({
          success: false,
          error: "deployment must target a web3 entity (e.g. smart_contract)",
        });
        return;
      }

      const now = new Date();
      await insertRawEventIfNew({
        entityId,
        eventType: "web3_contract_deployment",
        source: "web3",
        eventTimestamp: now,
        payload: {
          at: now.toISOString(),
          tx_hash: txHash ?? null,
          deployer: deployer ?? null,
        },
      });

      const crossIncident: Incident | null =
        await evaluateCrossSurface002ForDeployment({
          contract,
          deploymentTimestamp: now,
          txHash,
          deployer,
        });

      res.status(201).json({
        success: true,
        data: { recorded: true, cross_incident: crossIncident },
      });
    } catch (error) {
      console.error("[cross-surface] deployment failed:", error);
      res
        .status(500)
        .json({ success: false, error: "Failed to record deployment" });
    }
  },
);
