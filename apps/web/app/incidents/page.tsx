"use client";

import type {
  CrossSurfaceEvidence,
  Incident,
  RawPayloadSummary,
} from "@bartholfidel/shared";
import { isCrossSurfacePattern } from "@bartholfidel/shared";
import Link from "next/link";
import { Fragment, useCallback, useEffect, useState } from "react";
import {
  fetchIncidentEvidence,
  fetchIncidentPayload,
  fetchIncidents,
  updateIncidentStatus,
} from "@/lib/api";

function formatAge(iso: string): string {
  const ms = Date.now() - new Date(iso).getTime();
  const minutes = Math.floor(ms / 60000);
  if (minutes < 60) {
    return `${minutes}m ago`;
  }
  const hours = Math.floor(minutes / 60);
  if (hours < 24) {
    return `${hours}h ago`;
  }
  const days = Math.floor(hours / 24);
  return `${days}d ago`;
}

function tierRowClass(tier: string): string {
  switch (tier) {
    case "critical":
      return "border-l-4 border-l-red-500";
    case "warning":
      return "border-l-4 border-l-amber-500";
    default:
      return "border-l-4 border-l-blue-500";
  }
}

function tierBadgeClass(tier: string): string {
  switch (tier) {
    case "critical":
      return "text-red-400 bg-red-400/10 border-red-400/30";
    case "warning":
      return "text-amber-400 bg-amber-400/10 border-amber-400/30";
    default:
      return "text-blue-400 bg-blue-400/10 border-blue-400/30";
  }
}

function EvidenceChain({
  evidence,
}: {
  evidence: CrossSurfaceEvidence | null | undefined;
}): JSX.Element {
  if (evidence === undefined) {
    return (
      <p className="rounded border border-surface-border bg-surface p-3 text-xs text-gray-500">
        Loading evidence chain…
      </p>
    );
  }
  if (evidence === null) {
    return (
      <p className="rounded border border-surface-border bg-surface p-3 text-xs text-gray-500">
        Evidence chain unavailable.
      </p>
    );
  }

  return (
    <div className="mb-6 rounded-lg border border-red-500/30 bg-red-500/5 p-4">
      <h3 className="mb-3 flex items-center gap-2 font-mono text-xs uppercase text-red-400">
        <span className="h-2 w-2 rounded-full bg-red-500" />
        Cross-Surface Evidence · {evidence.rule}
      </h3>

      {/* Entities implicated on each surface */}
      <div className="mb-4 grid gap-3 sm:grid-cols-2">
        {evidence.participants.map((p) => (
          <div
            key={p.entity.id}
            className="rounded border border-surface-border bg-surface px-3 py-2"
          >
            <p className="font-mono text-[10px] uppercase tracking-wide text-gray-500">
              {p.role} · {p.surface}
            </p>
            <Link
              href={`/entities/${p.entity.id}`}
              className="text-sm font-medium text-white hover:text-accent"
            >
              {p.entity.name}
            </Link>
            {p.entity.address && (
              <p className="break-all font-mono text-[10px] text-gray-500">
                {p.entity.address}
              </p>
            )}
          </div>
        ))}
      </div>

      {/* Relationship path from Neo4j */}
      <div className="mb-4">
        <p className="mb-1 font-mono text-[10px] uppercase tracking-wide text-gray-500">
          Relationship path (Neo4j)
        </p>
        <p className="flex flex-wrap items-center gap-1.5 font-mono text-xs text-gray-300">
          {evidence.path.map((node, i) => (
            <Fragment key={node.id}>
              <span className="rounded bg-surface px-2 py-0.5 text-white">
                {node.name}
              </span>
              {i < evidence.path.length - 1 && (
                <span className="text-red-400">
                  ─{evidence.path_edges[i] ?? "?"}→
                </span>
              )}
            </Fragment>
          ))}
        </p>
      </div>

      {/* Chronological timeline */}
      <div>
        <p className="mb-1 font-mono text-[10px] uppercase tracking-wide text-gray-500">
          Timeline
        </p>
        <ol className="space-y-1.5 border-l border-red-500/30 pl-4">
          {evidence.timeline.map((entry, i) => (
            <li key={`${entry.timestamp}-${i}`} className="relative text-xs">
              <span className="absolute -left-[21px] top-1 h-2 w-2 rounded-full bg-red-500" />
              <span className="font-mono text-gray-500">
                {new Date(entry.timestamp).toLocaleString()}
              </span>{" "}
              <span className="font-mono text-[10px] uppercase text-red-400">
                {entry.surface}
              </span>
              <span className="block text-gray-300">{entry.detail}</span>
            </li>
          ))}
        </ol>
      </div>
    </div>
  );
}

export default function IncidentsPage(): JSX.Element {
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [payloads, setPayloads] = useState<Record<string, RawPayloadSummary | null>>({});
  const [evidence, setEvidence] = useState<
    Record<string, CrossSurfaceEvidence | null>
  >({});
  const [updatingId, setUpdatingId] = useState<string | null>(null);

  const loadIncidents = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await fetchIncidents();
      setIncidents(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load incidents");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadIncidents();
  }, [loadIncidents]);

  async function toggleExpand(incident: Incident): Promise<void> {
    if (expandedId === incident.id) {
      setExpandedId(null);
      return;
    }
    setExpandedId(incident.id);
    if (!(incident.id in payloads)) {
      try {
        const summary = await fetchIncidentPayload(incident.id);
        setPayloads((prev) => ({ ...prev, [incident.id]: summary }));
      } catch {
        setPayloads((prev) => ({ ...prev, [incident.id]: null }));
      }
    }
    if (
      isCrossSurfacePattern(incident.attack_pattern) &&
      !(incident.id in evidence)
    ) {
      try {
        const chain = await fetchIncidentEvidence(incident.id);
        setEvidence((prev) => ({ ...prev, [incident.id]: chain }));
      } catch {
        setEvidence((prev) => ({ ...prev, [incident.id]: null }));
      }
    }
  }

  async function handleStatus(
    incidentId: string,
    action: "confirm" | "false_positive",
  ): Promise<void> {
    setUpdatingId(incidentId);
    try {
      await updateIncidentStatus(incidentId, action);
      await loadIncidents();
      setExpandedId(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update incident");
    } finally {
      setUpdatingId(null);
    }
  }

  return (
    <main className="min-h-screen px-6 py-10">
      <div className="mx-auto max-w-6xl">
        <header className="mb-10">
          <Link
            href="/dashboard"
            className="mb-2 inline-block font-mono text-xs uppercase tracking-widest text-accent hover:text-accent-muted"
          >
            ← Dashboard
          </Link>
          <p className="font-mono text-xs uppercase tracking-[0.3em] text-accent">
            Threat Incidents
          </p>
          <h1 className="text-3xl font-semibold text-white">BartholFidel</h1>
          <p className="mt-1 text-sm text-gray-400">
            Correlated anomalies escalated from baseline scoring
          </p>
        </header>

        {error && (
          <p className="mb-4 rounded-lg border border-status-offline/30 bg-status-offline/10 px-4 py-3 text-sm text-status-offline">
            {error}
          </p>
        )}

        <div className="overflow-hidden rounded-xl border border-surface-border bg-surface-raised">
          {loading ? (
            <p className="p-8 text-center text-gray-400">Loading incidents…</p>
          ) : incidents.length === 0 ? (
            <p className="p-8 text-center text-gray-400">
              No incidents detected. BartholFidel is watching.
            </p>
          ) : (
            <table className="w-full text-left text-sm">
              <thead>
                <tr className="border-b border-surface-border bg-surface/50 font-mono text-xs uppercase tracking-wide text-gray-500">
                  <th className="px-4 py-3">Entity</th>
                  <th className="px-4 py-3">Surface</th>
                  <th className="px-4 py-3">Tier</th>
                  <th className="px-4 py-3">Score</th>
                  <th className="px-4 py-3">Attack Pattern</th>
                  <th className="px-4 py-3">Age</th>
                  <th className="px-4 py-3">Status</th>
                </tr>
              </thead>
              <tbody>
                {incidents.map((incident) => (
                  <Fragment key={incident.id}>
                    <tr
                      onClick={() => void toggleExpand(incident)}
                      className={`cursor-pointer border-b border-surface-border/60 hover:bg-surface/40 ${tierRowClass(incident.tier)}`}
                    >
                      <td className="px-4 py-3 font-medium text-white">
                        {incident.entity_name ?? incident.entity_id.slice(0, 8)}
                      </td>
                      <td className="px-4 py-3 font-mono text-xs text-gray-400">
                        {incident.surface}
                      </td>
                      <td className="px-4 py-3">
                        <span
                          className={`inline-block rounded border px-2 py-0.5 text-xs font-medium uppercase ${tierBadgeClass(incident.tier)}`}
                        >
                          {incident.tier}
                        </span>
                      </td>
                      <td className="px-4 py-3 font-mono text-gray-200">
                        {incident.composite_score.toFixed(3)}
                      </td>
                      <td className="px-4 py-3 text-gray-400">
                        {incident.attack_pattern ?? "—"}
                      </td>
                      <td className="px-4 py-3 text-gray-400">
                        {formatAge(incident.created_at)}
                      </td>
                      <td className="px-4 py-3 capitalize text-gray-300">
                        {incident.status.replace("_", " ")}
                      </td>
                    </tr>
                    {expandedId === incident.id && (
                      <tr key={`${incident.id}-detail`} className="bg-surface/30">
                        <td colSpan={7} className="px-6 py-5">
                          {isCrossSurfacePattern(incident.attack_pattern) && (
                            <EvidenceChain evidence={evidence[incident.id]} />
                          )}
                          <div className="grid gap-6 lg:grid-cols-2">
                            <div>
                              <h3 className="mb-2 font-mono text-xs uppercase text-gray-500">
                                Triggered Metrics
                              </h3>
                              <ul className="space-y-2">
                                {incident.triggered_metrics.map((m) => (
                                  <li
                                    key={`${m.metric}-${m.timestamp}`}
                                    className="rounded border border-surface-border bg-surface px-3 py-2 font-mono text-xs"
                                  >
                                    <span className="text-accent">{m.metric}</span>
                                    <span className="text-gray-500"> · z=</span>
                                    <span className="text-white">{m.z_score}</span>
                                    <span className="text-gray-500">
                                      {" "}
                                      · observed={m.observed_value}
                                    </span>
                                  </li>
                                ))}
                              </ul>
                            </div>
                            <div>
                              <h3 className="mb-2 font-mono text-xs uppercase text-gray-500">
                                Raw Payload Summary
                              </h3>
                              <pre className="max-h-40 overflow-auto rounded border border-surface-border bg-surface p-3 font-mono text-xs text-gray-400">
                                {payloads[incident.id]
                                  ? JSON.stringify(payloads[incident.id], null, 2)
                                  : "Loading…"}
                              </pre>
                            </div>
                          </div>
                          <div className="mt-4 flex gap-3">
                            <button
                              type="button"
                              disabled={updatingId === incident.id}
                              onClick={(e) => {
                                e.stopPropagation();
                                void handleStatus(incident.id, "confirm");
                              }}
                              className="rounded-lg border border-status-online/40 bg-status-online/10 px-4 py-2 text-sm text-status-online hover:bg-status-online/20 disabled:opacity-50"
                            >
                              Confirm
                            </button>
                            <button
                              type="button"
                              disabled={updatingId === incident.id}
                              onClick={(e) => {
                                e.stopPropagation();
                                void handleStatus(incident.id, "false_positive");
                              }}
                              className="rounded-lg border border-gray-600 bg-surface px-4 py-2 text-sm text-gray-300 hover:bg-surface-border disabled:opacity-50"
                            >
                              False Positive
                            </button>
                          </div>
                        </td>
                      </tr>
                    )}
                  </Fragment>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>
    </main>
  );
}
