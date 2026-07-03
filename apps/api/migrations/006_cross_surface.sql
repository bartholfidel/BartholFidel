-- Week 8: cross-surface incident correlation (CROSS_001 / CROSS_002)
--
-- No new tables are required: a cross-surface incident is an ordinary row in
-- `incidents`, anchored on the impacted web3 entity, with attack_pattern
-- 'CROSS_001' or 'CROSS_002' and the full evidence chain (both entities, the
-- correlated timeline) stored in `corroborating_signals`. The web2<->web3
-- bridge is an entity_relationships edge of type 'DEPLOYS_TO'
-- (github_repo -> smart_contract); relationship_type is already a free varchar.
--
-- We only add indexes that the cross-surface lookups rely on.

BEGIN;

-- Fast lookup of active cross-surface incidents for the graph alert banner
-- (WHERE attack_pattern IN ('CROSS_001','CROSS_002') AND status IN (...)).
CREATE INDEX IF NOT EXISTS idx_incidents_attack_pattern
  ON incidents (attack_pattern);

-- Filtering incidents by entity + recency drives CROSS_002's "GitHub anomaly
-- within the prior N hours" and CROSS_001's connected-surface window.
CREATE INDEX IF NOT EXISTS idx_incidents_entity_created
  ON incidents (entity_id, created_at DESC);

-- Timeline assembly reads raw_events for the implicated entities by time.
CREATE INDEX IF NOT EXISTS idx_raw_events_entity_event_time
  ON raw_events (entity_id, event_timestamp DESC);

COMMIT;
