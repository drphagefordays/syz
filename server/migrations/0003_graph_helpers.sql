-- Syz v3 Milestone M2: Cross-circle SECURITY DEFINER graph helpers.
-- Allows syz_app to enforce unified cycle detection, recompute readiness across
-- restricted circles, and detect unreadable upstream nodes during cloning
-- WITHOUT exposing restricted titles, payload_ct, circle_id, or raw UUIDs.

CREATE OR REPLACE FUNCTION syz_would_create_cycle(
  p_space_id uuid,
  p_upstream uuid,
  p_downstream uuid
) RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  v_found boolean;
BEGIN
  IF NOT syz_is_active_member(p_space_id, syz_current_user_id()) THEN
    RAISE EXCEPTION 'FORBIDDEN' USING ERRCODE = '42501';
  END IF;

  IF p_upstream = p_downstream THEN
    RETURN true;
  END IF;

  WITH RECURSIVE unified_edges AS (
    SELECT ge.upstream_goal_id AS src, ge.downstream_goal_id AS dst
    FROM goal_edges ge
    JOIN goals gu ON gu.id = ge.upstream_goal_id AND gu.deleted_at IS NULL
    JOIN goals gd ON gd.id = ge.downstream_goal_id AND gd.deleted_at IS NULL
    WHERE ge.space_id = p_space_id
      AND ge.edge_type IN ('feeds', 'depends_on')
    UNION
    SELECT r.produced_by_goal_id AS src, m.goal_id AS dst
    FROM resources r
    JOIN goals gu ON gu.id = r.produced_by_goal_id AND gu.deleted_at IS NULL
    JOIN method_resource_requirements mrr ON mrr.resource_id = r.id AND mrr.is_required = true
    JOIN methods m ON m.id = mrr.method_id AND m.status = 'active_required' AND m.deleted_at IS NULL
    JOIN goals gd ON gd.id = m.goal_id AND gd.deleted_at IS NULL
    WHERE r.space_id = p_space_id
      AND r.deleted_at IS NULL
      AND r.produced_by_goal_id IS NOT NULL
  ),
  reachable(node_id) AS (
    SELECT p_downstream
    UNION
    SELECT ue.dst FROM unified_edges ue
    JOIN reachable rc ON ue.src = rc.node_id
  )
  SELECT EXISTS (SELECT 1 FROM reachable WHERE node_id = p_upstream) INTO v_found;

  RETURN COALESCE(v_found, false);
END;
$$;

CREATE OR REPLACE FUNCTION syz_has_unreadable_upstream(
  p_space_id uuid,
  p_goal_id uuid,
  p_visible_ids uuid[]
) RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  v_has boolean;
BEGIN
  IF NOT syz_is_active_member(p_space_id, syz_current_user_id()) THEN
    RAISE EXCEPTION 'FORBIDDEN' USING ERRCODE = '42501';
  END IF;

  WITH RECURSIVE unified_rev AS (
    SELECT ge.downstream_goal_id AS dst, ge.upstream_goal_id AS src
    FROM goal_edges ge
    JOIN goals gu ON gu.id = ge.upstream_goal_id AND gu.deleted_at IS NULL
    JOIN goals gd ON gd.id = ge.downstream_goal_id AND gd.deleted_at IS NULL
    WHERE ge.space_id = p_space_id
      AND ge.edge_type IN ('feeds', 'depends_on')
    UNION
    SELECT m.goal_id AS dst, r.produced_by_goal_id AS src
    FROM resources r
    JOIN goals gu ON gu.id = r.produced_by_goal_id AND gu.deleted_at IS NULL
    JOIN method_resource_requirements mrr ON mrr.resource_id = r.id AND mrr.is_required = true
    JOIN methods m ON m.id = mrr.method_id AND m.status = 'active_required' AND m.deleted_at IS NULL
    JOIN goals gd ON gd.id = m.goal_id AND gd.deleted_at IS NULL
    WHERE r.space_id = p_space_id
      AND r.deleted_at IS NULL
      AND r.produced_by_goal_id IS NOT NULL
  ),
  ancestors(node_id) AS (
    SELECT ur.src FROM unified_rev ur WHERE ur.dst = p_goal_id
    UNION
    SELECT ur.src FROM unified_rev ur
    JOIN ancestors a ON ur.dst = a.node_id
  )
  SELECT EXISTS (
    SELECT 1 FROM ancestors a
    WHERE NOT (a.node_id = ANY(COALESCE(p_visible_ids, '{}')))
  ) INTO v_has;

  RETURN COALESCE(v_has, false);
END;
$$;

CREATE OR REPLACE FUNCTION syz_load_readiness_nodes(p_space_id uuid)
RETURNS TABLE (
  goal_id uuid,
  status goal_status,
  has_blocking_objection boolean,
  has_missing_unproduced_input boolean,
  current_readiness derived_readiness,
  current_impact int
)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
BEGIN
  IF NOT syz_is_active_member(p_space_id, syz_current_user_id()) THEN
    RAISE EXCEPTION 'FORBIDDEN' USING ERRCODE = '42501';
  END IF;

  RETURN QUERY
  SELECT
    g.id,
    g.status,
    (
      EXISTS (
        SELECT 1 FROM objections o
        WHERE o.space_id = p_space_id AND o.deleted_at IS NULL
          AND o.severity = 'paramount_blocking'
          AND o.status IN ('open', 'in_discussion', 'overdue', 'escalated')
          AND (
            (o.target_type = 'goal' AND o.target_id = g.id)
            OR (o.target_type = 'method' AND o.target_id IN (
              SELECT m.id FROM methods m
              WHERE m.goal_id = g.id AND m.status = 'active_required' AND m.deleted_at IS NULL
            ))
            OR (o.target_type = 'resource' AND o.target_id IN (
              SELECT mrr.resource_id
              FROM method_resource_requirements mrr
              JOIN methods m ON m.id = mrr.method_id
              JOIN resources r ON r.id = mrr.resource_id
              WHERE m.goal_id = g.id AND m.status = 'active_required' AND m.deleted_at IS NULL
                AND mrr.is_required = true AND r.deleted_at IS NULL
            ))
          )
      )
    ) AS has_blocking_objection,
    (
      EXISTS (
        SELECT 1
        FROM method_resource_requirements mrr
        JOIN methods m ON m.id = mrr.method_id
        JOIN resources r ON r.id = mrr.resource_id
        WHERE m.goal_id = g.id AND m.status = 'active_required' AND m.deleted_at IS NULL
          AND mrr.is_required = true AND r.deleted_at IS NULL
          AND r.produced_by_goal_id IS NULL
          AND r.status <> 'available'
      )
    ) AS has_missing_unproduced_input,
    g.derived_readiness,
    g.downstream_impact
  FROM goals g
  WHERE g.space_id = p_space_id AND g.deleted_at IS NULL;
END;
$$;

CREATE OR REPLACE FUNCTION syz_load_readiness_edges(p_space_id uuid)
RETURNS TABLE (
  upstream_id uuid,
  downstream_id uuid,
  requires_resource_available boolean,
  resource_is_available boolean
)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
BEGIN
  IF NOT syz_is_active_member(p_space_id, syz_current_user_id()) THEN
    RAISE EXCEPTION 'FORBIDDEN' USING ERRCODE = '42501';
  END IF;

  RETURN QUERY
  SELECT ge.upstream_goal_id, ge.downstream_goal_id, false, false
  FROM goal_edges ge
  JOIN goals gu ON gu.id = ge.upstream_goal_id AND gu.deleted_at IS NULL
  JOIN goals gd ON gd.id = ge.downstream_goal_id AND gd.deleted_at IS NULL
  WHERE ge.space_id = p_space_id
    AND ge.edge_type IN ('feeds', 'depends_on')
  UNION ALL
  SELECT r.produced_by_goal_id, m.goal_id, true, (r.status = 'available')
  FROM resources r
  JOIN goals gu ON gu.id = r.produced_by_goal_id AND gu.deleted_at IS NULL
  JOIN method_resource_requirements mrr ON mrr.resource_id = r.id AND mrr.is_required = true
  JOIN methods m ON m.id = mrr.method_id AND m.status = 'active_required' AND m.deleted_at IS NULL
  JOIN goals gd ON gd.id = m.goal_id AND gd.deleted_at IS NULL
  WHERE r.space_id = p_space_id
    AND r.deleted_at IS NULL
    AND r.produced_by_goal_id IS NOT NULL;
END;
$$;

CREATE OR REPLACE FUNCTION syz_apply_readiness_updates(
  p_space_id uuid,
  p_goal_ids uuid[],
  p_readiness derived_readiness[],
  p_impacts int[]
) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
BEGIN
  IF NOT syz_is_active_member(p_space_id, syz_current_user_id()) THEN
    RAISE EXCEPTION 'FORBIDDEN' USING ERRCODE = '42501';
  END IF;

  UPDATE goals g
  SET derived_readiness = u.readiness,
      downstream_impact = u.impact
  FROM unnest(p_goal_ids, p_readiness, p_impacts) AS u(id, readiness, impact)
  WHERE g.id = u.id
    AND g.space_id = p_space_id
    AND (g.derived_readiness <> u.readiness OR g.downstream_impact <> u.impact);
END;
$$;

REVOKE ALL ON FUNCTION syz_would_create_cycle(uuid, uuid, uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION syz_has_unreadable_upstream(uuid, uuid, uuid[]) FROM PUBLIC;
REVOKE ALL ON FUNCTION syz_load_readiness_nodes(uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION syz_load_readiness_edges(uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION syz_apply_readiness_updates(uuid, uuid[], derived_readiness[], int[]) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION syz_would_create_cycle(uuid, uuid, uuid) TO syz_app;
GRANT EXECUTE ON FUNCTION syz_has_unreadable_upstream(uuid, uuid, uuid[]) TO syz_app;
GRANT EXECUTE ON FUNCTION syz_load_readiness_nodes(uuid) TO syz_app;
GRANT EXECUTE ON FUNCTION syz_load_readiness_edges(uuid) TO syz_app;
GRANT EXECUTE ON FUNCTION syz_apply_readiness_updates(uuid, uuid[], derived_readiness[], int[]) TO syz_app;
