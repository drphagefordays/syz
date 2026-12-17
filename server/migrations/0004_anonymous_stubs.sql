-- Syz v3 Milestone M3: Fully anonymous HMAC-hashed upstream blocker stubs.
-- When a restricted-circle goal blocks a visible downstream goal, non-members see
-- ONLY a deterministic 16-hex HMAC stub_id and is_done boolean — never the title,
-- raw UUID, creation order, or owning circle name.

CREATE OR REPLACE FUNCTION syz_get_anonymous_upstream_stubs(
  p_space_id uuid,
  p_visible_goal_ids uuid[]
) RETURNS TABLE (
  downstream_goal_id uuid,
  stub_id text,
  is_done boolean
)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  v_uid uuid := syz_current_user_id();
BEGIN
  IF NOT syz_is_active_member(p_space_id, v_uid) THEN
    RAISE EXCEPTION 'FORBIDDEN' USING ERRCODE = '42501';
  END IF;

  RETURN QUERY
  WITH actually_visible AS (
    SELECT g.id
    FROM goals g
    WHERE g.space_id = p_space_id
      AND g.deleted_at IS NULL
      AND g.id = ANY(COALESCE(p_visible_goal_ids, '{}'))
      AND (g.visibility = 'space' OR syz_is_in_circle(g.circle_id, v_uid))
  ),
  blocking_edges AS (
    SELECT ge.upstream_goal_id AS up_id, ge.downstream_goal_id AS dn_id
    FROM goal_edges ge
    WHERE ge.space_id = p_space_id
      AND ge.edge_type IN ('feeds', 'depends_on')
    UNION
    SELECT r.produced_by_goal_id AS up_id, m.goal_id AS dn_id
    FROM resources r
    JOIN method_resource_requirements mrr ON mrr.resource_id = r.id AND mrr.is_required = true
    JOIN methods m ON m.id = mrr.method_id AND m.status = 'active_required' AND m.deleted_at IS NULL
    WHERE r.space_id = p_space_id
      AND r.deleted_at IS NULL
      AND r.produced_by_goal_id IS NOT NULL
  )
  SELECT DISTINCT
    be.dn_id AS downstream_goal_id,
    left(encode(hmac(gu.id::text::bytea, s.stub_salt, 'sha256'), 'hex'), 16) AS stub_id,
    (gu.derived_readiness = 'done') AS is_done
  FROM blocking_edges be
  JOIN actually_visible av ON av.id = be.dn_id
  JOIN goals gu ON gu.id = be.up_id AND gu.space_id = p_space_id AND gu.deleted_at IS NULL
  JOIN spaces s ON s.id = p_space_id
  WHERE NOT (gu.visibility = 'space' OR syz_is_in_circle(gu.circle_id, v_uid));
END;
$$;

REVOKE ALL ON FUNCTION syz_get_anonymous_upstream_stubs(uuid, uuid[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION syz_get_anonymous_upstream_stubs(uuid, uuid[]) TO syz_app;
