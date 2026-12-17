-- Syz v3 security fixes (backend/crypto hardening, see docs/hardening/).
-- Closes cross-tenant references (C2), RLS-silenced envelope deletes (C3),
-- revoked-signer envelope lockout (C4), RLS-blind epoch pruning (H1),
-- activity scoping (C1), objection scoping columns (C7), quorum binding (H5),
-- and adds space-context assertions to SECURITY DEFINER helpers (H11).
--
-- Forward-compatible: existing well-formed data is unaffected. Rows that violate
-- the new same-space constraints can only have been created through the bugs
-- being fixed here and are removed (memberships/envelopes) or detached (objections).

-- ---------------------------------------------------------------------------
-- New enum value for steward quorum promotions (H5). Not used inside this
-- migration, so ADD VALUE is safe inside the migration transaction (PG >= 12).
-- ---------------------------------------------------------------------------
ALTER TYPE steward_action_type ADD VALUE IF NOT EXISTS 'promote_steward';

ALTER TABLE steward_approvals ADD COLUMN IF NOT EXISTS new_role member_role;

-- ---------------------------------------------------------------------------
-- C2: composite (space_id, id) keys so cross-space references are impossible.
-- ---------------------------------------------------------------------------
ALTER TABLE circles ADD CONSTRAINT circles_space_id_id_key UNIQUE (space_id, id);
ALTER TABLE space_memberships ADD CONSTRAINT space_memberships_space_id_id_key UNIQUE (space_id, id);
ALTER TABLE goals ADD CONSTRAINT goals_space_id_id_key UNIQUE (space_id, id);

DELETE FROM circle_memberships cm
USING circles c
WHERE c.id = cm.circle_id AND c.space_id <> cm.space_id;

DELETE FROM circle_memberships cm
USING space_memberships sm
WHERE sm.id = cm.membership_id AND sm.space_id <> cm.space_id;

ALTER TABLE circle_memberships
  ADD CONSTRAINT fk_circle_memberships_circle_same_space
    FOREIGN KEY (space_id, circle_id) REFERENCES circles (space_id, id) ON DELETE CASCADE,
  ADD CONSTRAINT fk_circle_memberships_member_same_space
    FOREIGN KEY (space_id, membership_id) REFERENCES space_memberships (space_id, id) ON DELETE CASCADE;

DELETE FROM key_envelopes ke
USING space_memberships sm
WHERE (sm.id = ke.recipient_membership_id OR sm.id = ke.wrapped_by_membership_id)
  AND sm.space_id <> ke.space_id;

ALTER TABLE key_envelopes
  ADD CONSTRAINT fk_key_envelopes_recipient_same_space
    FOREIGN KEY (space_id, recipient_membership_id) REFERENCES space_memberships (space_id, id) ON DELETE CASCADE,
  ADD CONSTRAINT fk_key_envelopes_signer_same_space
    FOREIGN KEY (space_id, wrapped_by_membership_id) REFERENCES space_memberships (space_id, id) ON DELETE CASCADE;

UPDATE objections o SET assigned_circle_id = NULL
FROM circles c
WHERE c.id = o.assigned_circle_id AND c.space_id <> o.space_id;

ALTER TABLE objections
  ADD CONSTRAINT fk_objections_circle_same_space
    FOREIGN KEY (space_id, assigned_circle_id) REFERENCES circles (space_id, id)
    ON DELETE SET NULL (assigned_circle_id);

-- Space-visible goals could carry an unvalidated circle_id; detach foreign ones.
UPDATE goals g SET circle_id = NULL
FROM circles c
WHERE c.id = g.circle_id AND c.space_id <> g.space_id AND g.visibility = 'space';

ALTER TABLE goals
  ADD CONSTRAINT fk_goals_circle_same_space
    FOREIGN KEY (space_id, circle_id) REFERENCES circles (space_id, id)
    ON DELETE SET NULL (circle_id);

UPDATE resources r SET produced_by_goal_id = NULL
FROM goals g
WHERE g.id = r.produced_by_goal_id AND g.space_id <> r.space_id;

ALTER TABLE resources
  ADD CONSTRAINT fk_resources_scope_goal_same_space
    FOREIGN KEY (space_id, scope_goal_id) REFERENCES goals (space_id, id)
    ON DELETE SET NULL (scope_goal_id),
  ADD CONSTRAINT fk_resources_producer_same_space
    FOREIGN KEY (space_id, produced_by_goal_id) REFERENCES goals (space_id, id)
    ON DELETE SET NULL (produced_by_goal_id);

-- Remove stale cross-space target circle ids from unclaimed invites.
UPDATE invites i
SET target_circle_ids = COALESCE((
  SELECT array_agg(t.cid)
  FROM unnest(i.target_circle_ids) AS t(cid)
  JOIN circles c ON c.id = t.cid AND c.space_id = i.space_id
), '{}')
WHERE cardinality(i.target_circle_ids) > 0;

-- ---------------------------------------------------------------------------
-- C7: objections record the key scope of their payload.
-- ---------------------------------------------------------------------------
ALTER TABLE objections
  ADD COLUMN IF NOT EXISTS payload_scope scope_type NOT NULL DEFAULT 'space',
  ADD COLUMN IF NOT EXISTS payload_scope_id uuid;

-- ---------------------------------------------------------------------------
-- H11: helper predicates are not callable by PUBLIC; circle check binds space.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION syz_is_in_circle(p_circle_id uuid, p_user_id uuid)
RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT EXISTS (
    SELECT 1
    FROM circle_memberships cm
    JOIN space_memberships sm ON sm.id = cm.membership_id AND sm.space_id = cm.space_id
    WHERE cm.circle_id = p_circle_id
      AND sm.user_id = p_user_id
      AND sm.status = 'active'
  );
$$;

REVOKE ALL ON FUNCTION syz_current_user_id() FROM PUBLIC;
REVOKE ALL ON FUNCTION syz_current_space_id() FROM PUBLIC;
REVOKE ALL ON FUNCTION syz_include_deleted() FROM PUBLIC;
REVOKE ALL ON FUNCTION syz_is_active_member(uuid, uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION syz_is_active_steward(uuid, uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION syz_is_in_circle(uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION syz_current_user_id() TO syz_app;
GRANT EXECUTE ON FUNCTION syz_current_space_id() TO syz_app;
GRANT EXECUTE ON FUNCTION syz_include_deleted() TO syz_app;
GRANT EXECUTE ON FUNCTION syz_is_active_member(uuid, uuid) TO syz_app;
GRANT EXECUTE ON FUNCTION syz_is_active_steward(uuid, uuid) TO syz_app;
GRANT EXECUTE ON FUNCTION syz_is_in_circle(uuid, uuid) TO syz_app;

-- Shared guard: caller is an active member of p_space_id AND it is the
-- transaction's current space (prevents cross-space helper calls).
CREATE OR REPLACE FUNCTION syz_assert_space_context(p_space_id uuid, p_require_steward boolean)
RETURNS uuid
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  v_uid uuid := syz_current_user_id();
BEGIN
  IF v_uid IS NULL
     OR p_space_id IS NULL
     OR p_space_id IS DISTINCT FROM syz_current_space_id()
     OR NOT syz_is_active_member(p_space_id, v_uid)
     OR (p_require_steward AND NOT syz_is_active_steward(p_space_id, v_uid)) THEN
    RAISE EXCEPTION 'FORBIDDEN' USING ERRCODE = '42501';
  END IF;
  RETURN v_uid;
END;
$$;
REVOKE ALL ON FUNCTION syz_assert_space_context(uuid, boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION syz_assert_space_context(uuid, boolean) TO syz_app;

-- Re-create graph helpers with the space-context assertion (bodies unchanged otherwise).
CREATE OR REPLACE FUNCTION syz_would_create_cycle(
  p_space_id uuid,
  p_upstream uuid,
  p_downstream uuid
) RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  v_found boolean;
BEGIN
  PERFORM syz_assert_space_context(p_space_id, false);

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
  PERFORM syz_assert_space_context(p_space_id, false);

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

-- Return type gains is_space_visible (M11: impact counts only space-visible
-- descendants), so the function must be dropped and re-created.
DROP FUNCTION IF EXISTS syz_load_readiness_nodes(uuid);
CREATE FUNCTION syz_load_readiness_nodes(p_space_id uuid)
RETURNS TABLE (
  goal_id uuid,
  status goal_status,
  has_blocking_objection boolean,
  has_missing_unproduced_input boolean,
  current_readiness derived_readiness,
  current_impact int,
  is_space_visible boolean
)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
BEGIN
  PERFORM syz_assert_space_context(p_space_id, false);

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
      -- H14: an Active goal whose last active method was dropped/deleted is not Ready.
      OR (g.status = 'active' AND NOT EXISTS (
        SELECT 1 FROM methods m
        WHERE m.goal_id = g.id AND m.deleted_at IS NULL
          AND m.status IN ('active_required', 'completed')
      ))
    ) AS has_missing_unproduced_input,
    g.derived_readiness,
    g.downstream_impact,
    (g.visibility = 'space') AS is_space_visible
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
  PERFORM syz_assert_space_context(p_space_id, false);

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
  PERFORM syz_assert_space_context(p_space_id, false);

  UPDATE goals g
  SET derived_readiness = u.readiness,
      downstream_impact = u.impact
  FROM unnest(p_goal_ids, p_readiness, p_impacts) AS u(id, readiness, impact)
  WHERE g.id = u.id
    AND g.space_id = p_space_id
    AND (g.derived_readiness <> u.readiness OR g.downstream_impact <> u.impact);
END;
$$;

-- Anonymous stubs: also require the producing resource be available for "done" (M11).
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
  v_uid uuid := syz_assert_space_context(p_space_id, false);
BEGIN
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
    SELECT ge.upstream_goal_id AS up_id, ge.downstream_goal_id AS dn_id, true AS via_available
    FROM goal_edges ge
    WHERE ge.space_id = p_space_id
      AND ge.edge_type IN ('feeds', 'depends_on')
    UNION
    SELECT r.produced_by_goal_id AS up_id, m.goal_id AS dn_id, (r.status = 'available') AS via_available
    FROM resources r
    JOIN method_resource_requirements mrr ON mrr.resource_id = r.id AND mrr.is_required = true
    JOIN methods m ON m.id = mrr.method_id AND m.status = 'active_required' AND m.deleted_at IS NULL
    WHERE r.space_id = p_space_id
      AND r.deleted_at IS NULL
      AND r.produced_by_goal_id IS NOT NULL
  )
  SELECT
    be.dn_id AS downstream_goal_id,
    left(encode(hmac(gu.id::text::bytea, s.stub_salt, 'sha256'), 'hex'), 16) AS stub_id,
    bool_and(gu.derived_readiness = 'done' AND be.via_available) AS is_done
  FROM blocking_edges be
  JOIN actually_visible av ON av.id = be.dn_id
  JOIN goals gu ON gu.id = be.up_id AND gu.space_id = p_space_id AND gu.deleted_at IS NULL
  JOIN spaces s ON s.id = p_space_id
  WHERE NOT (gu.visibility = 'space' OR syz_is_in_circle(gu.circle_id, v_uid))
  GROUP BY be.dn_id, gu.id, s.stub_salt;
END;
$$;

-- ---------------------------------------------------------------------------
-- C3: circle envelopes readable only by current circle members.
-- ---------------------------------------------------------------------------
DROP POLICY IF EXISTS key_envelopes_select_own ON key_envelopes;
CREATE POLICY key_envelopes_select_own ON key_envelopes FOR SELECT
  USING (
    space_id = syz_current_space_id()
    AND EXISTS (
      SELECT 1 FROM space_memberships sm
      WHERE sm.id = key_envelopes.recipient_membership_id
        AND sm.user_id = syz_current_user_id()
        AND sm.status = 'active'
    )
    AND (scope_type = 'space' OR syz_is_in_circle(scope_id, syz_current_user_id()))
  );

-- C4: list the caller's envelopes together with the signer's public signing key,
-- even when the signer has since been revoked (RLS hides revoked rows from members).
CREATE OR REPLACE FUNCTION syz_list_my_envelopes(p_space_id uuid)
RETURNS TABLE (
  id uuid,
  scope_type scope_type,
  scope_id uuid,
  key_epoch int,
  cipher_suite text,
  recipient_membership_id uuid,
  wrapped_by_membership_id uuid,
  signer_sig_pub bytea,
  signer_status membership_status,
  wrapped_key bytea,
  signature bytea
)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  v_uid uuid := syz_assert_space_context(p_space_id, false);
BEGIN
  RETURN QUERY
  SELECT ke.id, ke.scope_type, ke.scope_id, ke.key_epoch, ke.cipher_suite,
         ke.recipient_membership_id, ke.wrapped_by_membership_id,
         u.identity_sig_pub, signer.status, ke.wrapped_key, ke.signature
  FROM key_envelopes ke
  JOIN space_memberships me
    ON me.id = ke.recipient_membership_id
   AND me.space_id = p_space_id
   AND me.user_id = v_uid
   AND me.status = 'active'
  JOIN space_memberships signer
    ON signer.id = ke.wrapped_by_membership_id
   AND signer.space_id = p_space_id
  JOIN users u ON u.id = signer.user_id
  WHERE ke.space_id = p_space_id
    AND (ke.scope_type = 'space' OR syz_is_in_circle(ke.scope_id, v_uid))
  ORDER BY ke.scope_type, ke.scope_id, ke.key_epoch ASC;
END;
$$;
REVOKE ALL ON FUNCTION syz_list_my_envelopes(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION syz_list_my_envelopes(uuid) TO syz_app;

-- C3: steward-authorized removal of a member's access (all circle memberships and
-- all envelopes, or only those of one circle). Bypasses the SELECT-policy filter
-- that silently turned these DELETEs into no-ops.
CREATE OR REPLACE FUNCTION syz_remove_member_access(
  p_space_id uuid,
  p_membership_id uuid,
  p_circle_id uuid
) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  v_uid uuid := syz_assert_space_context(p_space_id, true);
  v_envs bigint;
BEGIN
  IF p_membership_id IS NULL THEN
    RAISE EXCEPTION 'membership required' USING ERRCODE = '22023';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM space_memberships WHERE id = p_membership_id AND space_id = p_space_id) THEN
    RAISE EXCEPTION 'NOT_FOUND' USING ERRCODE = 'P0002';
  END IF;

  IF p_circle_id IS NULL THEN
    DELETE FROM circle_memberships WHERE space_id = p_space_id AND membership_id = p_membership_id;
    DELETE FROM key_envelopes WHERE space_id = p_space_id AND recipient_membership_id = p_membership_id;
    GET DIAGNOSTICS v_envs = ROW_COUNT;
  ELSE
    -- A steward may only manage circles they can see (restricted: must be a member).
    IF NOT EXISTS (
      SELECT 1 FROM circles c
      WHERE c.id = p_circle_id AND c.space_id = p_space_id AND c.deleted_at IS NULL
        AND (c.is_restricted = false OR syz_is_in_circle(c.id, v_uid))
    ) THEN
      RAISE EXCEPTION 'NOT_FOUND' USING ERRCODE = 'P0002';
    END IF;
    DELETE FROM circle_memberships
    WHERE space_id = p_space_id AND circle_id = p_circle_id AND membership_id = p_membership_id;
    DELETE FROM key_envelopes
    WHERE space_id = p_space_id AND scope_type = 'circle' AND scope_id = p_circle_id
      AND recipient_membership_id = p_membership_id;
    GET DIAGNOSTICS v_envs = ROW_COUNT;
  END IF;
  RETURN v_envs;
END;
$$;
REVOKE ALL ON FUNCTION syz_remove_member_access(uuid, uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION syz_remove_member_access(uuid, uuid, uuid) TO syz_app;

-- Shredding a circle removes every envelope for that circle scope.
CREATE OR REPLACE FUNCTION syz_delete_circle_envelopes(p_space_id uuid, p_circle_id uuid)
RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  v_uid uuid := syz_assert_space_context(p_space_id, true);
  v_n bigint;
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM circles c
    WHERE c.id = p_circle_id AND c.space_id = p_space_id
      AND (c.is_restricted = false OR syz_is_in_circle(c.id, v_uid))
  ) THEN
    RAISE EXCEPTION 'NOT_FOUND' USING ERRCODE = 'P0002';
  END IF;
  DELETE FROM key_envelopes
  WHERE space_id = p_space_id AND scope_type = 'circle' AND scope_id = p_circle_id;
  GET DIAGNOSTICS v_n = ROW_COUNT;
  RETURN v_n;
END;
$$;
REVOKE ALL ON FUNCTION syz_delete_circle_envelopes(uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION syz_delete_circle_envelopes(uuid, uuid) TO syz_app;

-- H1: prune old SPACE-scope epochs only when no row anywhere in the space (including
-- rows the steward cannot see through RLS, soft-deleted rows, and every table that
-- stores Space-Key ciphertext) still references that epoch.
CREATE OR REPLACE FUNCTION syz_prune_space_epochs(p_space_id uuid, p_below_epoch int)
RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  v_n bigint;
BEGIN
  PERFORM syz_assert_space_context(p_space_id, true);

  -- Deliberately over-approximates: circle-scope epochs are included too, which can
  -- only keep extra space envelopes alive (safe), never prune a needed one.
  WITH used(epoch) AS (
    SELECT key_epoch FROM spaces WHERE id = p_space_id
    UNION SELECT key_epoch FROM space_memberships WHERE space_id = p_space_id AND key_epoch IS NOT NULL
    UNION SELECT key_epoch FROM invites WHERE space_id = p_space_id
    UNION SELECT key_epoch FROM circles WHERE space_id = p_space_id
    UNION SELECT key_epoch FROM goals WHERE space_id = p_space_id
    UNION SELECT key_epoch FROM methods WHERE space_id = p_space_id
    UNION SELECT key_epoch FROM resources WHERE space_id = p_space_id
    UNION SELECT key_epoch FROM contributions WHERE space_id = p_space_id AND key_epoch IS NOT NULL
    UNION SELECT key_epoch FROM objections WHERE space_id = p_space_id
    UNION SELECT key_epoch FROM steward_approvals WHERE space_id = p_space_id
    UNION SELECT key_epoch FROM skill_endorsements WHERE space_id = p_space_id
  )
  DELETE FROM key_envelopes ke
  WHERE ke.space_id = p_space_id
    AND ke.scope_type = 'space'
    AND ke.scope_id = p_space_id
    AND ke.key_epoch < p_below_epoch
    AND NOT EXISTS (SELECT 1 FROM used u WHERE u.epoch = ke.key_epoch);
  GET DIAGNOSTICS v_n = ROW_COUNT;
  RETURN v_n;
END;
$$;
REVOKE ALL ON FUNCTION syz_prune_space_epochs(uuid, int) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION syz_prune_space_epochs(uuid, int) TO syz_app;

-- Deletes objections whose target no longer exists (after shred/purge), including
-- objections assigned to circles the caller cannot see. Only orphans are touched.
CREATE OR REPLACE FUNCTION syz_delete_orphaned_objections(p_space_id uuid)
RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  v_n bigint;
BEGIN
  PERFORM syz_assert_space_context(p_space_id, false);
  DELETE FROM objections o
  WHERE o.space_id = p_space_id
    AND NOT (
      (o.target_type = 'goal' AND EXISTS (SELECT 1 FROM goals g WHERE g.id = o.target_id))
      OR (o.target_type = 'method' AND EXISTS (SELECT 1 FROM methods m WHERE m.id = o.target_id))
      OR (o.target_type = 'resource' AND EXISTS (SELECT 1 FROM resources r WHERE r.id = o.target_id))
    );
  GET DIAGNOSTICS v_n = ROW_COUNT;
  RETURN v_n;
END;
$$;
REVOKE ALL ON FUNCTION syz_delete_orphaned_objections(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION syz_delete_orphaned_objections(uuid) TO syz_app;

-- ---------------------------------------------------------------------------
-- C7: an objection is only visible to users who can see its target, and objections
-- on non-space goals (or their methods/local resources) are pinned to that goal's circle.
-- ---------------------------------------------------------------------------
CREATE TEMP TABLE tmp_objection_target_goal ON COMMIT DROP AS
SELECT o.id AS objection_id, g.id AS goal_id, g.visibility AS goal_visibility, g.circle_id AS goal_circle_id
FROM objections o
JOIN goals g ON g.id = CASE o.target_type
    WHEN 'goal' THEN o.target_id
    WHEN 'method' THEN (SELECT m.goal_id FROM methods m WHERE m.id = o.target_id)
    WHEN 'resource' THEN (SELECT r.scope_goal_id FROM resources r WHERE r.id = o.target_id AND r.is_shared = false)
  END
WHERE g.space_id = o.space_id;

UPDATE objections o SET assigned_circle_id = t.goal_circle_id
FROM tmp_objection_target_goal t
WHERE t.objection_id = o.id AND t.goal_visibility <> 'space'
  AND o.assigned_circle_id IS DISTINCT FROM t.goal_circle_id;

DROP POLICY IF EXISTS objections_visibility ON objections;
CREATE POLICY objections_visibility ON objections FOR ALL
  USING (
    space_id = syz_current_space_id()
    AND (deleted_at IS NULL OR syz_include_deleted())
    AND (
      (assigned_circle_id IS NULL AND syz_is_active_member(space_id, syz_current_user_id()))
      OR syz_is_in_circle(assigned_circle_id, syz_current_user_id())
      OR (
        assigned_circle_id IS NOT NULL
        AND EXISTS (SELECT 1 FROM circles c WHERE c.id = assigned_circle_id AND c.is_restricted = false)
        AND syz_is_active_member(space_id, syz_current_user_id())
      )
    )
    -- Target must be visible to the caller (goals/methods/resources RLS applies here).
    AND CASE target_type
      WHEN 'goal' THEN EXISTS (SELECT 1 FROM goals g WHERE g.id = objections.target_id)
      WHEN 'method' THEN EXISTS (SELECT 1 FROM methods m WHERE m.id = objections.target_id)
      WHEN 'resource' THEN EXISTS (SELECT 1 FROM resources r WHERE r.id = objections.target_id)
      ELSE false
    END
  )
  WITH CHECK (
    space_id = syz_current_space_id()
    AND syz_is_active_member(space_id, syz_current_user_id())
    AND CASE target_type
      WHEN 'goal' THEN EXISTS (SELECT 1 FROM goals g WHERE g.id = objections.target_id)
      WHEN 'method' THEN EXISTS (SELECT 1 FROM methods m WHERE m.id = objections.target_id)
      WHEN 'resource' THEN EXISTS (SELECT 1 FROM resources r WHERE r.id = objections.target_id)
      ELSE false
    END
  );

-- ---------------------------------------------------------------------------
-- C1: activity events inherit the visibility of the entity they describe.
-- Fail-closed: a scoped entity that cannot be found yields ('restricted', NULL),
-- which no one can read (syz_is_in_circle(NULL, ..) is false).
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION syz_activity_scope_internal(
  p_space_id uuid,
  p_entity_type text,
  p_entity_id uuid
) RETURNS TABLE (visibility visibility_tier, circle_id uuid)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  v_goal_id uuid;
  v_vis visibility_tier;
  v_circle uuid;
  v_restricted boolean;
  v_shared boolean;
  v_pscope scope_type;
  v_pscope_id uuid;
  v_up uuid;
  v_down uuid;
  v_target_type objection_target_type;
  v_target uuid;
  v_assigned uuid;
BEGIN
  IF p_entity_type IN ('goal', 'method') THEN
    IF p_entity_type = 'goal' THEN
      v_goal_id := p_entity_id;
    ELSE
      SELECT m.goal_id INTO v_goal_id FROM methods m WHERE m.id = p_entity_id AND m.space_id = p_space_id;
    END IF;
    SELECT g.visibility, g.circle_id INTO v_vis, v_circle
    FROM goals g WHERE g.id = v_goal_id AND g.space_id = p_space_id;
    IF NOT FOUND THEN
      RETURN QUERY SELECT 'restricted'::visibility_tier, NULL::uuid; RETURN;
    END IF;
    IF v_vis = 'space' THEN
      RETURN QUERY SELECT 'space'::visibility_tier, NULL::uuid; RETURN;
    END IF;
    RETURN QUERY SELECT v_vis, v_circle; RETURN;

  ELSIF p_entity_type = 'resource' THEN
    SELECT r.is_shared, r.scope_goal_id, r.payload_scope, r.payload_scope_id
      INTO v_shared, v_goal_id, v_pscope, v_pscope_id
    FROM resources r WHERE r.id = p_entity_id AND r.space_id = p_space_id;
    IF NOT FOUND THEN
      RETURN QUERY SELECT 'restricted'::visibility_tier, NULL::uuid; RETURN;
    END IF;
    IF v_shared THEN
      RETURN QUERY SELECT 'space'::visibility_tier, NULL::uuid; RETURN;
    END IF;
    SELECT g.visibility, g.circle_id INTO v_vis, v_circle
    FROM goals g WHERE g.id = v_goal_id AND g.space_id = p_space_id;
    IF NOT FOUND THEN
      RETURN QUERY SELECT 'restricted'::visibility_tier, NULL::uuid; RETURN;
    END IF;
    IF v_vis <> 'space' THEN
      RETURN QUERY SELECT v_vis, v_circle; RETURN;
    END IF;
    IF v_pscope = 'circle' THEN
      RETURN QUERY SELECT 'restricted'::visibility_tier, v_pscope_id; RETURN;
    END IF;
    RETURN QUERY SELECT 'space'::visibility_tier, NULL::uuid; RETURN;

  ELSIF p_entity_type IN ('circle', 'key_epoch') THEN
    IF p_entity_type = 'key_epoch' AND p_entity_id = p_space_id THEN
      RETURN QUERY SELECT 'space'::visibility_tier, NULL::uuid; RETURN;
    END IF;
    SELECT c.is_restricted INTO v_restricted FROM circles c WHERE c.id = p_entity_id AND c.space_id = p_space_id;
    IF NOT FOUND THEN
      RETURN QUERY SELECT 'restricted'::visibility_tier, NULL::uuid; RETURN;
    END IF;
    IF v_restricted THEN
      RETURN QUERY SELECT 'restricted'::visibility_tier, p_entity_id; RETURN;
    END IF;
    RETURN QUERY SELECT 'space'::visibility_tier, NULL::uuid; RETURN;

  ELSIF p_entity_type = 'goal_edge' THEN
    SELECT e.upstream_goal_id, e.downstream_goal_id INTO v_up, v_down
    FROM goal_edges e WHERE e.id = p_entity_id AND e.space_id = p_space_id;
    IF NOT FOUND THEN
      RETURN QUERY SELECT 'restricted'::visibility_tier, NULL::uuid; RETURN;
    END IF;
    SELECT g.visibility, g.circle_id INTO v_vis, v_circle FROM goals g WHERE g.id = v_up;
    IF v_vis IS DISTINCT FROM 'space' THEN
      RETURN QUERY SELECT 'restricted'::visibility_tier, v_circle; RETURN;
    END IF;
    SELECT g.visibility, g.circle_id INTO v_vis, v_circle FROM goals g WHERE g.id = v_down;
    IF v_vis IS DISTINCT FROM 'space' THEN
      RETURN QUERY SELECT 'restricted'::visibility_tier, v_circle; RETURN;
    END IF;
    RETURN QUERY SELECT 'space'::visibility_tier, NULL::uuid; RETURN;

  ELSIF p_entity_type = 'objection' THEN
    SELECT o.target_type, o.target_id, o.assigned_circle_id INTO v_target_type, v_target, v_assigned
    FROM objections o WHERE o.id = p_entity_id AND o.space_id = p_space_id;
    IF NOT FOUND THEN
      RETURN QUERY SELECT 'restricted'::visibility_tier, NULL::uuid; RETURN;
    END IF;
    SELECT s.visibility, s.circle_id INTO v_vis, v_circle
    FROM syz_activity_scope_internal(p_space_id, v_target_type::text, v_target) s;
    IF v_vis <> 'space' THEN
      RETURN QUERY SELECT v_vis, v_circle; RETURN;
    END IF;
    IF v_assigned IS NOT NULL AND EXISTS (SELECT 1 FROM circles c WHERE c.id = v_assigned AND c.is_restricted) THEN
      RETURN QUERY SELECT 'restricted'::visibility_tier, v_assigned; RETURN;
    END IF;
    RETURN QUERY SELECT 'space'::visibility_tier, NULL::uuid; RETURN;
  END IF;

  -- membership, invite, space, approval: space-wide skeleton events.
  RETURN QUERY SELECT 'space'::visibility_tier, NULL::uuid;
END;
$$;
REVOKE ALL ON FUNCTION syz_activity_scope_internal(uuid, text, uuid) FROM PUBLIC;

-- Inserts an activity event with server-derived scope. Callable by syz_app only
-- for the current space and by an active member (same as the activity_insert policy).
CREATE OR REPLACE FUNCTION syz_record_activity(
  p_space_id uuid,
  p_actor_id uuid,
  p_event_type text,
  p_entity_type text,
  p_entity_id uuid,
  p_meta jsonb
) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  v_vis visibility_tier;
  v_circle uuid;
BEGIN
  PERFORM syz_assert_space_context(p_space_id, false);
  SELECT s.visibility, s.circle_id INTO v_vis, v_circle
  FROM syz_activity_scope_internal(p_space_id, p_entity_type, p_entity_id) s;
  INSERT INTO activity_events (space_id, circle_id, visibility, actor_id, event_type, entity_type, entity_id, meta_json)
  VALUES (p_space_id, v_circle, v_vis, p_actor_id, p_event_type, p_entity_type, p_entity_id, COALESCE(p_meta, '{}'::jsonb));
END;
$$;
REVOKE ALL ON FUNCTION syz_record_activity(uuid, uuid, text, text, uuid, jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION syz_record_activity(uuid, uuid, text, text, uuid, jsonb) TO syz_app;

-- Back-fill existing events (only ever narrows visibility; all prior rows are 'space').
WITH scoped AS (
  SELECT a.id, s.visibility, s.circle_id
  FROM activity_events a
  CROSS JOIN LATERAL syz_activity_scope_internal(a.space_id, a.entity_type, a.entity_id) s
  WHERE a.visibility = 'space'
)
UPDATE activity_events a
SET visibility = scoped.visibility, circle_id = scoped.circle_id
FROM scoped
WHERE scoped.id = a.id AND scoped.visibility <> 'space';

-- Meta must never carry entity ids other than entity_id itself.
UPDATE activity_events
SET meta_json = meta_json - 'goal_id' - 'upstream_goal_id' - 'downstream_goal_id'
                          - 'produced_by_goal_id' - 'target_id';

GRANT EXECUTE ON FUNCTION syz_would_create_cycle(uuid, uuid, uuid) TO syz_app;
GRANT EXECUTE ON FUNCTION syz_has_unreadable_upstream(uuid, uuid, uuid[]) TO syz_app;
GRANT EXECUTE ON FUNCTION syz_load_readiness_nodes(uuid) TO syz_app;
GRANT EXECUTE ON FUNCTION syz_load_readiness_edges(uuid) TO syz_app;
GRANT EXECUTE ON FUNCTION syz_apply_readiness_updates(uuid, uuid[], derived_readiness[], int[]) TO syz_app;
GRANT EXECUTE ON FUNCTION syz_get_anonymous_upstream_stubs(uuid, uuid[]) TO syz_app;

-- ---------------------------------------------------------------------------
-- C8 / H7: permanent deletion ("shred" / "purge") with dependents.
-- Authorization is enforced here (not only in Rust) because these functions
-- bypass RLS to remove dependents the caller may not be able to see
-- (objections pinned to other circles, activity rows, local resources).
--   goal:      steward, or the goal's creator
--   method:    steward, or the parent goal's creator
--   resource:  shared -> steward only; local -> steward, or scope goal's creator
-- p_require_trashed = true restricts to soft-deleted rows (Trash -> Purge).
-- Returns false when the row does not exist / is not visible / not trashed.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION syz_caller_membership(p_space_id uuid)
RETURNS uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT sm.id FROM space_memberships sm
  WHERE sm.space_id = p_space_id AND sm.user_id = syz_current_user_id() AND sm.status = 'active';
$$;
REVOKE ALL ON FUNCTION syz_caller_membership(uuid) FROM PUBLIC;

CREATE OR REPLACE FUNCTION syz_goal_visible_to(p_goal_id uuid, p_user_id uuid)
RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT EXISTS (
    SELECT 1 FROM goals g
    WHERE g.id = p_goal_id
      AND (g.visibility = 'space' OR syz_is_in_circle(g.circle_id, p_user_id))
  );
$$;
REVOKE ALL ON FUNCTION syz_goal_visible_to(uuid, uuid) FROM PUBLIC;

CREATE OR REPLACE FUNCTION syz_purge_entity_traces(p_space_id uuid, p_ids uuid[])
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
BEGIN
  DELETE FROM objections WHERE space_id = p_space_id AND target_id = ANY(p_ids);
  DELETE FROM activity_events WHERE space_id = p_space_id AND entity_id = ANY(p_ids);
  DELETE FROM steward_approvals WHERE space_id = p_space_id AND target_id = ANY(p_ids);
END;
$$;
REVOKE ALL ON FUNCTION syz_purge_entity_traces(uuid, uuid[]) FROM PUBLIC;

CREATE OR REPLACE FUNCTION syz_hard_delete_goal(p_space_id uuid, p_goal_id uuid, p_require_trashed boolean)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  v_uid uuid := syz_assert_space_context(p_space_id, false);
  v_me uuid := syz_caller_membership(p_space_id);
  v_g goals%ROWTYPE;
  v_ids uuid[];
BEGIN
  SELECT * INTO v_g FROM goals WHERE id = p_goal_id AND space_id = p_space_id FOR UPDATE;
  IF NOT FOUND OR NOT syz_goal_visible_to(p_goal_id, v_uid) THEN
    RETURN false;
  END IF;
  IF p_require_trashed AND v_g.deleted_at IS NULL THEN
    RETURN false;
  END IF;
  IF NOT (syz_is_active_steward(p_space_id, v_uid) OR v_g.created_by = v_me) THEN
    RAISE EXCEPTION 'FORBIDDEN' USING ERRCODE = '42501';
  END IF;

  SELECT array_agg(x) INTO v_ids FROM (
    SELECT p_goal_id AS x
    UNION ALL SELECT m.id FROM methods m WHERE m.goal_id = p_goal_id
    UNION ALL SELECT r.id FROM resources r
      WHERE r.space_id = p_space_id AND r.scope_goal_id = p_goal_id AND r.is_shared = false
  ) t;
  PERFORM syz_purge_entity_traces(p_space_id, v_ids);
  DELETE FROM resources WHERE space_id = p_space_id AND scope_goal_id = p_goal_id AND is_shared = false;
  DELETE FROM goals WHERE id = p_goal_id;
  RETURN true;
END;
$$;

CREATE OR REPLACE FUNCTION syz_hard_delete_method(p_space_id uuid, p_method_id uuid, p_require_trashed boolean)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  v_uid uuid := syz_assert_space_context(p_space_id, false);
  v_me uuid := syz_caller_membership(p_space_id);
  v_goal_id uuid;
  v_deleted timestamptz;
  v_creator uuid;
BEGIN
  SELECT m.goal_id, m.deleted_at INTO v_goal_id, v_deleted
  FROM methods m WHERE m.id = p_method_id AND m.space_id = p_space_id FOR UPDATE;
  IF NOT FOUND OR NOT syz_goal_visible_to(v_goal_id, v_uid) THEN
    RETURN false;
  END IF;
  IF p_require_trashed AND v_deleted IS NULL THEN
    RETURN false;
  END IF;
  SELECT g.created_by INTO v_creator FROM goals g WHERE g.id = v_goal_id;
  IF NOT (syz_is_active_steward(p_space_id, v_uid) OR v_creator = v_me) THEN
    RAISE EXCEPTION 'FORBIDDEN' USING ERRCODE = '42501';
  END IF;
  PERFORM syz_purge_entity_traces(p_space_id, ARRAY[p_method_id]);
  DELETE FROM methods WHERE id = p_method_id;
  RETURN true;
END;
$$;

CREATE OR REPLACE FUNCTION syz_hard_delete_resource(p_space_id uuid, p_resource_id uuid, p_require_trashed boolean)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  v_uid uuid := syz_assert_space_context(p_space_id, false);
  v_me uuid := syz_caller_membership(p_space_id);
  v_r resources%ROWTYPE;
  v_creator uuid;
  v_steward boolean := syz_is_active_steward(p_space_id, syz_current_user_id());
BEGIN
  SELECT * INTO v_r FROM resources WHERE id = p_resource_id AND space_id = p_space_id FOR UPDATE;
  IF NOT FOUND THEN
    RETURN false;
  END IF;
  IF NOT v_r.is_shared AND NOT syz_goal_visible_to(v_r.scope_goal_id, v_uid) THEN
    RETURN false;
  END IF;
  IF p_require_trashed AND v_r.deleted_at IS NULL THEN
    RETURN false;
  END IF;
  IF v_r.is_shared THEN
    IF NOT v_steward THEN
      RAISE EXCEPTION 'FORBIDDEN' USING ERRCODE = '42501';
    END IF;
  ELSE
    SELECT g.created_by INTO v_creator FROM goals g WHERE g.id = v_r.scope_goal_id;
    IF NOT (v_steward OR v_creator = v_me) THEN
      RAISE EXCEPTION 'FORBIDDEN' USING ERRCODE = '42501';
    END IF;
  END IF;
  PERFORM syz_purge_entity_traces(p_space_id, ARRAY[p_resource_id]);
  DELETE FROM resources WHERE id = p_resource_id;
  RETURN true;
END;
$$;

-- Shred a circle: remove its key envelopes, every non-space goal it owns (with
-- methods, local resources, objections and activity), circle-encrypted resources,
-- its activity, and finally the circle. Steward only; restricted circles also
-- require circle membership (same rule as circles_steward_delete).
CREATE OR REPLACE FUNCTION syz_shred_circle(p_space_id uuid, p_circle_id uuid)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  v_uid uuid := syz_assert_space_context(p_space_id, true);
  v_goal_ids uuid[];
  v_ids uuid[];
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM circles c
    WHERE c.id = p_circle_id AND c.space_id = p_space_id
      AND (c.is_restricted = false OR syz_is_in_circle(c.id, v_uid))
  ) THEN
    RETURN false;
  END IF;

  SELECT COALESCE(array_agg(g.id), '{}') INTO v_goal_ids
  FROM goals g WHERE g.space_id = p_space_id AND g.circle_id = p_circle_id AND g.visibility <> 'space';

  SELECT COALESCE(array_agg(x), '{}') INTO v_ids FROM (
    SELECT unnest(v_goal_ids) AS x
    UNION ALL SELECT m.id FROM methods m WHERE m.goal_id = ANY(v_goal_ids)
    UNION ALL SELECT r.id FROM resources r
      WHERE r.space_id = p_space_id
        AND ((r.is_shared = false AND r.scope_goal_id = ANY(v_goal_ids))
             OR (r.payload_scope = 'circle' AND r.payload_scope_id = p_circle_id))
    UNION ALL SELECT p_circle_id
  ) t;

  PERFORM syz_purge_entity_traces(p_space_id, v_ids);
  DELETE FROM activity_events WHERE space_id = p_space_id AND circle_id = p_circle_id;
  DELETE FROM objections WHERE space_id = p_space_id AND payload_scope = 'circle' AND payload_scope_id = p_circle_id;
  DELETE FROM key_envelopes WHERE space_id = p_space_id AND scope_type = 'circle' AND scope_id = p_circle_id;
  DELETE FROM resources
  WHERE space_id = p_space_id
    AND ((is_shared = false AND scope_goal_id = ANY(v_goal_ids))
         OR (payload_scope = 'circle' AND payload_scope_id = p_circle_id));
  DELETE FROM goals WHERE id = ANY(v_goal_ids);
  DELETE FROM circles WHERE id = p_circle_id;
  RETURN true;
END;
$$;

REVOKE ALL ON FUNCTION syz_hard_delete_goal(uuid, uuid, boolean) FROM PUBLIC;
REVOKE ALL ON FUNCTION syz_hard_delete_method(uuid, uuid, boolean) FROM PUBLIC;
REVOKE ALL ON FUNCTION syz_hard_delete_resource(uuid, uuid, boolean) FROM PUBLIC;
REVOKE ALL ON FUNCTION syz_shred_circle(uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION syz_hard_delete_goal(uuid, uuid, boolean) TO syz_app;
GRANT EXECUTE ON FUNCTION syz_hard_delete_method(uuid, uuid, boolean) TO syz_app;
GRANT EXECUTE ON FUNCTION syz_hard_delete_resource(uuid, uuid, boolean) TO syz_app;
GRANT EXECUTE ON FUNCTION syz_shred_circle(uuid, uuid) TO syz_app;

-- After a goal changes visibility: pin objections on it (and its methods / local
-- resources) to the goal's circle when it is no longer space-visible, and re-derive
-- the scope of its existing activity rows so old events stop leaking (C1/C7).
CREATE OR REPLACE FUNCTION syz_after_goal_scope_change(p_space_id uuid, p_goal_id uuid)
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  v_uid uuid := syz_assert_space_context(p_space_id, false);
  v_vis visibility_tier;
  v_circle uuid;
  v_ids uuid[];
BEGIN
  SELECT g.visibility, g.circle_id INTO v_vis, v_circle
  FROM goals g WHERE g.id = p_goal_id AND g.space_id = p_space_id;
  IF NOT FOUND OR NOT syz_goal_visible_to(p_goal_id, v_uid) THEN
    RAISE EXCEPTION 'NOT_FOUND' USING ERRCODE = 'P0002';
  END IF;

  SELECT array_agg(x) INTO v_ids FROM (
    SELECT p_goal_id AS x
    UNION ALL SELECT m.id FROM methods m WHERE m.goal_id = p_goal_id
    UNION ALL SELECT r.id FROM resources r
      WHERE r.space_id = p_space_id AND r.scope_goal_id = p_goal_id AND r.is_shared = false
    UNION ALL SELECT e.id FROM goal_edges e
      WHERE e.space_id = p_space_id AND (e.upstream_goal_id = p_goal_id OR e.downstream_goal_id = p_goal_id)
  ) t;

  IF v_vis <> 'space' THEN
    UPDATE objections SET assigned_circle_id = v_circle, updated_at = now()
    WHERE space_id = p_space_id AND target_id = ANY(v_ids)
      AND assigned_circle_id IS DISTINCT FROM v_circle;
  END IF;

  v_ids := v_ids || COALESCE(
    (SELECT array_agg(o.id) FROM objections o WHERE o.space_id = p_space_id AND o.target_id = ANY(v_ids)),
    '{}');

  UPDATE activity_events a
  SET (visibility, circle_id) = (
    SELECT s.visibility, s.circle_id
    FROM syz_activity_scope_internal(a.space_id, a.entity_type, a.entity_id) s
  )
  WHERE a.space_id = p_space_id AND a.entity_id = ANY(v_ids);
END;
$$;
REVOKE ALL ON FUNCTION syz_after_goal_scope_change(uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION syz_after_goal_scope_change(uuid, uuid) TO syz_app;

-- H6: after restoring a goal/method/resource, is the goal now on a blocking cycle?
-- Considers every live blocking link in the space (including restricted ones) and
-- returns only a boolean, so nothing about invisible nodes is disclosed.
CREATE OR REPLACE FUNCTION syz_goal_on_cycle(p_space_id uuid, p_goal_id uuid)
RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  v_found boolean;
BEGIN
  PERFORM syz_assert_space_context(p_space_id, false);
  WITH RECURSIVE unified_edges AS (
    SELECT ge.upstream_goal_id AS src, ge.downstream_goal_id AS dst
    FROM goal_edges ge
    JOIN goals gu ON gu.id = ge.upstream_goal_id AND gu.deleted_at IS NULL
    JOIN goals gd ON gd.id = ge.downstream_goal_id AND gd.deleted_at IS NULL
    WHERE ge.space_id = p_space_id AND ge.edge_type IN ('feeds', 'depends_on')
    UNION
    SELECT r.produced_by_goal_id, m.goal_id
    FROM resources r
    JOIN goals gu ON gu.id = r.produced_by_goal_id AND gu.deleted_at IS NULL
    JOIN method_resource_requirements mrr ON mrr.resource_id = r.id AND mrr.is_required = true
    JOIN methods m ON m.id = mrr.method_id AND m.status = 'active_required' AND m.deleted_at IS NULL
    JOIN goals gd ON gd.id = m.goal_id AND gd.deleted_at IS NULL
    WHERE r.space_id = p_space_id AND r.deleted_at IS NULL AND r.produced_by_goal_id IS NOT NULL
  ),
  reachable(node_id) AS (
    SELECT dst FROM unified_edges WHERE src = p_goal_id
    UNION
    SELECT ue.dst FROM unified_edges ue JOIN reachable rc ON ue.src = rc.node_id
  )
  SELECT EXISTS (SELECT 1 FROM reachable WHERE node_id = p_goal_id) INTO v_found;
  RETURN COALESCE(v_found, false);
END;
$$;
REVOKE ALL ON FUNCTION syz_goal_on_cycle(uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION syz_goal_on_cycle(uuid, uuid) TO syz_app;
