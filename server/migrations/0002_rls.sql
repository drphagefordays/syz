-- Syz v3 Row-Level Security & SECURITY DEFINER Helpers
-- Uses STABLE SECURITY DEFINER predicates (owned by migration role) to prevent
-- infinite recursion on space_memberships / circle_memberships policies.

-- ---------------------------------------------------------------------------
-- Helper Predicates
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION syz_current_user_id() RETURNS uuid
LANGUAGE sql STABLE AS $$
  SELECT NULLIF(current_setting('app.current_user_id', true), '')::uuid;
$$;

CREATE OR REPLACE FUNCTION syz_current_space_id() RETURNS uuid
LANGUAGE sql STABLE AS $$
  SELECT NULLIF(current_setting('app.current_space_id', true), '')::uuid;
$$;

CREATE OR REPLACE FUNCTION syz_include_deleted() RETURNS boolean
LANGUAGE sql STABLE AS $$
  SELECT COALESCE(NULLIF(current_setting('app.include_deleted', true), '')::boolean, false);
$$;

CREATE OR REPLACE FUNCTION syz_is_active_member(p_space_id uuid, p_user_id uuid)
RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT EXISTS (
    SELECT 1 FROM space_memberships sm
    WHERE sm.space_id = p_space_id
      AND sm.user_id = p_user_id
      AND sm.status = 'active'
  );
$$;

CREATE OR REPLACE FUNCTION syz_is_active_steward(p_space_id uuid, p_user_id uuid)
RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT EXISTS (
    SELECT 1 FROM space_memberships sm
    WHERE sm.space_id = p_space_id
      AND sm.user_id = p_user_id
      AND sm.status = 'active'
      AND sm.role = 'steward'
  );
$$;

CREATE OR REPLACE FUNCTION syz_is_in_circle(p_circle_id uuid, p_user_id uuid)
RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT EXISTS (
    SELECT 1
    FROM circle_memberships cm
    JOIN space_memberships sm ON sm.id = cm.membership_id
    WHERE cm.circle_id = p_circle_id
      AND sm.user_id = p_user_id
      AND sm.status = 'active'
  );
$$;

-- ---------------------------------------------------------------------------
-- Atomic Space Creation & Invite Claiming (prevents cross-space enumeration)
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION syz_create_space_with_founder(
  p_space_id uuid,
  p_membership_id uuid,
  p_user_id uuid,
  p_cipher_suite text,
  p_space_payload_ct bytea,
  p_alias_ct bytea
) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
BEGIN
  INSERT INTO spaces (id, current_key_epoch, cipher_suite, key_epoch, payload_ct)
  VALUES (p_space_id, 1, p_cipher_suite, 1, p_space_payload_ct);

  INSERT INTO space_memberships (
    id, space_id, user_id, role, status, key_epoch, alias_ct, approved_at
  ) VALUES (
    p_membership_id, p_space_id, p_user_id, 'steward', 'active', 1, p_alias_ct, now()
  );

  RETURN p_space_id;
END;
$$;

CREATE OR REPLACE FUNCTION syz_claim_invite(
  p_token_sha256 bytea,
  p_user_id uuid
) RETURNS TABLE (
  space_id uuid,
  membership_id uuid,
  role member_role,
  status membership_status
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  v_invite invites%ROWTYPE;
  v_membership_id uuid;
BEGIN
  SELECT * INTO v_invite
  FROM invites
  WHERE token_sha256 = p_token_sha256
    AND claimed_at IS NULL
    AND revoked_at IS NULL
    AND expires_at > now()
  FOR UPDATE;

  IF NOT FOUND THEN
    RETURN;
  END IF;

  IF EXISTS (
    SELECT 1 FROM space_memberships sm
    WHERE sm.space_id = v_invite.space_id AND sm.user_id = p_user_id
  ) THEN
    RAISE EXCEPTION 'ALREADY_MEMBER' USING ERRCODE = '23505';
  END IF;

  UPDATE invites SET claimed_at = now() WHERE id = v_invite.id;

  INSERT INTO space_memberships (
    space_id, user_id, invite_id, role, status, key_epoch, alias_ct
  ) VALUES (
    v_invite.space_id, p_user_id, v_invite.id, v_invite.role, 'pending_approval', NULL, NULL
  )
  RETURNING id INTO v_membership_id;

  RETURN QUERY SELECT v_invite.space_id, v_membership_id, v_invite.role, 'pending_approval'::membership_status;
END;
$$;

REVOKE ALL ON FUNCTION syz_create_space_with_founder(uuid, uuid, uuid, text, bytea, bytea) FROM PUBLIC;
REVOKE ALL ON FUNCTION syz_claim_invite(bytea, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION syz_create_space_with_founder(uuid, uuid, uuid, text, bytea, bytea) TO syz_app;
GRANT EXECUTE ON FUNCTION syz_claim_invite(bytea, uuid) TO syz_app;
GRANT EXECUTE ON FUNCTION syz_current_user_id() TO syz_app;
GRANT EXECUTE ON FUNCTION syz_current_space_id() TO syz_app;
GRANT EXECUTE ON FUNCTION syz_include_deleted() TO syz_app;
GRANT EXECUTE ON FUNCTION syz_is_active_member(uuid, uuid) TO syz_app;
GRANT EXECUTE ON FUNCTION syz_is_active_steward(uuid, uuid) TO syz_app;
GRANT EXECUTE ON FUNCTION syz_is_in_circle(uuid, uuid) TO syz_app;

-- ---------------------------------------------------------------------------
-- Enable & Force RLS on all tenant-scoped tables
-- ---------------------------------------------------------------------------
ALTER TABLE spaces ENABLE ROW LEVEL SECURITY;
ALTER TABLE spaces FORCE ROW LEVEL SECURITY;
CREATE POLICY spaces_member_select ON spaces FOR SELECT
  USING (syz_is_active_member(id, syz_current_user_id()));
CREATE POLICY spaces_steward_update ON spaces FOR UPDATE
  USING (syz_is_active_steward(id, syz_current_user_id()));
CREATE POLICY spaces_steward_delete ON spaces FOR DELETE
  USING (syz_is_active_steward(id, syz_current_user_id()));

ALTER TABLE space_memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE space_memberships FORCE ROW LEVEL SECURITY;
CREATE POLICY memberships_select ON space_memberships FOR SELECT
  USING (
    user_id = syz_current_user_id()
    OR (
      space_id = syz_current_space_id()
      AND (
        (status = 'active' AND syz_is_active_member(space_id, syz_current_user_id()))
        OR syz_is_active_steward(space_id, syz_current_user_id())
      )
    )
  );
CREATE POLICY memberships_update_self_or_steward ON space_memberships FOR UPDATE
  USING (
    space_id = syz_current_space_id()
    AND (
      (user_id = syz_current_user_id() AND status = 'active')
      OR syz_is_active_steward(space_id, syz_current_user_id())
    )
  );

ALTER TABLE invites ENABLE ROW LEVEL SECURITY;
ALTER TABLE invites FORCE ROW LEVEL SECURITY;
CREATE POLICY invites_steward_all ON invites FOR ALL
  USING (
    space_id = syz_current_space_id()
    AND syz_is_active_steward(space_id, syz_current_user_id())
  )
  WITH CHECK (
    space_id = syz_current_space_id()
    AND syz_is_active_steward(space_id, syz_current_user_id())
  );

ALTER TABLE circles ENABLE ROW LEVEL SECURITY;
ALTER TABLE circles FORCE ROW LEVEL SECURITY;
CREATE POLICY circles_select ON circles FOR SELECT
  USING (
    space_id = syz_current_space_id()
    AND (deleted_at IS NULL OR syz_include_deleted())
    AND (
      (is_restricted = false AND syz_is_active_member(space_id, syz_current_user_id()))
      OR syz_is_in_circle(id, syz_current_user_id())
    )
  );
CREATE POLICY circles_steward_insert ON circles FOR INSERT
  WITH CHECK (
    space_id = syz_current_space_id()
    AND syz_is_active_steward(space_id, syz_current_user_id())
  );
CREATE POLICY circles_steward_update ON circles FOR UPDATE
  USING (
    space_id = syz_current_space_id()
    AND syz_is_active_steward(space_id, syz_current_user_id())
    AND (is_restricted = false OR syz_is_in_circle(id, syz_current_user_id()))
  );
CREATE POLICY circles_steward_delete ON circles FOR DELETE
  USING (
    space_id = syz_current_space_id()
    AND syz_is_active_steward(space_id, syz_current_user_id())
    AND (is_restricted = false OR syz_is_in_circle(id, syz_current_user_id()))
  );

ALTER TABLE circle_memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE circle_memberships FORCE ROW LEVEL SECURITY;
CREATE POLICY circle_memberships_select ON circle_memberships FOR SELECT
  USING (
    space_id = syz_current_space_id()
    AND (
      syz_is_in_circle(circle_id, syz_current_user_id())
      OR (
        syz_is_active_member(space_id, syz_current_user_id())
        AND EXISTS (
          SELECT 1 FROM circles c WHERE c.id = circle_id AND c.is_restricted = false
        )
      )
    )
  );
CREATE POLICY circle_memberships_steward_insert ON circle_memberships FOR INSERT
  WITH CHECK (
    space_id = syz_current_space_id()
    AND syz_is_active_steward(space_id, syz_current_user_id())
  );
CREATE POLICY circle_memberships_steward_update ON circle_memberships FOR UPDATE
  USING (
    space_id = syz_current_space_id()
    AND syz_is_active_steward(space_id, syz_current_user_id())
  );
CREATE POLICY circle_memberships_steward_delete ON circle_memberships FOR DELETE
  USING (
    space_id = syz_current_space_id()
    AND syz_is_active_steward(space_id, syz_current_user_id())
  );

ALTER TABLE key_envelopes ENABLE ROW LEVEL SECURITY;
ALTER TABLE key_envelopes FORCE ROW LEVEL SECURITY;
CREATE POLICY key_envelopes_select_own ON key_envelopes FOR SELECT
  USING (
    space_id = syz_current_space_id()
    AND EXISTS (
      SELECT 1 FROM space_memberships sm
      WHERE sm.id = key_envelopes.recipient_membership_id
        AND sm.user_id = syz_current_user_id()
        AND sm.status = 'active'
    )
  );
CREATE POLICY key_envelopes_steward_insert ON key_envelopes FOR INSERT
  WITH CHECK (
    space_id = syz_current_space_id()
    AND syz_is_active_steward(space_id, syz_current_user_id())
  );
CREATE POLICY key_envelopes_steward_delete ON key_envelopes FOR DELETE
  USING (
    space_id = syz_current_space_id()
    AND syz_is_active_steward(space_id, syz_current_user_id())
  );

ALTER TABLE goals ENABLE ROW LEVEL SECURITY;
ALTER TABLE goals FORCE ROW LEVEL SECURITY;
CREATE POLICY goals_visibility ON goals FOR SELECT
  USING (
    space_id = syz_current_space_id()
    AND (deleted_at IS NULL OR syz_include_deleted())
    AND (
      (visibility = 'space' AND syz_is_active_member(space_id, syz_current_user_id()))
      OR syz_is_in_circle(circle_id, syz_current_user_id())
    )
  );
CREATE POLICY goals_member_insert ON goals FOR INSERT
  WITH CHECK (
    space_id = syz_current_space_id()
    AND (
      (visibility = 'space' AND syz_is_active_member(space_id, syz_current_user_id()))
      OR syz_is_in_circle(circle_id, syz_current_user_id())
    )
  );
CREATE POLICY goals_member_update ON goals FOR UPDATE
  USING (
    space_id = syz_current_space_id()
    AND (deleted_at IS NULL OR syz_include_deleted())
    AND (
      (visibility = 'space' AND syz_is_active_member(space_id, syz_current_user_id()))
      OR syz_is_in_circle(circle_id, syz_current_user_id())
    )
  )
  WITH CHECK (
    space_id = syz_current_space_id()
    AND (
      (visibility = 'space' AND syz_is_active_member(space_id, syz_current_user_id()))
      OR syz_is_in_circle(circle_id, syz_current_user_id())
    )
  );
CREATE POLICY goals_member_delete ON goals FOR DELETE
  USING (
    space_id = syz_current_space_id()
    AND (
      (visibility = 'space' AND syz_is_active_member(space_id, syz_current_user_id()))
      OR syz_is_in_circle(circle_id, syz_current_user_id())
    )
  );

ALTER TABLE methods ENABLE ROW LEVEL SECURITY;
ALTER TABLE methods FORCE ROW LEVEL SECURITY;
CREATE POLICY methods_via_goal ON methods FOR SELECT
  USING (
    space_id = syz_current_space_id()
    AND (deleted_at IS NULL OR syz_include_deleted())
    AND EXISTS (SELECT 1 FROM goals g WHERE g.id = methods.goal_id)
  );
CREATE POLICY methods_insert ON methods FOR INSERT
  WITH CHECK (
    space_id = syz_current_space_id()
    AND EXISTS (SELECT 1 FROM goals g WHERE g.id = methods.goal_id)
  );
CREATE POLICY methods_update ON methods FOR UPDATE
  USING (
    space_id = syz_current_space_id()
    AND (deleted_at IS NULL OR syz_include_deleted())
    AND EXISTS (SELECT 1 FROM goals g WHERE g.id = methods.goal_id)
  )
  WITH CHECK (
    space_id = syz_current_space_id()
    AND EXISTS (SELECT 1 FROM goals g WHERE g.id = methods.goal_id)
  );
CREATE POLICY methods_delete ON methods FOR DELETE
  USING (
    space_id = syz_current_space_id()
    AND EXISTS (SELECT 1 FROM goals g WHERE g.id = methods.goal_id)
  );

ALTER TABLE resources ENABLE ROW LEVEL SECURITY;
ALTER TABLE resources FORCE ROW LEVEL SECURITY;
CREATE POLICY resources_visibility ON resources FOR ALL
  USING (
    space_id = syz_current_space_id()
    AND (deleted_at IS NULL OR syz_include_deleted())
    AND (
      (is_shared = true AND syz_is_active_member(space_id, syz_current_user_id()))
      OR (scope_goal_id IS NOT NULL AND EXISTS (SELECT 1 FROM goals g WHERE g.id = resources.scope_goal_id))
    )
  )
  WITH CHECK (
    space_id = syz_current_space_id()
    AND (
      (is_shared = true AND payload_scope = 'space' AND syz_is_active_member(space_id, syz_current_user_id()))
      OR (scope_goal_id IS NOT NULL AND EXISTS (SELECT 1 FROM goals g WHERE g.id = resources.scope_goal_id))
    )
  );

ALTER TABLE method_resource_requirements ENABLE ROW LEVEL SECURITY;
ALTER TABLE method_resource_requirements FORCE ROW LEVEL SECURITY;
CREATE POLICY mrr_via_method ON method_resource_requirements FOR ALL
  USING (
    space_id = syz_current_space_id()
    AND EXISTS (SELECT 1 FROM methods m WHERE m.id = method_resource_requirements.method_id)
  )
  WITH CHECK (
    space_id = syz_current_space_id()
    AND EXISTS (SELECT 1 FROM methods m WHERE m.id = method_resource_requirements.method_id)
  );

ALTER TABLE goal_edges ENABLE ROW LEVEL SECURITY;
ALTER TABLE goal_edges FORCE ROW LEVEL SECURITY;
CREATE POLICY goal_edges_visibility ON goal_edges FOR ALL
  USING (
    space_id = syz_current_space_id()
    AND EXISTS (SELECT 1 FROM goals g WHERE g.id = goal_edges.upstream_goal_id)
    AND EXISTS (SELECT 1 FROM goals g WHERE g.id = goal_edges.downstream_goal_id)
  )
  WITH CHECK (
    space_id = syz_current_space_id()
    AND EXISTS (SELECT 1 FROM goals g WHERE g.id = goal_edges.upstream_goal_id)
    AND EXISTS (SELECT 1 FROM goals g WHERE g.id = goal_edges.downstream_goal_id)
  );

ALTER TABLE contributions ENABLE ROW LEVEL SECURITY;
ALTER TABLE contributions FORCE ROW LEVEL SECURITY;
CREATE POLICY contributions_via_method ON contributions FOR ALL
  USING (
    space_id = syz_current_space_id()
    AND EXISTS (SELECT 1 FROM methods m WHERE m.id = contributions.method_id)
  )
  WITH CHECK (
    space_id = syz_current_space_id()
    AND EXISTS (SELECT 1 FROM methods m WHERE m.id = contributions.method_id)
  );

ALTER TABLE objections ENABLE ROW LEVEL SECURITY;
ALTER TABLE objections FORCE ROW LEVEL SECURITY;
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
  )
  WITH CHECK (
    space_id = syz_current_space_id()
    AND syz_is_active_member(space_id, syz_current_user_id())
  );

ALTER TABLE steward_approvals ENABLE ROW LEVEL SECURITY;
ALTER TABLE steward_approvals FORCE ROW LEVEL SECURITY;
CREATE POLICY steward_approvals_select ON steward_approvals FOR SELECT
  USING (
    space_id = syz_current_space_id()
    AND syz_is_active_member(space_id, syz_current_user_id())
  );
CREATE POLICY steward_approvals_steward_write ON steward_approvals FOR ALL
  USING (
    space_id = syz_current_space_id()
    AND syz_is_active_steward(space_id, syz_current_user_id())
  )
  WITH CHECK (
    space_id = syz_current_space_id()
    AND syz_is_active_steward(space_id, syz_current_user_id())
  );

ALTER TABLE activity_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE activity_events FORCE ROW LEVEL SECURITY;
CREATE POLICY activity_select ON activity_events FOR SELECT
  USING (
    space_id = syz_current_space_id()
    AND (
      (visibility = 'space' AND syz_is_active_member(space_id, syz_current_user_id()))
      OR syz_is_in_circle(circle_id, syz_current_user_id())
    )
  );
CREATE POLICY activity_insert ON activity_events FOR INSERT
  WITH CHECK (
    space_id = syz_current_space_id()
    AND syz_is_active_member(space_id, syz_current_user_id())
  );

ALTER TABLE skill_endorsements ENABLE ROW LEVEL SECURITY;
ALTER TABLE skill_endorsements FORCE ROW LEVEL SECURITY;
CREATE POLICY skill_endorsements_select ON skill_endorsements FOR SELECT
  USING (
    space_id = syz_current_space_id()
    AND syz_is_active_member(space_id, syz_current_user_id())
  );
CREATE POLICY skill_endorsements_write ON skill_endorsements FOR ALL
  USING (
    space_id = syz_current_space_id()
    AND syz_is_active_steward(space_id, syz_current_user_id())
  )
  WITH CHECK (
    space_id = syz_current_space_id()
    AND syz_is_active_steward(space_id, syz_current_user_id())
  );
