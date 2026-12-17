-- 0006: membership write guards and invite re-claim (audit M1, L8).

-- ---------------------------------------------------------------------------
-- M1: `memberships_update_self_or_steward` lets an active member UPDATE their
-- own row (needed for alias_ct / key_epoch / last_seen_day). Without a WITH
-- CHECK on columns, a member could also set their own `role = 'steward'` at
-- the database layer. Row security cannot restrict columns, so a trigger
-- rejects changes to governance columns unless the caller is an active
-- steward. SECURITY DEFINER helpers (claim, remove access) run as the owner
-- role and are trusted (current_user differs from session_user there), as is
-- direct maintenance by a superuser.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION syz_guard_membership_update()
RETURNS trigger
LANGUAGE plpgsql SET search_path = public, pg_temp AS $$
BEGIN
  -- Trusted contexts: SECURITY DEFINER helpers (current_user is their owner)
  -- and maintenance by a superuser / BYPASSRLS role (e.g. psql as the owner).
  IF current_user IS DISTINCT FROM session_user
     OR EXISTS (SELECT 1 FROM pg_roles r
                WHERE r.rolname = current_user AND (r.rolsuper OR r.rolbypassrls)) THEN
    RETURN NEW;
  END IF;
  IF NEW.id IS DISTINCT FROM OLD.id
     OR NEW.space_id IS DISTINCT FROM OLD.space_id
     OR NEW.user_id IS DISTINCT FROM OLD.user_id THEN
    RAISE EXCEPTION 'FORBIDDEN' USING ERRCODE = '42501';
  END IF;
  IF (NEW.role IS DISTINCT FROM OLD.role
      OR NEW.status IS DISTINCT FROM OLD.status
      OR NEW.invite_id IS DISTINCT FROM OLD.invite_id
      OR NEW.approved_by IS DISTINCT FROM OLD.approved_by
      OR NEW.approved_at IS DISTINCT FROM OLD.approved_at)
     AND NOT syz_is_active_steward(OLD.space_id, syz_current_user_id()) THEN
    RAISE EXCEPTION 'FORBIDDEN' USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION syz_guard_membership_update() FROM PUBLIC;

DROP TRIGGER IF EXISTS trg_guard_membership_update ON space_memberships;
CREATE TRIGGER trg_guard_membership_update
  BEFORE UPDATE ON space_memberships
  FOR EACH ROW EXECUTE FUNCTION syz_guard_membership_update();

-- Same column-level hole for the WITH CHECK side: an explicit WITH CHECK keeps
-- a member's self-update inside their own active row.
DROP POLICY IF EXISTS memberships_update_self_or_steward ON space_memberships;
CREATE POLICY memberships_update_self_or_steward ON space_memberships FOR UPDATE
  USING (
    space_id = syz_current_space_id()
    AND (
      (user_id = syz_current_user_id() AND status = 'active')
      OR syz_is_active_steward(space_id, syz_current_user_id())
    )
  )
  WITH CHECK (
    space_id = syz_current_space_id()
    AND (
      user_id = syz_current_user_id()
      OR syz_is_active_steward(space_id, syz_current_user_id())
    )
  );

-- ---------------------------------------------------------------------------
-- L8: claiming a fresh invite as a previously revoked member used to fail
-- with ALREADY_MEMBER, which is false. A new invite from a steward is an
-- explicit decision to let the person back in: the revoked row is reset to a
-- pending request (it still needs steward approval and fresh key envelopes;
-- syz_remove_member_access already removed old envelopes and circle rows).
-- Pending/active members still get ALREADY_MEMBER.
-- ---------------------------------------------------------------------------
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
  v_existing space_memberships%ROWTYPE;
  v_membership_id uuid;
BEGIN
  IF p_user_id IS DISTINCT FROM syz_current_user_id() THEN
    RAISE EXCEPTION 'FORBIDDEN' USING ERRCODE = '42501';
  END IF;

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

  SELECT * INTO v_existing
  FROM space_memberships sm
  WHERE sm.space_id = v_invite.space_id AND sm.user_id = p_user_id
  FOR UPDATE;

  IF v_existing.id IS NOT NULL AND v_existing.status <> 'revoked' THEN
    RAISE EXCEPTION 'ALREADY_MEMBER' USING ERRCODE = '23505';
  END IF;

  UPDATE invites SET claimed_at = now() WHERE id = v_invite.id;

  IF v_existing.id IS NOT NULL THEN
    UPDATE space_memberships
    SET invite_id = v_invite.id,
        role = v_invite.role,
        status = 'pending_approval',
        key_epoch = NULL,
        alias_ct = NULL,
        approved_by = NULL,
        approved_at = NULL,
        updated_at = now()
    WHERE id = v_existing.id
    RETURNING id INTO v_membership_id;
  ELSE
    INSERT INTO space_memberships (
      space_id, user_id, invite_id, role, status, key_epoch, alias_ct
    ) VALUES (
      v_invite.space_id, p_user_id, v_invite.id, v_invite.role, 'pending_approval', NULL, NULL
    )
    RETURNING id INTO v_membership_id;
  END IF;

  RETURN QUERY SELECT v_invite.space_id, v_membership_id, v_invite.role, 'pending_approval'::membership_status;
END;
$$;
REVOKE ALL ON FUNCTION syz_claim_invite(bytea, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION syz_claim_invite(bytea, uuid) TO syz_app;

-- ---------------------------------------------------------------------------
-- M1 (observer write guard): observers are read-only in the RBAC matrix, but
-- the graph/contribution/objection policies only require active membership.
-- Restrictive policies make the database enforce the same rule, so a bug in a
-- Rust handler cannot let an observer write.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION syz_can_write(p_space_id uuid)
RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT EXISTS (
    SELECT 1 FROM space_memberships sm
    WHERE sm.space_id = p_space_id
      AND sm.user_id = syz_current_user_id()
      AND sm.status = 'active'
      AND sm.role <> 'observer'
  );
$$;
REVOKE ALL ON FUNCTION syz_can_write(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION syz_can_write(uuid) TO syz_app;

DO $$
DECLARE
  t text;
BEGIN
  FOREACH t IN ARRAY ARRAY[
    'goals', 'methods', 'resources', 'method_resource_requirements',
    'goal_edges', 'contributions', 'objections'
  ] LOOP
    EXECUTE format('DROP POLICY IF EXISTS %I ON %I', t || '_writer_insert', t);
    EXECUTE format('DROP POLICY IF EXISTS %I ON %I', t || '_writer_update', t);
    EXECUTE format('DROP POLICY IF EXISTS %I ON %I', t || '_writer_delete', t);
    EXECUTE format(
      'CREATE POLICY %I ON %I AS RESTRICTIVE FOR INSERT WITH CHECK (syz_can_write(space_id))',
      t || '_writer_insert', t);
    EXECUTE format(
      'CREATE POLICY %I ON %I AS RESTRICTIVE FOR UPDATE USING (syz_can_write(space_id)) WITH CHECK (syz_can_write(space_id))',
      t || '_writer_update', t);
    EXECUTE format(
      'CREATE POLICY %I ON %I AS RESTRICTIVE FOR DELETE USING (syz_can_write(space_id))',
      t || '_writer_delete', t);
  END LOOP;
END $$;

-- Any remaining SECURITY DEFINER helper that still has the default PUBLIC
-- EXECUTE grant loses it; syz_app keeps explicit access.
DO $$
DECLARE
  f record;
BEGIN
  FOR f IN
    SELECT p.oid::regprocedure AS sig
    FROM pg_proc p
    WHERE p.pronamespace = 'public'::regnamespace
      AND p.prosecdef
      AND has_function_privilege('public', p.oid, 'EXECUTE')
  LOOP
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f.sig);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO syz_app', f.sig);
  END LOOP;
END $$;

-- ---------------------------------------------------------------------------
-- M11: the anonymous-stub salt never rotated. syz_app has no privilege on
-- spaces.stub_salt (it must stay secret), so rotation goes through a
-- steward-only SECURITY DEFINER helper called on every space key rotation.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION syz_rotate_stub_salt(p_space_id uuid)
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
BEGIN
  PERFORM syz_assert_space_context(p_space_id, true);
  UPDATE spaces SET stub_salt = gen_random_bytes(32) WHERE id = p_space_id;
END;
$$;
REVOKE ALL ON FUNCTION syz_rotate_stub_salt(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION syz_rotate_stub_salt(uuid) TO syz_app;
