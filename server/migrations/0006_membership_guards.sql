-- 0006: membership write guards and invite re-claim (audit M1, L8).

-- ---------------------------------------------------------------------------
-- M1: `memberships_update_self_or_steward` lets an active member UPDATE their
-- own row (needed for alias_ct / key_epoch / last_seen_day). Without a WITH
-- CHECK on columns, a member could also set their own `role = 'steward'` at
-- the database layer. Row security cannot restrict columns, so a trigger
-- rejects changes to governance columns unless the caller is an active
-- steward. SECURITY DEFINER helpers (claim, remove access) run as the owner
-- role and are trusted (current_user differs from session_user there).
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION syz_guard_membership_update()
RETURNS trigger
LANGUAGE plpgsql SET search_path = public, pg_temp AS $$
BEGIN
  IF current_user IS DISTINCT FROM session_user THEN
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
