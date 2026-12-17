-- M-6: remember that a scope key must be rotated after someone who held it
-- loses access, so the prompt survives reloads and reaches every steward.
-- The flag is set by syz_remove_member_access and cleared by key rotation.

ALTER TABLE spaces ADD COLUMN rotation_required_since TIMESTAMPTZ;
ALTER TABLE spaces ADD COLUMN payload_write_count BIGINT NOT NULL DEFAULT 0;
ALTER TABLE circles ADD COLUMN rotation_required_since TIMESTAMPTZ;
ALTER TABLE circles ADD COLUMN payload_write_count BIGINT NOT NULL DEFAULT 0;

-- spaces uses column-level grants (0001_init.sql) to hide stub_salt from syz_app,
-- so new columns on spaces must be explicitly granted.
GRANT SELECT (rotation_required_since, payload_write_count),
      UPDATE (rotation_required_since, payload_write_count)
ON spaces TO syz_app;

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
    -- Every scope whose key this member held must be rotated.
    UPDATE spaces SET rotation_required_since = COALESCE(rotation_required_since, now())
    WHERE id = p_space_id
      AND EXISTS (
        SELECT 1 FROM key_envelopes
        WHERE space_id = p_space_id AND scope_type = 'space'
          AND recipient_membership_id = p_membership_id
      );
    UPDATE circles SET rotation_required_since = COALESCE(rotation_required_since, now())
    WHERE space_id = p_space_id AND deleted_at IS NULL
      AND id IN (
        SELECT scope_id FROM key_envelopes
        WHERE space_id = p_space_id AND scope_type = 'circle'
          AND recipient_membership_id = p_membership_id
      );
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
    UPDATE circles SET rotation_required_since = COALESCE(rotation_required_since, now())
    WHERE id = p_circle_id AND space_id = p_space_id
      AND EXISTS (
        SELECT 1 FROM key_envelopes
        WHERE space_id = p_space_id AND scope_type = 'circle' AND scope_id = p_circle_id
          AND recipient_membership_id = p_membership_id
      );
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

-- M-6 + I-1: enforce rotation_required_since on payload writes and count writes per
-- scope/epoch (flagging rotation at 2^24 writes, well below NIST's 2^32 random-IV cap).
-- Runs as SECURITY DEFINER so regular members can increment the counter without direct
-- UPDATE privileges on spaces/circles.
CREATE OR REPLACE FUNCTION syz_record_payload_write(
  p_space_id uuid,
  p_scope_type scope_type,
  p_scope_id uuid,
  p_delta bigint
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  v_limit CONSTANT bigint := 16777216; -- 2^24
BEGIN
  PERFORM syz_assert_space_context(p_space_id, false);
  IF p_delta IS NULL OR p_delta < 1 THEN
    RAISE EXCEPTION 'delta must be >= 1' USING ERRCODE = '22023';
  END IF;

  IF p_scope_type = 'space' THEN
    UPDATE spaces
    SET payload_write_count = payload_write_count + p_delta,
        rotation_required_since = CASE
          WHEN payload_write_count + p_delta >= v_limit THEN COALESCE(rotation_required_since, now())
          ELSE rotation_required_since
        END
    WHERE id = p_space_id AND rotation_required_since IS NULL;
    RETURN FOUND;
  ELSE
    UPDATE circles
    SET payload_write_count = payload_write_count + p_delta,
        rotation_required_since = CASE
          WHEN payload_write_count + p_delta >= v_limit THEN COALESCE(rotation_required_since, now())
          ELSE rotation_required_since
        END
    WHERE id = p_scope_id
      AND space_id = p_space_id
      AND deleted_at IS NULL
      AND rotation_required_since IS NULL;
    RETURN FOUND;
  END IF;
END;
$$;
REVOKE ALL ON FUNCTION syz_record_payload_write(uuid, scope_type, uuid, bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION syz_record_payload_write(uuid, scope_type, uuid, bigint) TO syz_app;
