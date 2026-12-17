-- Syz v3 Initial Schema (Plaintext Graph Skeleton + E2EE Ciphertext Envelopes)
-- All human-readable content lives exclusively inside *_ct bytea columns
-- encrypted client-side with Native Web Crypto (AES-256-GCM + 256-byte padding + AAD).

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- ---------------------------------------------------------------------------
-- Enums
-- ---------------------------------------------------------------------------
CREATE TYPE member_role AS ENUM ('steward', 'coordinator', 'member', 'observer');
CREATE TYPE membership_status AS ENUM ('pending_approval', 'active', 'revoked');
CREATE TYPE circle_kind AS ENUM ('project_crew', 'community_of_practice', 'strategic_circle');
CREATE TYPE scope_type AS ENUM ('space', 'circle');
CREATE TYPE visibility_tier AS ENUM ('space', 'circle', 'restricted');
-- Display labels: draft=Exploring, active=Executing, completed=Completed, paused/hibernated/archived=Hibernating
CREATE TYPE goal_status AS ENUM ('draft', 'active', 'paused', 'completed', 'hibernated', 'archived');
CREATE TYPE derived_readiness AS ENUM (
  'ready', 'needs_inputs', 'blocked_upstream', 'objection_held', 'paused', 'done'
);
CREATE TYPE urgency_level AS ENUM ('normal', 'time_sensitive', 'urgent');
CREATE TYPE method_status AS ENUM ('proposed_alt', 'active_required', 'completed', 'superseded', 'dropped');
CREATE TYPE resource_kind AS ENUM (
  'reusable_tool', 'consumable', 'artifact', 'space', 'permission_ref', 'general'
);
CREATE TYPE resource_status AS ENUM ('available', 'needed', 'in_use', 'depleted', 'unavailable');
CREATE TYPE requirement_role AS ENUM ('uses', 'consumes', 'requires_access');
CREATE TYPE goal_edge_type AS ENUM ('feeds', 'depends_on', 'relates_to', 'conflicts_with');
CREATE TYPE contribution_status AS ENUM ('interested', 'committed', 'completed', 'stepped_back');
CREATE TYPE objection_target_type AS ENUM ('goal', 'method', 'resource');
CREATE TYPE objection_severity AS ENUM ('question', 'concern', 'paramount_blocking');
CREATE TYPE objection_category AS ENUM ('local', 'technical', 'strategic');
CREATE TYPE objection_status AS ENUM (
  'open', 'in_discussion', 'overdue', 'escalated',
  'resolved', 'withdrawn', 'proceeded_under_dissent'
);
CREATE TYPE steward_action_type AS ENUM (
  'proceed_under_dissent', 'delete_space', 'shred_circle', 'remove_steward', 'demote_steward'
);

-- ---------------------------------------------------------------------------
-- Global Auth & Identity (Zero Email PII)
-- ---------------------------------------------------------------------------
CREATE TABLE users (
  id                    uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  webauthn_user_handle  bytea NOT NULL UNIQUE,
  identity_enc_pub      bytea NOT NULL,
  identity_sig_pub      bytea NOT NULL,
  cipher_suite          text NOT NULL DEFAULT 'v1-p256-aes256gcm-hkdf',
  key_backup_prf        bytea,
  key_backup_recovery   bytea NOT NULL,
  key_backup_passphrase bytea,
  created_at            timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE passkeys (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id         uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  credential_id   bytea NOT NULL UNIQUE,
  passkey_json    jsonb NOT NULL, -- Serialized webauthn-rs Passkey
  prf_supported   boolean NOT NULL DEFAULT false,
  created_at      timestamptz NOT NULL DEFAULT now(),
  last_used_day   date NOT NULL DEFAULT CURRENT_DATE
);
CREATE INDEX idx_passkeys_user ON passkeys (user_id);

CREATE TABLE webauthn_challenges (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  kind        text NOT NULL CHECK (kind IN ('register', 'authenticate')),
  user_id     uuid REFERENCES users(id) ON DELETE CASCADE,
  state_json  jsonb NOT NULL,
  expires_at  timestamptz NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX idx_webauthn_challenges_exp ON webauthn_challenges (expires_at);

CREATE TABLE sessions (
  token_sha256  bytea PRIMARY KEY,
  user_id       uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires_at    timestamptz NOT NULL,
  created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX idx_sessions_user ON sessions (user_id);
CREATE INDEX idx_sessions_exp ON sessions (expires_at);

-- ---------------------------------------------------------------------------
-- Spaces, Memberships, Invites, Circles & E2EE Key Envelopes
-- ---------------------------------------------------------------------------
CREATE TABLE spaces (
  id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  current_key_epoch int NOT NULL DEFAULT 1 CHECK (current_key_epoch >= 1),
  cipher_suite      text NOT NULL DEFAULT 'v1-p256-aes256gcm-hkdf',
  stub_salt         bytea NOT NULL DEFAULT gen_random_bytes(32),
  key_epoch         int NOT NULL DEFAULT 1,
  payload_ct        bytea NOT NULL, -- Encrypted { name, description }
  created_at        timestamptz NOT NULL DEFAULT now(),
  updated_at        timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE space_memberships (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  space_id      uuid NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  user_id       uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  invite_id     uuid, -- FK added after invites table creation
  role          member_role NOT NULL DEFAULT 'member',
  status        membership_status NOT NULL DEFAULT 'pending_approval',
  key_epoch     int,
  alias_ct      bytea, -- Set by joiner AFTER approval under Space Key
  approved_by   uuid REFERENCES space_memberships(id) ON DELETE SET NULL,
  last_seen_day date NOT NULL DEFAULT CURRENT_DATE,
  approved_at   timestamptz,
  created_at    timestamptz NOT NULL DEFAULT now(),
  updated_at    timestamptz NOT NULL DEFAULT now(),
  UNIQUE (space_id, user_id)
);
CREATE INDEX idx_memberships_space_status ON space_memberships (space_id, status);
CREATE INDEX idx_memberships_user ON space_memberships (user_id, status);

CREATE TABLE invites (
  id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  space_id          uuid NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  token_sha256      bytea NOT NULL UNIQUE,
  role              member_role NOT NULL DEFAULT 'member',
  target_circle_ids uuid[] NOT NULL DEFAULT '{}',
  created_by        uuid NOT NULL REFERENCES space_memberships(id) ON DELETE CASCADE,
  key_epoch         int NOT NULL,
  label_ct          bytea NOT NULL, -- Encrypted steward label under Space Key
  expires_at        timestamptz NOT NULL,
  claimed_at        timestamptz,
  revoked_at        timestamptz,
  created_at        timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX idx_invites_space ON invites (space_id) WHERE claimed_at IS NULL AND revoked_at IS NULL;

ALTER TABLE space_memberships
  ADD CONSTRAINT fk_memberships_invite
  FOREIGN KEY (invite_id) REFERENCES invites(id) ON DELETE SET NULL;

CREATE TABLE circles (
  id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  space_id          uuid NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  parent_circle_id  uuid REFERENCES circles(id) ON DELETE SET NULL,
  kind              circle_kind NOT NULL,
  is_restricted     boolean NOT NULL DEFAULT false,
  current_key_epoch int NOT NULL DEFAULT 1 CHECK (current_key_epoch >= 1),
  payload_scope     scope_type NOT NULL DEFAULT 'space',
  key_epoch         int NOT NULL DEFAULT 1,
  payload_ct        bytea NOT NULL, -- Encrypted { name, mandate }
  deleted_at        timestamptz,
  created_at        timestamptz NOT NULL DEFAULT now(),
  updated_at        timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX idx_circles_space ON circles (space_id) WHERE deleted_at IS NULL;

CREATE TABLE circle_memberships (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  space_id      uuid NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  circle_id     uuid NOT NULL REFERENCES circles(id) ON DELETE CASCADE,
  membership_id uuid NOT NULL REFERENCES space_memberships(id) ON DELETE CASCADE,
  is_steward    boolean NOT NULL DEFAULT false,
  created_at    timestamptz NOT NULL DEFAULT now(),
  UNIQUE (circle_id, membership_id)
);
CREATE INDEX idx_circle_memberships_member ON circle_memberships (membership_id);

CREATE TABLE key_envelopes (
  id                       uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  space_id                 uuid NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  scope_type               scope_type NOT NULL,
  scope_id                 uuid NOT NULL,
  key_epoch                int NOT NULL CHECK (key_epoch >= 1),
  cipher_suite             text NOT NULL DEFAULT 'v1-p256-aes256gcm-hkdf',
  recipient_membership_id  uuid NOT NULL REFERENCES space_memberships(id) ON DELETE CASCADE,
  wrapped_key              bytea NOT NULL,
  wrapped_by_membership_id uuid NOT NULL REFERENCES space_memberships(id) ON DELETE CASCADE,
  signature                bytea NOT NULL,
  created_at               timestamptz NOT NULL DEFAULT now(),
  UNIQUE (scope_type, scope_id, key_epoch, recipient_membership_id)
);
CREATE INDEX idx_key_envelopes_recipient ON key_envelopes (space_id, recipient_membership_id);

-- ---------------------------------------------------------------------------
-- Core Triad & Typed Bipartite DAG (M2+ routes populate these tables)
-- ---------------------------------------------------------------------------
CREATE TABLE goals (
  id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  space_id          uuid NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  circle_id         uuid REFERENCES circles(id) ON DELETE SET NULL,
  visibility        visibility_tier NOT NULL DEFAULT 'space',
  status            goal_status NOT NULL DEFAULT 'draft',
  derived_readiness derived_readiness NOT NULL DEFAULT 'needs_inputs',
  urgency           urgency_level NOT NULL DEFAULT 'normal',
  due_at            timestamptz,
  recurrence_rrule  text, -- Phase 4
  downstream_impact int NOT NULL DEFAULT 0,
  key_epoch         int NOT NULL,
  cipher_suite      text NOT NULL DEFAULT 'v1-p256-aes256gcm-hkdf',
  payload_ct        bytea NOT NULL, -- Encrypted { title, description, intent_context }
  created_by        uuid NOT NULL REFERENCES space_memberships(id),
  version           int NOT NULL DEFAULT 1,
  deleted_at        timestamptz,
  created_at        timestamptz NOT NULL DEFAULT now(),
  updated_at        timestamptz NOT NULL DEFAULT now(),
  completed_at      timestamptz,
  CHECK (visibility = 'space' OR circle_id IS NOT NULL)
);
CREATE INDEX idx_goals_space_active ON goals (space_id, status, derived_readiness)
  WHERE deleted_at IS NULL;

CREATE TABLE methods (
  id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  space_id           uuid NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  goal_id            uuid NOT NULL REFERENCES goals(id) ON DELETE CASCADE,
  status             method_status NOT NULL DEFAULT 'active_required',
  no_resource_needed boolean NOT NULL DEFAULT false,
  estimated_minutes  int CHECK (estimated_minutes IS NULL OR estimated_minutes > 0),
  capacity_min       int NOT NULL DEFAULT 1 CHECK (capacity_min >= 0),
  capacity_max       int CHECK (capacity_max IS NULL OR capacity_max >= capacity_min),
  sort_order         int NOT NULL DEFAULT 0,
  key_epoch          int NOT NULL,
  payload_ct         bytea NOT NULL, -- Encrypted { title, description, access_tags[], skill_tags[] }
  version            int NOT NULL DEFAULT 1,
  deleted_at         timestamptz,
  created_at         timestamptz NOT NULL DEFAULT now(),
  updated_at         timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX idx_methods_goal ON methods (goal_id, status) WHERE deleted_at IS NULL;

CREATE TABLE resources (
  id                      uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  space_id                uuid NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  scope_goal_id           uuid REFERENCES goals(id) ON DELETE SET NULL,
  is_shared               boolean NOT NULL DEFAULT false,
  payload_scope           scope_type NOT NULL DEFAULT 'space',
  payload_scope_id        uuid NOT NULL,
  kind                    resource_kind NOT NULL DEFAULT 'reusable_tool',
  status                  resource_status NOT NULL DEFAULT 'needed',
  custodian_membership_id uuid REFERENCES space_memberships(id) ON DELETE SET NULL,
  produced_by_goal_id     uuid REFERENCES goals(id) ON DELETE SET NULL,
  key_epoch               int NOT NULL,
  payload_ct              bytea NOT NULL, -- Encrypted { title, quantity_label, external_ref_url, notes }
  version                 int NOT NULL DEFAULT 1,
  deleted_at              timestamptz,
  created_at              timestamptz NOT NULL DEFAULT now(),
  updated_at              timestamptz NOT NULL DEFAULT now(),
  CHECK (is_shared = true OR scope_goal_id IS NOT NULL),
  CHECK (is_shared = false OR payload_scope = 'space')
);
CREATE INDEX idx_resources_space ON resources (space_id, is_shared, status) WHERE deleted_at IS NULL;
CREATE INDEX idx_resources_producer ON resources (produced_by_goal_id)
  WHERE produced_by_goal_id IS NOT NULL AND deleted_at IS NULL;

CREATE TABLE method_resource_requirements (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  space_id    uuid NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  method_id   uuid NOT NULL REFERENCES methods(id) ON DELETE CASCADE,
  resource_id uuid NOT NULL REFERENCES resources(id) ON DELETE CASCADE,
  role        requirement_role NOT NULL DEFAULT 'uses',
  is_required boolean NOT NULL DEFAULT true,
  UNIQUE (method_id, resource_id)
);
CREATE INDEX idx_mrr_resource ON method_resource_requirements (resource_id);

CREATE TABLE goal_edges (
  id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  space_id           uuid NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  upstream_goal_id   uuid NOT NULL REFERENCES goals(id) ON DELETE CASCADE,
  downstream_goal_id uuid NOT NULL REFERENCES goals(id) ON DELETE CASCADE,
  edge_type          goal_edge_type NOT NULL DEFAULT 'feeds',
  created_by         uuid NOT NULL REFERENCES space_memberships(id),
  created_at         timestamptz NOT NULL DEFAULT now(),
  CHECK (upstream_goal_id <> downstream_goal_id),
  UNIQUE (space_id, upstream_goal_id, downstream_goal_id, edge_type)
);
CREATE INDEX idx_goal_edges_up ON goal_edges (space_id, upstream_goal_id);
CREATE INDEX idx_goal_edges_down ON goal_edges (space_id, downstream_goal_id);

CREATE TABLE contributions (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  space_id      uuid NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  method_id     uuid NOT NULL REFERENCES methods(id) ON DELETE CASCADE,
  membership_id uuid NOT NULL REFERENCES space_memberships(id) ON DELETE CASCADE,
  status        contribution_status NOT NULL DEFAULT 'committed',
  key_epoch     int,
  note_ct       bytea, -- Optional encrypted { note }
  updated_at    timestamptz NOT NULL DEFAULT now(),
  UNIQUE (method_id, membership_id)
);
CREATE INDEX idx_contributions_method ON contributions (method_id, status);

-- ---------------------------------------------------------------------------
-- Governance: 3-Tier Objections, 2-Steward Quorum, Activity, Phase 3 Skills
-- ---------------------------------------------------------------------------
CREATE TABLE objections (
  id                      uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  space_id                uuid NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  target_type             objection_target_type NOT NULL,
  target_id               uuid NOT NULL,
  raised_by_membership_id uuid NOT NULL REFERENCES space_memberships(id),
  severity                objection_severity NOT NULL DEFAULT 'question',
  category                objection_category NOT NULL DEFAULT 'local',
  status                  objection_status NOT NULL DEFAULT 'open',
  assigned_circle_id      uuid REFERENCES circles(id) ON DELETE SET NULL,
  review_due_at           timestamptz,
  resolved_by             uuid REFERENCES space_memberships(id) ON DELETE SET NULL,
  key_epoch               int NOT NULL,
  payload_ct              bytea NOT NULL, -- Encrypted { rationale, proposed_amendment, resolution_note }
  deleted_at              timestamptz,
  created_at              timestamptz NOT NULL DEFAULT now(),
  updated_at              timestamptz NOT NULL DEFAULT now(),
  CHECK (severity <> 'paramount_blocking' OR review_due_at IS NOT NULL)
);
CREATE INDEX idx_objections_target_open ON objections (space_id, target_type, target_id)
  WHERE deleted_at IS NULL AND status IN ('open', 'in_discussion', 'overdue', 'escalated');
CREATE INDEX idx_objections_raiser_open ON objections (space_id, raised_by_membership_id)
  WHERE deleted_at IS NULL AND severity = 'paramount_blocking'
    AND status IN ('open', 'in_discussion', 'overdue', 'escalated');

CREATE TABLE steward_approvals (
  id                    uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  space_id              uuid NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  action_type           steward_action_type NOT NULL,
  target_id             uuid NOT NULL,
  steward_membership_id uuid NOT NULL REFERENCES space_memberships(id) ON DELETE CASCADE,
  key_epoch             int NOT NULL,
  reason_ct             bytea NOT NULL, -- Encrypted { reason }
  expires_at            timestamptz NOT NULL DEFAULT (now() + interval '7 days'),
  created_at            timestamptz NOT NULL DEFAULT now(),
  UNIQUE (action_type, target_id, steward_membership_id)
);

CREATE TABLE activity_events (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  space_id      uuid NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  circle_id     uuid REFERENCES circles(id) ON DELETE SET NULL,
  visibility    visibility_tier NOT NULL DEFAULT 'space',
  actor_id      uuid REFERENCES space_memberships(id) ON DELETE SET NULL,
  event_type    text NOT NULL,
  entity_type   text NOT NULL,
  entity_id     uuid NOT NULL,
  meta_json     jsonb NOT NULL DEFAULT '{}'::jsonb, -- Strictly non-PII, non-plaintext skeleton metadata
  created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX idx_activity_space_time ON activity_events (space_id, created_at DESC);

-- Phase 3 (MVP++) schema-ready table for CoP / steward peer-endorsed skills
CREATE TABLE skill_endorsements (
  id                        uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  space_id                  uuid NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
  membership_id             uuid NOT NULL REFERENCES space_memberships(id) ON DELETE CASCADE,
  endorsed_by_membership_id uuid NOT NULL REFERENCES space_memberships(id) ON DELETE CASCADE,
  endorsed_by_circle_id     uuid REFERENCES circles(id) ON DELETE SET NULL,
  key_epoch                 int NOT NULL,
  payload_ct                bytea NOT NULL, -- Encrypted { skill_tag, note }
  expires_at                timestamptz,
  revoked_at                timestamptz,
  created_at                timestamptz NOT NULL DEFAULT now()
);

-- ---------------------------------------------------------------------------
-- Least-privilege grants to syz_app (no direct access to stub_salt via RLS)
-- ---------------------------------------------------------------------------
GRANT USAGE ON SCHEMA public TO syz_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON
  users, passkeys, webauthn_challenges, sessions,
  space_memberships, invites, circles, circle_memberships,
  key_envelopes, goals, methods, resources,
  method_resource_requirements, goal_edges, contributions,
  objections, steward_approvals, activity_events, skill_endorsements
TO syz_app;

-- Column-level restriction on spaces: syz_app never reads stub_salt directly
GRANT SELECT (id, current_key_epoch, cipher_suite, key_epoch, payload_ct, created_at, updated_at),
      INSERT (id, current_key_epoch, cipher_suite, key_epoch, payload_ct),
      UPDATE (current_key_epoch, cipher_suite, key_epoch, payload_ct, updated_at),
      DELETE
ON spaces TO syz_app;
