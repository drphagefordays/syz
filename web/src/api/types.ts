import type { PublicKeyCredentialCreationOptionsJSON, PublicKeyCredentialRequestOptionsJSON } from "@simplewebauthn/browser";

export type MemberRole = "steward" | "coordinator" | "member" | "observer";
export type MembershipStatus = "pending_approval" | "active" | "revoked";
export type ScopeType = "space" | "circle";
export type StewardActionType =
  | "proceed_under_dissent"
  | "delete_space"
  | "shred_circle"
  | "remove_steward"
  | "demote_steward"
  | "promote_steward";

export interface AuthMeDto {
  user_id: string;
  user_handle_b64: string;
  cipher_suite: string;
  identity_enc_pub_b64: string;
  identity_sig_pub_b64: string;
  key_backup_prf_b64: string | null;
  key_backup_recovery_b64: string;
  key_backup_passphrase_b64: string | null;
}

export interface RegisterStartResponse {
  challenge_id: string;
  user_id: string;
  user_handle_b64: string;
  options: { publicKey: PublicKeyCredentialCreationOptionsJSON };
}

export interface LoginStartResponse {
  challenge_id: string;
  options: { publicKey: PublicKeyCredentialRequestOptionsJSON };
}

export interface KeyEnvelopeInputDto {
  scope_type: ScopeType;
  scope_id: string;
  key_epoch: number;
  cipher_suite: string;
  recipient_membership_id: string;
  wrapped_key_b64: string;
  signature_b64: string;
}

export interface KeyEnvelopeDto {
  id: string;
  space_id: string;
  scope_type: ScopeType;
  scope_id: string;
  key_epoch: number;
  cipher_suite: string;
  recipient_membership_id: string;
  wrapped_by_membership_id: string;
  wrapped_by_sig_pub_b64: string;
  /** Signer's membership status; envelopes from revoked signers stay listed (C4). */
  wrapped_by_status: MembershipStatus;
  wrapped_key_b64: string;
  signature_b64: string;
}

export interface SpaceSummaryDto {
  space_id: string;
  membership_id: string;
  role: MemberRole;
  membership_status: MembershipStatus;
  current_key_epoch: number | null;
  key_epoch: number | null;
  cipher_suite: string | null;
  payload_ct_b64: string | null;
  alias_ct_b64: string | null;
  pending_approval_count: number;
  active_steward_count: number;
  /** M-6: set when someone who held the space key lost access; cleared by rotation. */
  rotation_required_since?: string | null;
}

export interface CreateInviteResponse {
  id: string;
  token: string;
  invite_path: string;
  expires_at: string;
}

export interface InviteDto {
  id: string;
  role: MemberRole;
  target_circle_ids: string[];
  key_epoch: number;
  label_ct_b64: string;
  expires_at: string;
  claimed_at: string | null;
  revoked_at: string | null;
  created_at: string;
}

export interface ClaimInviteResponse {
  space_id: string;
  membership_id: string;
  role: MemberRole;
  status: MembershipStatus;
}

export interface MembershipDto {
  id: string;
  user_id: string;
  role: MemberRole;
  status: MembershipStatus;
  key_epoch: number | null;
  alias_ct_b64: string | null;
  invite_id: string | null;
  invite_label_ct_b64: string | null;
  invite_label_epoch: number | null;
  identity_enc_pub_b64: string;
  identity_sig_pub_b64: string;
  last_seen_day: string;
  approved_at: string | null;
  created_at: string;
}

export interface RevokeMembershipResponse {
  revoked_membership_id: string;
  orphaned_paramount_objections: number;
  rotate_epoch_recommended: boolean;
}

export interface RotateEpochResponse {
  scope_type: ScopeType;
  scope_id: string;
  new_key_epoch: number;
}

export interface StewardApprovalDto {
  id: string;
  action_type: StewardActionType;
  target_id: string;
  steward_membership_id: string;
  key_epoch: number;
  reason_ct_b64: string;
  /** Role the vote binds to (promote_steward / demote_steward); null otherwise. */
  new_role: MemberRole | null;
  expires_at: string;
  created_at: string;
}

export interface CastApprovalResponse {
  action_type: StewardActionType;
  target_id: string;
  approvals_count: number;
  required_count: number;
  executed: boolean;
  orphaned_paramount_objections: number | null;
}

export interface DecryptedSpacePayload {
  name: string;
  description: string;
}

export interface DecryptedAliasPayload {
  display_alias: string;
}

export interface DecryptedInviteLabel {
  label: string;
}

export interface DecryptedReasonPayload {
  reason: string;
}

// ---------------------------------------------------------------------------
// Milestone M2: Triad, DAG, Contributions, Clone, Trash & Activity
// ---------------------------------------------------------------------------
export type VisibilityTier = "space" | "circle" | "restricted";
export type GoalStatus = "draft" | "active" | "paused" | "completed" | "hibernated" | "archived";
export type DerivedReadiness =
  | "ready"
  | "needs_inputs"
  | "blocked_upstream"
  | "objection_held"
  | "paused"
  | "done";
export type UrgencyLevel = "normal" | "time_sensitive" | "urgent";
export type MethodStatus =
  | "proposed_alt"
  | "active_required"
  | "completed"
  | "superseded"
  | "dropped";
export type ResourceKind =
  | "reusable_tool"
  | "consumable"
  | "artifact"
  | "space"
  | "permission_ref"
  | "general";
export type ResourceStatus = "available" | "needed" | "in_use" | "depleted" | "unavailable";
export type RequirementRole = "uses" | "consumes" | "requires_access";
export type GoalEdgeType = "feeds" | "depends_on" | "relates_to" | "conflicts_with";
export type ContributionStatus = "interested" | "committed" | "completed" | "stepped_back";

export interface DecryptedGoalPayload {
  title: string;
  description: string;
  intent_context: string;
}

export interface DecryptedMethodPayload {
  title: string;
  description: string;
  access_tags: string[];
  skill_tags: string[];
}

export interface DecryptedResourcePayload {
  title: string;
  quantity_label: string;
  external_ref_url?: string;
  notes: string;
}

export interface GoalDto {
  id: string;
  space_id: string;
  circle_id: string | null;
  visibility: VisibilityTier;
  status: GoalStatus;
  derived_readiness: DerivedReadiness;
  urgency: UrgencyLevel;
  due_at: string | null;
  downstream_impact: number;
  key_epoch: number;
  cipher_suite: string;
  payload_ct_b64: string;
  created_by: string;
  version: number;
  created_at: string;
  updated_at: string;
  completed_at: string | null;
  is_linked_upstream: boolean;
}

export interface GoalDetailDto {
  goal: GoalDto;
  active_method_count: number;
  completed_method_count: number;
}

export interface MethodResourceLinkDto {
  id: string;
  resource_id: string;
  role: RequirementRole;
  is_required: boolean;
}

export interface MethodDto {
  id: string;
  goal_id: string;
  status: MethodStatus;
  no_resource_needed: boolean;
  estimated_minutes: number | null;
  capacity_min: number;
  capacity_max: number | null;
  sort_order: number;
  key_epoch: number;
  payload_ct_b64: string;
  version: number;
  resource_links: MethodResourceLinkDto[];
  created_at: string;
  updated_at: string;
}

export interface ResourceDto {
  id: string;
  space_id: string;
  scope_goal_id: string | null;
  is_shared: boolean;
  payload_scope: ScopeType;
  payload_scope_id: string;
  kind: ResourceKind;
  status: ResourceStatus;
  custodian_membership_id: string | null;
  produced_by_goal_id: string | null;
  key_epoch: number;
  payload_ct_b64: string;
  version: number;
  created_at: string;
  updated_at: string;
}

export interface GoalEdgeDto {
  id: string;
  upstream_goal_id: string;
  downstream_goal_id: string;
  edge_type: GoalEdgeType;
  created_at: string;
}

export interface ContributionDto {
  id: string;
  method_id: string;
  membership_id: string;
  status: ContributionStatus;
  key_epoch: number | null;
  note_ct_b64: string | null;
  last_seen_day: string;
  updated_at: string;
}

export interface UpsertContributionResponseDto {
  method_id: string;
  status: ContributionStatus;
  committed_count: number;
  is_gap: boolean;
  is_overlap: boolean;
  consumed_resources: {
    resource_id: string;
    is_shared: boolean;
    status: ResourceStatus;
    version: number;
  }[];
}

export interface UpstreamSkeletonResponseDto {
  root_goal_id: string;
  goals: GoalDto[];
  methods: {
    id: string;
    goal_id: string;
    status: MethodStatus;
    no_resource_needed: boolean;
    estimated_minutes: number | null;
    capacity_min: number;
    capacity_max: number | null;
    sort_order: number;
    key_epoch: number;
    payload_ct_b64: string;
  }[];
  resources: {
    id: string;
    scope_goal_id: string | null;
    is_shared: boolean;
    payload_scope: ScopeType;
    payload_scope_id: string;
    kind: ResourceKind;
    status: ResourceStatus;
    produced_by_goal_id: string | null;
    key_epoch: number;
    payload_ct_b64: string;
  }[];
  method_resource_links: {
    method_id: string;
    resource_id: string;
    role: RequirementRole;
    is_required: boolean;
  }[];
  edges: {
    upstream_goal_id: string;
    downstream_goal_id: string;
    edge_type: GoalEdgeType;
  }[];
  has_unreadable_upstream: boolean;
}

export interface CloneBatchRequestDto {
  goals: {
    id: string;
    circle_id: string | null;
    visibility: VisibilityTier;
    requested_status: GoalStatus;
    urgency: UrgencyLevel;
    key_epoch: number;
    payload_ct_b64: string;
  }[];
  new_resources: {
    id: string;
    scope_goal_id: string;
    payload_scope: ScopeType;
    payload_scope_id: string;
    kind: ResourceKind;
    status: ResourceStatus;
    produced_by_goal_id: string | null;
    key_epoch: number;
    payload_ct_b64: string;
  }[];
  methods: {
    id: string;
    goal_id: string;
    status: MethodStatus;
    no_resource_needed: boolean;
    estimated_minutes: number | null;
    capacity_min: number;
    capacity_max: number | null;
    sort_order: number;
    key_epoch: number;
    payload_ct_b64: string;
  }[];
  method_resource_links: {
    method_id: string;
    resource_id: string;
    role: RequirementRole;
    is_required: boolean;
  }[];
  edges: {
    upstream_goal_id: string;
    downstream_goal_id: string;
    edge_type: GoalEdgeType;
  }[];
}

export interface TrashItemDto {
  entity_type: "goal" | "method" | "resource";
  id: string;
  key_epoch: number;
  /** Key scope of the ciphertext (space key, or the circle key of payload_scope_id). */
  payload_scope: ScopeType;
  payload_scope_id: string;
  payload_ct_b64: string;
  deleted_at: string;
  /** Owning goal of a trashed method / local resource; null for goals and shared resources. */
  parent_goal_id: string | null;
}

export interface ActivityEventDto {
  id: string;
  actor_id: string | null;
  event_type: string;
  entity_type: string;
  entity_id: string;
  meta_json: Record<string, unknown>;
  created_at: string;
}

// ---------------------------------------------------------------------------
// Milestone M3: Circles, Anonymous Stubs Graph Snapshot & Objections
// ---------------------------------------------------------------------------
export type CircleKind = "project_crew" | "community_of_practice" | "strategic_circle";
export type ObjectionTargetType = "goal" | "method" | "resource";
export type ObjectionSeverity = "question" | "concern" | "paramount_blocking";
export type ObjectionCategory = "local" | "technical" | "strategic";
export type ObjectionStatus =
  | "open"
  | "in_discussion"
  | "overdue"
  | "escalated"
  | "resolved"
  | "withdrawn"
  | "proceeded_under_dissent";

export interface DecryptedCirclePayload {
  name: string;
  mandate: string;
}

export interface DecryptedObjectionPayload {
  rationale: string;
  proposed_amendment: string;
  resolution_note?: string;
}

export interface CircleDto {
  id: string;
  space_id: string;
  parent_circle_id: string | null;
  kind: CircleKind;
  is_restricted: boolean;
  current_key_epoch: number;
  payload_scope: ScopeType;
  key_epoch: number;
  payload_ct_b64: string;
  member_count: number;
  is_member: boolean;
  is_steward: boolean;
  created_at: string;
  /** M-6: set when someone who held this circle's key lost access; cleared by rotation. */
  rotation_required_since?: string | null;
}

export interface CircleMemberDto {
  membership_id: string;
  is_steward: boolean;
  identity_enc_pub_b64: string;
  identity_sig_pub_b64: string;
  created_at: string;
}

export interface ObjectionDto {
  id: string;
  space_id: string;
  target_type: ObjectionTargetType;
  target_id: string;
  raised_by_membership_id: string;
  raised_by_is_revoked: boolean;
  severity: ObjectionSeverity;
  category: ObjectionCategory;
  status: ObjectionStatus;
  assigned_circle_id: string | null;
  review_due_at: string | null;
  resolved_by: string | null;
  key_epoch: number;
  payload_ct_b64: string;
  target_urgency: UrgencyLevel;
  dissent_approvals_count: number;
  required_dissent_approvals: number;
  created_at: string;
  updated_at: string;
}

export interface AnonymousStubDto {
  downstream_goal_id: string;
  stub_id: string;
  is_done: boolean;
}

export interface GraphGoalDto {
  id: string;
  circle_id: string | null;
  visibility: VisibilityTier;
  status: GoalStatus;
  derived_readiness: DerivedReadiness;
  urgency: UrgencyLevel;
  due_at: string | null;
  downstream_impact: number;
  key_epoch: number;
  payload_ct_b64: string;
  created_by: string;
  version: number;
  updated_at: string;
  has_recorded_dissent: boolean;
  open_objection_count: number;
  open_question_count: number;
}

export interface GraphMethodDto {
  id: string;
  goal_id: string;
  status: MethodStatus;
  no_resource_needed: boolean;
  estimated_minutes: number | null;
  capacity_min: number;
  capacity_max: number | null;
  sort_order: number;
  key_epoch: number;
  payload_ct_b64: string;
  version: number;
}

export interface GraphResourceDto {
  id: string;
  scope_goal_id: string | null;
  is_shared: boolean;
  payload_scope: ScopeType;
  payload_scope_id: string;
  kind: ResourceKind;
  status: ResourceStatus;
  custodian_membership_id: string | null;
  produced_by_goal_id: string | null;
  key_epoch: number;
  payload_ct_b64: string;
  version: number;
}

export interface SpaceGraphSnapshotDto {
  current_space_epoch: number;
  goals: GraphGoalDto[];
  methods: GraphMethodDto[];
  resources: GraphResourceDto[];
  links: {
    method_id: string;
    resource_id: string;
    role: RequirementRole;
    is_required: boolean;
  }[];
  edges: {
    id: string;
    upstream_goal_id: string;
    downstream_goal_id: string;
    edge_type: GoalEdgeType;
  }[];
  contributions: {
    method_id: string;
    membership_id: string;
    status: ContributionStatus;
    last_seen_day: string;
  }[];
  anonymous_stubs: AnonymousStubDto[];
}
