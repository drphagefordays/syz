import type {
  ActivityEventDto,
  AuthMeDto,
  CastApprovalResponse,
  CircleDto,
  CircleKind,
  CircleMemberDto,
  ClaimInviteResponse,
  CloneBatchRequestDto,
  ContributionDto,
  ContributionStatus,
  CreateInviteResponse,
  DerivedReadiness,
  GoalDetailDto,
  GoalDto,
  GoalEdgeDto,
  GoalEdgeType,
  GoalStatus,
  InviteDto,
  KeyEnvelopeDto,
  KeyEnvelopeInputDto,
  LoginStartResponse,
  MemberRole,
  MembershipDto,
  MethodDto,
  MethodStatus,
  ObjectionCategory,
  ObjectionDto,
  ObjectionSeverity,
  ObjectionStatus,
  ObjectionTargetType,
  RegisterStartResponse,
  RequirementRole,
  ResourceDto,
  ResourceKind,
  ResourceStatus,
  RevokeMembershipResponse,
  RotateEpochResponse,
  ScopeType,
  SpaceGraphSnapshotDto,
  SpaceSummaryDto,
  StewardActionType,
  StewardApprovalDto,
  TrashItemDto,
  UpsertContributionResponseDto,
  UpstreamSkeletonResponseDto,
  UrgencyLevel,
  VisibilityTier,
} from "./types.ts";

export class ApiClientError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.name = "ApiClientError";
    this.status = status;
    this.code = code;
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`/api/v1${path}`, {
    ...init,
    credentials: "same-origin",
    headers: {
      ...(init?.body ? { "Content-Type": "application/json" } : {}),
      ...init?.headers,
    },
  });

  if (res.status === 204) {
    return undefined as T;
  }

  const text = await res.text();
  let data: unknown;
  if (text) {
    try {
      data = JSON.parse(text) as unknown;
    } catch {
      if (!res.ok) {
        throw new ApiClientError(res.status, "HTTP_ERROR", text.slice(0, 300));
      }
      throw new ApiClientError(res.status, "INVALID_JSON", "Server returned an unexpected response");
    }
  }

  if (!res.ok) {
    const errObj = data as { error?: { code?: string; message?: string } } | undefined;
    throw new ApiClientError(
      res.status,
      errObj?.error?.code ?? "HTTP_ERROR",
      errObj?.error?.message ?? `Request failed (${res.status})`
    );
  }

  return data as T;
}

export const api = {
  health: () => request<{ status: string; version: string }>("/health"),

  auth: {
    registerStart: () => request<RegisterStartResponse>("/auth/register/start", { method: "POST" }),
    registerFinish: (body: {
      challenge_id: string;
      credential: unknown;
      prf_supported: boolean;
      cipher_suite: string;
      identity_enc_pub_b64: string;
      identity_sig_pub_b64: string;
      key_backup_prf_b64: string | null;
      key_backup_recovery_b64: string;
      key_backup_passphrase_b64: string | null;
    }) => request<AuthMeDto>("/auth/register/finish", { method: "POST", body: JSON.stringify(body) }),
    loginStart: () => request<LoginStartResponse>("/auth/login/start", { method: "POST" }),
    loginFinish: (body: { challenge_id: string; credential: unknown }) =>
      request<AuthMeDto>("/auth/login/finish", { method: "POST", body: JSON.stringify(body) }),
    logout: () => request<void>("/auth/logout", { method: "POST" }),
    me: () => request<AuthMeDto>("/auth/me"),
    updateBackups: (body: {
      key_backup_prf_b64?: string | null;
      key_backup_passphrase_b64?: string | null;
    }) => request<void>("/auth/keys/backup", { method: "POST", body: JSON.stringify(body) }),
  },

  invites: {
    claim: (token: string) =>
      request<ClaimInviteResponse>("/invites/claim", {
        method: "POST",
        body: JSON.stringify({ token }),
      }),
    create: (
      spaceId: string,
      body: {
        invite_id: string;
        role: MemberRole;
        target_circle_ids?: string[];
        key_epoch: number;
        label_ct_b64: string;
        ttl_hours?: number;
      }
    ) =>
      request<CreateInviteResponse>(`/spaces/${spaceId}/invites`, {
        method: "POST",
        body: JSON.stringify(body),
      }),
    list: (spaceId: string) => request<InviteDto[]>(`/spaces/${spaceId}/invites`),
    revoke: (spaceId: string, inviteId: string) =>
      request<void>(`/spaces/${spaceId}/invites/${inviteId}`, { method: "DELETE" }),
  },

  spaces: {
    list: () => request<SpaceSummaryDto[]>("/spaces"),
    get: (spaceId: string) => request<SpaceSummaryDto>(`/spaces/${spaceId}`),
    create: (body: {
      space_id: string;
      membership_id: string;
      cipher_suite: string;
      payload_ct_b64: string;
      alias_ct_b64: string;
      founder_envelope: KeyEnvelopeInputDto;
    }) =>
      request<{ space_id: string; membership_id: string; current_key_epoch: number }>("/spaces", {
        method: "POST",
        body: JSON.stringify(body),
      }),
  },

  memberships: {
    list: (spaceId: string) => request<MembershipDto[]>(`/spaces/${spaceId}/memberships`),
    approve: (
      spaceId: string,
      membershipId: string,
      body: { envelopes: KeyEnvelopeInputDto[]; target_circle_ids?: string[] }
    ) =>
      request<void>(`/spaces/${spaceId}/memberships/${membershipId}/approve`, {
        method: "POST",
        body: JSON.stringify(body),
      }),
    updateMyAlias: (spaceId: string, body: { key_epoch: number; alias_ct_b64: string }) =>
      request<void>(`/spaces/${spaceId}/memberships/me/alias`, {
        method: "PATCH",
        body: JSON.stringify(body),
      }),
    updateRole: (spaceId: string, membershipId: string, role: MemberRole) =>
      request<void>(`/spaces/${spaceId}/memberships/${membershipId}/role`, {
        method: "PATCH",
        body: JSON.stringify({ role }),
      }),
    revoke: (spaceId: string, membershipId: string) =>
      request<RevokeMembershipResponse>(`/spaces/${spaceId}/memberships/${membershipId}`, {
        method: "DELETE",
      }),
  },

  keys: {
    listEnvelopes: (spaceId: string) =>
      request<KeyEnvelopeDto[]>(`/spaces/${spaceId}/keys/envelopes`),
    rotate: (
      spaceId: string,
      body: {
        scope_type: ScopeType;
        scope_id: string;
        expected_current_epoch: number;
        envelopes: KeyEnvelopeInputDto[];
      }
    ) =>
      request<RotateEpochResponse>(`/spaces/${spaceId}/keys/rotate`, {
        method: "POST",
        body: JSON.stringify(body),
      }),
    reencryptSpace: (
      spaceId: string,
      body: { key_epoch: number; payload_ct_b64: string; prune_unused_epochs?: boolean }
    ) =>
      request<{ pruned_envelopes: number }>(`/spaces/${spaceId}/keys/reencrypt-space`, {
        method: "POST",
        body: JSON.stringify(body),
      }),
  },

  approvals: {
    list: (spaceId: string) => request<StewardApprovalDto[]>(`/spaces/${spaceId}/approvals`),
    cast: (
      spaceId: string,
      body: {
        action_type: StewardActionType;
        target_id: string;
        key_epoch: number;
        reason_ct_b64: string;
        new_role?: MemberRole;
      }
    ) =>
      request<CastApprovalResponse>(`/spaces/${spaceId}/approvals`, {
        method: "POST",
        body: JSON.stringify(body),
      }),
  },

  goals: {
    list: (
      spaceId: string,
      params?: { status?: GoalStatus; readiness?: DerivedReadiness; needs_scoping?: boolean }
    ) => {
      const qs = new URLSearchParams();
      if (params?.status) qs.set("status", params.status);
      if (params?.readiness) qs.set("readiness", params.readiness);
      if (params?.needs_scoping) qs.set("needs_scoping", "true");
      const suffix = qs.toString() ? `?${qs.toString()}` : "";
      return request<GoalDto[]>(`/spaces/${spaceId}/goals${suffix}`);
    },
    get: (spaceId: string, goalId: string) =>
      request<GoalDetailDto>(`/spaces/${spaceId}/goals/${goalId}`),
    create: (
      spaceId: string,
      body: {
        goal_id: string;
        circle_id?: string | null;
        visibility?: VisibilityTier;
        urgency?: UrgencyLevel;
        due_at?: string | null;
        key_epoch: number;
        payload_ct_b64: string;
      }
    ) =>
      request<GoalDto>(`/spaces/${spaceId}/goals`, {
        method: "POST",
        body: JSON.stringify(body),
      }),
    update: (
      spaceId: string,
      goalId: string,
      body: {
        expected_version: number;
        key_epoch?: number;
        payload_ct_b64?: string;
        urgency?: UrgencyLevel;
        due_at?: string | null;
      }
    ) =>
      request<GoalDto>(`/spaces/${spaceId}/goals/${goalId}`, {
        method: "PATCH",
        body: JSON.stringify(body),
      }),
    publish: (spaceId: string, goalId: string) =>
      request<GoalDto>(`/spaces/${spaceId}/goals/${goalId}/publish`, { method: "POST" }),
    transitionStatus: (spaceId: string, goalId: string, status: GoalStatus) =>
      request<GoalDto>(`/spaces/${spaceId}/goals/${goalId}/status`, {
        method: "POST",
        body: JSON.stringify({ status }),
      }),
    softDelete: (spaceId: string, goalId: string) =>
      request<void>(`/spaces/${spaceId}/goals/${goalId}`, { method: "DELETE" }),
    shred: (spaceId: string, goalId: string) =>
      request<void>(`/spaces/${spaceId}/goals/${goalId}/shred`, { method: "DELETE" }),
  },

  methods: {
    list: (spaceId: string, goalId: string) =>
      request<MethodDto[]>(`/spaces/${spaceId}/goals/${goalId}/methods`),
    create: (
      spaceId: string,
      goalId: string,
      body: {
        method_id: string;
        status?: MethodStatus;
        no_resource_needed?: boolean;
        estimated_minutes?: number | null;
        capacity_min?: number;
        capacity_max?: number | null;
        sort_order?: number;
        key_epoch: number;
        payload_ct_b64: string;
      }
    ) =>
      request<MethodDto>(`/spaces/${spaceId}/goals/${goalId}/methods`, {
        method: "POST",
        body: JSON.stringify(body),
      }),
    update: (
      spaceId: string,
      methodId: string,
      body: {
        expected_version: number;
        status?: MethodStatus;
        no_resource_needed?: boolean;
        estimated_minutes?: number | null;
        capacity_min?: number;
        capacity_max?: number | null;
        sort_order?: number;
        key_epoch?: number;
        payload_ct_b64?: string;
      }
    ) =>
      request<void>(`/spaces/${spaceId}/methods/${methodId}`, {
        method: "PATCH",
        body: JSON.stringify(body),
      }),
    softDelete: (spaceId: string, methodId: string) =>
      request<void>(`/spaces/${spaceId}/methods/${methodId}`, { method: "DELETE" }),
    shred: (spaceId: string, methodId: string) =>
      request<void>(`/spaces/${spaceId}/methods/${methodId}/shred`, { method: "DELETE" }),
    linkResource: (
      spaceId: string,
      methodId: string,
      body: { resource_id: string; role?: RequirementRole; is_required?: boolean }
    ) =>
      request<void>(`/spaces/${spaceId}/methods/${methodId}/resources`, {
        method: "POST",
        body: JSON.stringify(body),
      }),
    unlinkResource: (spaceId: string, methodId: string, resourceId: string) =>
      request<void>(`/spaces/${spaceId}/methods/${methodId}/resources/${resourceId}`, {
        method: "DELETE",
      }),
  },

  resources: {
    list: (spaceId: string, goalId?: string) => {
      const qs = goalId ? `?goal_id=${encodeURIComponent(goalId)}` : "";
      return request<ResourceDto[]>(`/spaces/${spaceId}/resources${qs}`);
    },
    create: (
      spaceId: string,
      body: {
        resource_id: string;
        scope_goal_id: string;
        kind?: ResourceKind;
        status?: ResourceStatus;
        custodian_membership_id?: string | null;
        key_epoch: number;
        payload_ct_b64: string;
      }
    ) =>
      request<ResourceDto>(`/spaces/${spaceId}/resources`, {
        method: "POST",
        body: JSON.stringify(body),
      }),
    update: (
      spaceId: string,
      resourceId: string,
      body: {
        expected_version: number;
        kind?: ResourceKind;
        status?: ResourceStatus;
        custodian_membership_id?: string | null;
        key_epoch?: number;
        payload_ct_b64?: string;
      }
    ) =>
      request<void>(`/spaces/${spaceId}/resources/${resourceId}`, {
        method: "PATCH",
        body: JSON.stringify(body),
      }),
    share: (
      spaceId: string,
      resourceId: string,
      body: { expected_version: number; key_epoch: number; payload_ct_b64: string }
    ) =>
      request<void>(`/spaces/${spaceId}/resources/${resourceId}/share`, {
        method: "POST",
        body: JSON.stringify(body),
      }),
    promoteToGoal: (
      spaceId: string,
      resourceId: string,
      body: {
        new_goal_id: string;
        urgency?: UrgencyLevel;
        key_epoch: number;
        goal_payload_ct_b64: string;
      }
    ) =>
      request<{ resource_id: string; produced_by_goal_id: string }>(
        `/spaces/${spaceId}/resources/${resourceId}/promote-to-goal`,
        { method: "POST", body: JSON.stringify(body) }
      ),
    softDelete: (spaceId: string, resourceId: string) =>
      request<void>(`/spaces/${spaceId}/resources/${resourceId}`, { method: "DELETE" }),
    shred: (spaceId: string, resourceId: string) =>
      request<void>(`/spaces/${spaceId}/resources/${resourceId}/shred`, { method: "DELETE" }),
  },

  edges: {
    list: (spaceId: string) => request<GoalEdgeDto[]>(`/spaces/${spaceId}/edges`),
    create: (
      spaceId: string,
      body: { upstream_goal_id: string; downstream_goal_id: string; edge_type?: GoalEdgeType }
    ) =>
      request<GoalEdgeDto>(`/spaces/${spaceId}/edges`, {
        method: "POST",
        body: JSON.stringify(body),
      }),
    delete: (spaceId: string, edgeId: string) =>
      request<void>(`/spaces/${spaceId}/edges/${edgeId}`, { method: "DELETE" }),
  },

  contributions: {
    list: (spaceId: string, methodId: string) =>
      request<ContributionDto[]>(`/spaces/${spaceId}/methods/${methodId}/contributions`),
    upsert: (
      spaceId: string,
      methodId: string,
      body: { status: ContributionStatus; key_epoch?: number; note_ct_b64?: string }
    ) =>
      request<UpsertContributionResponseDto>(
        `/spaces/${spaceId}/methods/${methodId}/contribution`,
        { method: "PUT", body: JSON.stringify(body) }
      ),
  },

  clone: {
    getUpstreamSkeleton: (spaceId: string, goalId: string) =>
      request<UpstreamSkeletonResponseDto>(
        `/spaces/${spaceId}/goals/${goalId}/upstream-skeleton`
      ),
    submitBatch: (spaceId: string, body: CloneBatchRequestDto) =>
      request<{ created_goal_ids: string[] }>(`/spaces/${spaceId}/goals/clone-batch`, {
        method: "POST",
        body: JSON.stringify(body),
      }),
  },

  trash: {
    list: (spaceId: string) => request<TrashItemDto[]>(`/spaces/${spaceId}/trash`),
    restore: (spaceId: string, entityType: "goal" | "method" | "resource", entityId: string) =>
      request<void>(`/spaces/${spaceId}/trash/${entityType}/${entityId}/restore`, {
        method: "POST",
      }),
    purge: (spaceId: string, entityType: "goal" | "method" | "resource", entityId: string) =>
      request<void>(`/spaces/${spaceId}/trash/${entityType}/${entityId}`, {
        method: "DELETE",
      }),
  },

  activity: {
    list: (spaceId: string, params?: { since?: string; limit?: number }) => {
      const qs = new URLSearchParams();
      if (params?.since) qs.set("since", params.since);
      if (params?.limit) qs.set("limit", String(params.limit));
      const suffix = qs.toString() ? `?${qs.toString()}` : "";
      return request<ActivityEventDto[]>(`/spaces/${spaceId}/activity${suffix}`);
    },
  },

  graph: {
    snapshot: (spaceId: string) =>
      request<SpaceGraphSnapshotDto>(`/spaces/${spaceId}/graph`),
  },

  circles: {
    list: (spaceId: string) => request<CircleDto[]>(`/spaces/${spaceId}/circles`),
    create: (
      spaceId: string,
      body: {
        circle_id: string;
        parent_circle_id?: string | null;
        kind: CircleKind;
        is_restricted?: boolean;
        key_epoch: number;
        payload_ct_b64: string;
        envelopes: KeyEnvelopeInputDto[];
        initial_member_ids?: string[];
      }
    ) =>
      request<CircleDto>(`/spaces/${spaceId}/circles`, {
        method: "POST",
        body: JSON.stringify(body),
      }),
    listMembers: (spaceId: string, circleId: string) =>
      request<CircleMemberDto[]>(`/spaces/${spaceId}/circles/${circleId}/members`),
    addMember: (
      spaceId: string,
      circleId: string,
      body: { membership_id: string; is_steward?: boolean; envelopes: KeyEnvelopeInputDto[] }
    ) =>
      request<void>(`/spaces/${spaceId}/circles/${circleId}/members`, {
        method: "POST",
        body: JSON.stringify(body),
      }),
    removeMember: (spaceId: string, circleId: string, membershipId: string) =>
      request<void>(`/spaces/${spaceId}/circles/${circleId}/members/${membershipId}`, {
        method: "DELETE",
      }),
    changeGoalVisibility: (
      spaceId: string,
      goalId: string,
      body: {
        visibility: VisibilityTier;
        circle_id: string | null;
        key_epoch: number;
        goal_payload_ct_b64: string;
        methods?: { id: string; payload_ct_b64: string }[];
        local_resources?: { id: string; payload_ct_b64: string }[];
        contribution_notes?: { id: string; payload_ct_b64: string }[];
        expected_version?: number;
      }
    ) =>
      request<void>(`/spaces/${spaceId}/goals/${goalId}/visibility`, {
        method: "POST",
        body: JSON.stringify(body),
      }),
  },

  objections: {
    list: (
      spaceId: string,
      params?: {
        target_type?: ObjectionTargetType;
        target_id?: string;
        circle_id?: string;
        status?: ObjectionStatus;
        escalated_only?: boolean;
      }
    ) => {
      const qs = new URLSearchParams();
      if (params?.target_type) qs.set("target_type", params.target_type);
      if (params?.target_id) qs.set("target_id", params.target_id);
      if (params?.circle_id) qs.set("circle_id", params.circle_id);
      if (params?.status) qs.set("status", params.status);
      if (params?.escalated_only) qs.set("escalated_only", "true");
      const suffix = qs.toString() ? `?${qs.toString()}` : "";
      return request<ObjectionDto[]>(`/spaces/${spaceId}/objections${suffix}`);
    },
    create: (
      spaceId: string,
      body: {
        objection_id: string;
        target_type: ObjectionTargetType;
        target_id: string;
        severity: ObjectionSeverity;
        category: ObjectionCategory;
        assigned_circle_id?: string | null;
        review_due_at?: string | null;
        key_epoch: number;
        payload_ct_b64: string;
      }
    ) =>
      request<ObjectionDto>(`/spaces/${spaceId}/objections`, {
        method: "POST",
        body: JSON.stringify(body),
      }),
    update: (
      spaceId: string,
      objectionId: string,
      body: {
        status?: ObjectionStatus;
        assigned_circle_id?: string | null;
        category?: ObjectionCategory;
        key_epoch?: number;
        payload_ct_b64?: string;
      }
    ) =>
      request<void>(`/spaces/${spaceId}/objections/${objectionId}`, {
        method: "PATCH",
        body: JSON.stringify(body),
      }),
    softDelete: (spaceId: string, objectionId: string) =>
      request<void>(`/spaces/${spaceId}/objections/${objectionId}`, { method: "DELETE" }),
  },
};
