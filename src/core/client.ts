import { AuthRequiredError, MvpAuthManager } from "./auth.js";
import { DEFAULT_TENANT, MVP_API_BASE } from "./constants.js";
import { MetadataCache, type DriftWarning, type NormalizedMvpMetadata } from "./metadata.js";
import { redactSecrets } from "./redact.js";
import {
  computeActivityDiff,
  detectResponseDrift,
  findPotentialDuplicates,
  validateAndSerializeActivity,
  verifyReadAfterWrite,
  type ActivityDraft,
  type DuplicateMatch,
  type ExistingActivitySummary,
  type FieldDiff,
  type ValidationIssue,
} from "./validation.js";

export class MvpApiError extends Error {
  readonly status: number;
  readonly endpoint: string;
  readonly details?: unknown;

  constructor(status: number, endpoint: string, message: string, details?: unknown) {
    super(redactSecrets(message));
    this.name = "MvpApiError";
    this.status = status;
    this.endpoint = endpoint;
    this.details = details;
  }
}

export interface SearchActivitiesParams {
  searchKey?: string;
  pageIndex?: number;
  pageSize?: number;
  type?: string[];
  technologyFocusArea?: string[];
  targetAudience?: string[];
  startDate?: string;
  endDate?: string;
  isHighImpact?: boolean;
  sortColumn?: string;
  sortDescending?: boolean;
}

export interface SearchActivitiesResponse {
  activities: Array<Record<string, unknown>>;
  filteredCount: number;
  maxHighImpactReached: boolean;
}

export interface ActivityDetailResult {
  activity: Record<string, unknown>;
  driftWarnings: DriftWarning[];
}

export interface MutationPreviewOrResult {
  mode: "dry_run" | "executed";
  action: "create" | "update" | "delete" | "high_impact";
  valid: boolean;
  issues?: ValidationIssue[];
  duplicates?: DuplicateMatch[];
  diff?: FieldDiff[];
  payload?: Record<string, unknown>;
  activityId?: number;
  savedActivity?: Record<string, unknown>;
  readAfterWriteMismatches?: Array<{
    field: string;
    submitted: unknown;
    saved: unknown;
  }>;
  driftWarnings: DriftWarning[];
  message: string;
}

export interface BatchPlanItem {
  index: number;
  title: string;
  activityTypeName: string;
  valid: boolean;
  issues: ValidationIssue[];
  duplicates: DuplicateMatch[];
  recommendedAction: "create" | "skip_duplicate" | "fix_validation";
  serializedPayload: Record<string, unknown> | null;
}

export interface BatchPlanResult {
  totalDrafts: number;
  readyToCreate: number;
  potentialDuplicates: number;
  invalidCount: number;
  driftWarnings: DriftWarning[];
  items: BatchPlanItem[];
}

export class MvpApiClient {
  readonly auth: MvpAuthManager;
  readonly metadata: MetadataCache;
  private readonly baseUrl: string;
  private readonly tenant: string;
  private readonly fetchImpl: typeof fetch;

  constructor(options: {
    auth: MvpAuthManager;
    metadata?: MetadataCache;
    baseUrl?: string;
    tenant?: string;
    fetchImpl?: typeof fetch;
  }) {
    this.auth = options.auth;
    this.baseUrl = (options.baseUrl ?? MVP_API_BASE).replace(/\/$/, "");
    this.tenant = options.tenant ?? DEFAULT_TENANT;
    this.fetchImpl = options.fetchImpl ?? fetch;
    this.metadata =
      options.metadata ??
      new MetadataCache({
        baseUrl: this.baseUrl,
        tenant: this.tenant,
        fetchImpl: this.fetchImpl,
      });
  }

  private async requestJson<T>(
    endpoint: string,
    options: { method?: string; body?: unknown } = {},
    allowRetryOn401 = true
  ): Promise<T> {
    const session = await this.auth.getValidSession(false);
    const url = `${this.baseUrl}/${endpoint.replace(/^\//, "")}`;
    const method = options.method ?? "GET";

    const headers: Record<string, string> = {
      Authorization: `Bearer ${session.mvpAccessToken}`,
      Accept: "application/json",
    };
    if (options.body !== undefined) {
      headers["Content-Type"] = "application/json";
    }

    const res = await this.fetchImpl(url, {
      method,
      headers,
      body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
    });

    if (res.status === 401 && allowRetryOn401) {
      await this.auth.getValidSession(true);
      return this.requestJson<T>(endpoint, options, false);
    }

    if (res.status === 204) {
      return undefined as T;
    }

    const text = await res.text();
    let parsed: unknown = text;
    if (text) {
      try {
        parsed = JSON.parse(text);
      } catch {
        // Keep plain text response
      }
    }

    if (!res.ok) {
      const errObj =
        parsed && typeof parsed === "object"
          ? (parsed as Record<string, unknown>)
          : undefined;
      const nestedError =
        errObj?.error && typeof errObj.error === "object"
          ? (errObj.error as Record<string, unknown>)
          : undefined;
      const msg =
        (typeof nestedError?.message === "string" && nestedError.message) ||
        (typeof errObj?.message === "string" && errObj.message) ||
        (typeof errObj?.title === "string" && errObj.title) ||
        `HTTP ${res.status} on ${method} ${endpoint}`;
      if (res.status === 401) {
        throw new AuthRequiredError(
          "REFRESH_FAILED",
          `Unauthorized after token refresh on ${endpoint}: ${msg}`
        );
      }
      throw new MvpApiError(res.status, endpoint, msg, errObj);
    }

    return parsed as T;
  }

  async getMetadata(forceRefresh = false): Promise<NormalizedMvpMetadata> {
    return this.metadata.get(forceRefresh);
  }

  async getProfileSummary(): Promise<{
    upn: string;
    userProfileId: number;
    userProfileIdentifier: string;
    tenant: string;
    userStatus: Record<string, unknown>;
    profile?: Record<string, unknown>;
  }> {
    const session = await this.auth.getValidSession(false);
    const status = await this.requestJson<{
      userStatusModel?: Record<string, unknown>;
    }>(`UserStatus/${encodeURIComponent(session.upn)}`);

    let profile: Record<string, unknown> | undefined;
    try {
      const profRes = await this.requestJson<{
        userProfile?: Record<string, unknown>;
      }>(`mvp/UserProfiles/${session.userProfileId}`);
      profile = profRes.userProfile;
    } catch {
      // Optional enrichment; UserStatus already succeeded
    }

    return {
      upn: session.upn,
      userProfileId: session.userProfileId,
      userProfileIdentifier: session.userProfileIdentifier,
      tenant: session.tenant,
      userStatus: status.userStatusModel ?? {},
      ...(profile ? { profile } : {}),
    };
  }

  async searchActivities(
    params: SearchActivitiesParams = {}
  ): Promise<SearchActivitiesResponse> {
    const session = await this.auth.getValidSession(false);
    const body: Record<string, unknown> = {
      pageIndex: params.pageIndex ?? 1,
      pageSize: params.pageSize ?? 100,
      searchKey: params.searchKey ?? "",
      tenant: this.tenant,
      userProfileIdentifier: session.userProfileIdentifier,
      contributionTargetAudience: params.targetAudience ?? [],
      technologyFocusArea: params.technologyFocusArea ?? [],
      type: params.type ?? [],
    };
    if (params.startDate) body.startDate = params.startDate;
    if (params.endDate) body.endDate = params.endDate;
    if (params.isHighImpact !== undefined) body.isHighImpact = params.isHighImpact;
    if (params.sortColumn) body.sortColumn = params.sortColumn;
    if (params.sortDescending !== undefined)
      body.sortDescending = params.sortDescending;

    const res = await this.requestJson<{
      communityLeaderActivities?: Array<Record<string, unknown>>;
      CommunityLeaderActivities?: Array<Record<string, unknown>>;
      filteredCount?: number;
      maxHighImpactReached?: boolean;
    }>("Contributions/CommunityLeaderActivities/search", {
      method: "POST",
      body,
    });

    const activities =
      res.communityLeaderActivities ?? res.CommunityLeaderActivities ?? [];

    return {
      activities,
      filteredCount: res.filteredCount ?? activities.length,
      maxHighImpactReached: Boolean(res.maxHighImpactReached),
    };
  }

  async getActivity(id: number): Promise<ActivityDetailResult> {
    const record = await this.requestJson<Record<string, unknown>>(
      `Activities/${id}`
    );
    return {
      activity: record,
      driftWarnings: detectResponseDrift(record),
    };
  }

  async listHighImpact(): Promise<Array<Record<string, unknown>>> {
    const session = await this.auth.getValidSession(false);
    const res = await this.requestJson<{
      contributions?: Array<Record<string, unknown>>;
    }>(`Contributions/HighImpact/${session.userProfileId}/${this.tenant}`);
    return res.contributions ?? [];
  }

  async planBatch(
    drafts: unknown[],
    options?: { skipDuplicateCheck?: boolean }
  ): Promise<BatchPlanResult> {
    const meta = await this.metadata.get();
    let existing: ExistingActivitySummary[] = [];
    let userProfileId = 0;

    if (!options?.skipDuplicateCheck) {
      const session = await this.auth.getValidSession(false);
      userProfileId = session.userProfileId;
      const found = await this.searchActivities({ pageIndex: 1, pageSize: 1000 });
      existing = found.activities.map((a) => ({
        id: Number(a.id),
        title: String(a.title ?? ""),
        date: typeof a.date === "string" ? a.date : null,
        type: typeof a.type === "string" ? a.type : undefined,
        url: typeof a.url === "string" ? a.url : undefined,
      }));
    }

    const items: BatchPlanItem[] = drafts.map((draft, index) => {
      const val = validateAndSerializeActivity(draft, meta, {
        userProfileId,
        tenant: this.tenant,
      });
      const rec =
        draft && typeof draft === "object"
          ? (draft as Record<string, unknown>)
          : {};
      const title = typeof rec.title === "string" ? rec.title : "";
      const activityTypeName =
        typeof rec.activityTypeName === "string" ? rec.activityTypeName : "";

      const duplicates =
        val.valid && existing.length > 0
          ? findPotentialDuplicates(
              {
                title,
                url: typeof rec.url === "string" ? rec.url : undefined,
                date: typeof rec.date === "string" ? rec.date : "",
              },
              existing
            )
          : [];

      const recommendedAction = !val.valid
        ? "fix_validation"
        : duplicates.length > 0
          ? "skip_duplicate"
          : "create";

      return {
        index,
        title,
        activityTypeName,
        valid: val.valid,
        issues: val.issues,
        duplicates,
        recommendedAction,
        serializedPayload: val.serializedPayload?.activity ?? null,
      };
    });

    return {
      totalDrafts: items.length,
      readyToCreate: items.filter((i) => i.recommendedAction === "create").length,
      potentialDuplicates: items.filter(
        (i) => i.recommendedAction === "skip_duplicate"
      ).length,
      invalidCount: items.filter((i) => i.recommendedAction === "fix_validation")
        .length,
      driftWarnings: meta.driftWarnings,
      items,
    };
  }

  async createActivity(
    draft: unknown,
    options: { confirm?: boolean; skipDuplicateCheck?: boolean } = {}
  ): Promise<MutationPreviewOrResult> {
    const meta = await this.metadata.get();
    const session = options.confirm
      ? await this.auth.getValidSession(false)
      : (await this.auth.getStatus()).authenticated
        ? await this.auth.getValidSession(false)
        : null;

    const val = validateAndSerializeActivity(draft, meta, {
      userProfileId: session?.userProfileId ?? 0,
      tenant: this.tenant,
    });

    if (!val.valid || !val.serializedPayload) {
      return {
        mode: "dry_run",
        action: "create",
        valid: false,
        issues: val.issues,
        driftWarnings: val.driftWarnings,
        message: `Validation failed with ${val.issues.length} issue(s). No changes sent.`,
      };
    }

    let duplicates: DuplicateMatch[] = [];
    if (session && !options.skipDuplicateCheck) {
      const search = await this.searchActivities({ pageIndex: 1, pageSize: 1000 });
      const act = val.serializedPayload.activity;
      duplicates = findPotentialDuplicates(
        {
          title: String(act.title ?? ""),
          url: typeof act.url === "string" ? act.url : undefined,
          date: String(act.date ?? ""),
        },
        search.activities.map((a) => ({
          id: Number(a.id),
          title: String(a.title ?? ""),
          date: typeof a.date === "string" ? a.date : null,
          url: typeof a.url === "string" ? a.url : undefined,
        }))
      );
    }

    if (!options.confirm) {
      return {
        mode: "dry_run",
        action: "create",
        valid: true,
        duplicates,
        payload: val.serializedPayload,
        driftWarnings: val.driftWarnings,
        message:
          duplicates.length > 0
            ? `Dry-run passed validation, but found ${duplicates.length} potential duplicate(s). Review before confirming.`
            : "Dry-run passed validation with no duplicates detected. Re-run with confirm=true / --confirm to submit.",
      };
    }

    const created = await this.requestJson<{ contributionId?: number; id?: number }>(
      "Activities",
      {
        method: "POST",
        body: val.serializedPayload,
      }
    );

    const activityId = created.contributionId ?? created.id;
    if (!activityId) {
      throw new MvpApiError(
        500,
        "Activities",
        "POST /api/Activities succeeded without returning contributionId"
      );
    }

    // Read-after-write verification
    const readback = await this.getActivity(activityId);
    const mismatches = verifyReadAfterWrite(
      val.serializedPayload.activity,
      readback.activity
    );

    return {
      mode: "executed",
      action: "create",
      valid: true,
      duplicates,
      activityId,
      savedActivity: readback.activity,
      readAfterWriteMismatches: mismatches,
      driftWarnings: [...val.driftWarnings, ...readback.driftWarnings],
      message:
        mismatches.length === 0
          ? `Created and verified activity ${activityId}.`
          : `Created activity ${activityId}, but ${mismatches.length} field(s) differed on read-back.`,
    };
  }

  async updateActivity(
    id: number,
    patch: Partial<ActivityDraft>,
    options: { confirm?: boolean } = {}
  ): Promise<MutationPreviewOrResult> {
    const meta = await this.metadata.get();
    const existingDetail = await this.getActivity(id);
    const existing = existingDetail.activity;

    if (existing.editable === false) {
      return {
        mode: "dry_run",
        action: "update",
        valid: false,
        activityId: id,
        issues: [
          {
            field: "editable",
            code: "not_editable",
            message: `Activity ${id} is marked editable=false by the MVP portal and cannot be modified.`,
          },
        ],
        driftWarnings: existingDetail.driftWarnings,
        message: `Refused to update non-editable activity ${id}.`,
      };
    }

    const merged: Record<string, unknown> = {
      activityTypeName: existing.activityTypeName,
      title: existing.title,
      description: existing.description,
      privateDescription: existing.privateDescription ?? undefined,
      date: existing.date,
      dateEnd: existing.dateEnd ?? undefined,
      isCurrent: existing.isCurrent ?? undefined,
      url: existing.url ?? undefined,
      technologyFocusArea: existing.technologyFocusArea,
      additionalTechnologyAreas: existing.additionalTechnologyAreas ?? [],
      targetAudience: existing.targetAudience ?? [],
      role: existing.role || undefined,
      quantity: existing.quantity ?? undefined,
      numberOfViews: existing.numberOfViews ?? undefined,
      liveStreamViews: existing.liveStreamViews ?? undefined,
      onDemandViews: existing.onDemandViews ?? undefined,
      numberOfSessions: existing.numberOfSessions ?? undefined,
      inPersonAttendees: existing.inPersonAttendees ?? undefined,
      subscriberBase: existing.subscriberBase ?? undefined,
      microsoftEvent: existing.microsoftEvent || undefined,
      microsoftEventOther: existing.microsoftEventOther || undefined,
      isHighImpact: Boolean(existing.isHighImpact),
      imageUrl: existing.imageUrl || undefined,
      ...patch,
    };

    const val = validateAndSerializeActivity(merged, meta, {
      id,
      userProfileId: Number(existing.userProfileId),
      tenant: String(existing.tenant ?? this.tenant),
    });

    if (!val.valid || !val.serializedPayload) {
      return {
        mode: "dry_run",
        action: "update",
        valid: false,
        activityId: id,
        issues: val.issues,
        driftWarnings: [...val.driftWarnings, ...existingDetail.driftWarnings],
        message: `Update validation failed with ${val.issues.length} issue(s).`,
      };
    }

    const diff = computeActivityDiff(existing, val.serializedPayload.activity);
    if (!options.confirm) {
      return {
        mode: "dry_run",
        action: "update",
        valid: true,
        activityId: id,
        diff,
        payload: val.serializedPayload,
        driftWarnings: [...val.driftWarnings, ...existingDetail.driftWarnings],
        message:
          diff.length === 0
            ? "Dry-run shows no field changes."
            : `Dry-run shows ${diff.length} field change(s). Re-run with confirm=true / --confirm to apply.`,
      };
    }

    await this.requestJson("Activities", {
      method: "PUT",
      body: val.serializedPayload,
    });

    const readback = await this.getActivity(id);
    const mismatches = verifyReadAfterWrite(
      val.serializedPayload.activity,
      readback.activity
    );

    return {
      mode: "executed",
      action: "update",
      valid: true,
      activityId: id,
      diff,
      savedActivity: readback.activity,
      readAfterWriteMismatches: mismatches,
      driftWarnings: [...val.driftWarnings, ...readback.driftWarnings],
      message:
        mismatches.length === 0
          ? `Updated and verified activity ${id}.`
          : `Updated activity ${id}, but ${mismatches.length} field(s) differed on read-back.`,
    };
  }

  async deleteActivity(
    id: number,
    options: { confirm?: boolean } = {}
  ): Promise<MutationPreviewOrResult> {
    const existingDetail = await this.getActivity(id);
    const existing = existingDetail.activity;

    if (existing.deletable === false) {
      return {
        mode: "dry_run",
        action: "delete",
        valid: false,
        activityId: id,
        issues: [
          {
            field: "deletable",
            code: "not_deletable",
            message: `Activity ${id} is marked deletable=false by the MVP portal and cannot be deleted.`,
          },
        ],
        driftWarnings: existingDetail.driftWarnings,
        message: `Refused to delete non-deletable activity ${id}.`,
      };
    }

    if (!options.confirm) {
      return {
        mode: "dry_run",
        action: "delete",
        valid: true,
        activityId: id,
        payload: {
          id,
          title: existing.title,
          activityTypeName: existing.activityTypeName,
          date: existing.date,
          deletable: existing.deletable ?? true,
        },
        driftWarnings: existingDetail.driftWarnings,
        message: `Dry-run delete preview for activity ${id} ('${String(existing.title ?? "")}'). Re-run with confirm=true / --confirm to permanently delete.`,
      };
    }

    await this.requestJson(`Activities/${id}?isApplying=false`, {
      method: "DELETE",
    });

    // Verify deletion
    let stillPresent = false;
    try {
      await this.getActivity(id);
      stillPresent = true;
    } catch {
      stillPresent = false;
    }

    return {
      mode: "executed",
      action: "delete",
      valid: !stillPresent,
      activityId: id,
      driftWarnings: existingDetail.driftWarnings,
      message: stillPresent
        ? `DELETE returned success, but GET Activities/${id} still returned a record.`
        : `Deleted activity ${id} and verified removal.`,
    };
  }

  async setHighImpact(
    id: number,
    isHighImpact: boolean,
    options: { confirm?: boolean } = {}
  ): Promise<MutationPreviewOrResult> {
    const existingDetail = await this.getActivity(id);
    const existing = existingDetail.activity;

    if (existing.highImpactToggleable === false) {
      return {
        mode: "dry_run",
        action: "high_impact",
        valid: false,
        activityId: id,
        issues: [
          {
            field: "highImpactToggleable",
            code: "not_toggleable",
            message: `Activity ${id} has highImpactToggleable=false.`,
          },
        ],
        driftWarnings: existingDetail.driftWarnings,
        message: `Cannot toggle High Impact on activity ${id}.`,
      };
    }

    const body = { contribution: { Id: id, IsHighImpact: isHighImpact } };
    const diff: FieldDiff[] = [
      {
        field: "isHighImpact",
        before: Boolean(existing.isHighImpact),
        after: isHighImpact,
      },
    ];

    if (!options.confirm) {
      return {
        mode: "dry_run",
        action: "high_impact",
        valid: true,
        activityId: id,
        diff,
        payload: body,
        driftWarnings: existingDetail.driftWarnings,
        message: `Dry-run High Impact update for activity ${id} (${Boolean(existing.isHighImpact)} -> ${isHighImpact}). Re-run with confirm=true / --confirm to apply.`,
      };
    }

    const updated = await this.requestJson<Record<string, unknown>>(
      `Contributions/HighImpact/${id}`,
      {
        method: "PUT",
        body,
      }
    );

    return {
      mode: "executed",
      action: "high_impact",
      valid: true,
      activityId: id,
      diff,
      savedActivity: updated,
      driftWarnings: existingDetail.driftWarnings,
      message: `Set High Impact=${isHighImpact} on activity ${id}.`,
    };
  }
}
