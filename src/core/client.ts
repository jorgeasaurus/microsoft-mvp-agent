import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { AuthRequiredError, MvpAuthManager } from "./auth.js";
import { DEFAULT_TENANT, MVP_API_BASE } from "./constants.js";
import {
  MetadataCache,
  type DriftWarning,
  type NormalizedMvpMetadata,
} from "./metadata.js";
import { redactSecrets, safeErrorMessage } from "./redact.js";
import {
  computeActivityDiff,
  detectResponseDrift,
  findPotentialDuplicates,
  validateAndMergeActivityUpdate,
  validateAndSerializeActivity,
  verifyReadAfterWrite,
  type ActivityDraft,
  type DuplicateMatch,
  type ExistingActivitySummary,
  type FieldDiff,
  type ValidationIssue,
} from "./validation.js";

const DEFAULT_API_TIMEOUT_MS = 15_000;
const CONFIRMATION_TTL_MS = 10 * 60 * 1000;
const DEDUPE_PAGE_SIZE = 250;
const DEDUPE_MAX_PAGES = 20;
const DEFAULT_MAX_RETRIES = 3;
const DEFAULT_RETRY_BASE_DELAY_MS = 200;
const MAX_RETRY_DELAY_MS = 5_000;
const MAX_TOTAL_RETRY_DELAY_MS = 8_000;

export function parseRetryAfterMs(
  headerValue: string | null,
  nowMs: number = Date.now()
): number | null {
  if (!headerValue) return null;
  const trimmed = headerValue.trim();
  if (!trimmed) return null;
  if (/^\d+$/.test(trimmed)) {
    return Number(trimmed) * 1000;
  }
  const parsedDate = Date.parse(trimmed);
  if (!Number.isNaN(parsedDate)) {
    return Math.max(0, parsedDate - nowMs);
  }
  return null;
}

export class MvpApiError extends Error {
  readonly status: number;
  readonly endpoint: string;
  readonly details?: unknown;

  constructor(
    status: number,
    endpoint: string,
    message: string,
    details?: unknown
  ) {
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

export type DuplicateCheckStatus =
  | "completed"
  | "skipped_by_option"
  | "skipped_unauthenticated";

export interface MutationPreviewOrResult {
  mode: "dry_run" | "executed";
  action: "create" | "update" | "delete" | "high_impact";
  valid: boolean;
  issues?: ValidationIssue[];
  duplicates?: DuplicateMatch[];
  duplicateCheckStatus?: DuplicateCheckStatus;
  diff?: FieldDiff[];
  payload?: Record<string, unknown>;
  confirmationToken?: string;
  confirmationExpiresAt?: string;
  activityId?: number;
  savedActivity?: Record<string, unknown>;
  verification?: "verified" | "failed";
  verificationError?: string;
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
  duplicateCheckStatus: DuplicateCheckStatus;
  driftWarnings: DriftWarning[];
  items: BatchPlanItem[];
}

function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((v) => canonicalJson(v)).join(",")}]`;
  }
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => a.localeCompare(b));
  return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalJson(v)}`).join(",")}}`;
}

function sha256Hex(value: unknown): string {
  return crypto.createHash("sha256").update(canonicalJson(value)).digest("hex");
}

function getDefaultConfirmSecretPath(): string {
  if (process.platform === "win32") {
    const base =
      process.env.LOCALAPPDATA || path.join(os.homedir(), "AppData", "Local");
    return path.join(base, "microsoft-mvp-agent", "confirm.key");
  }
  return path.join(os.homedir(), ".config", "microsoft-mvp", "confirm.key");
}

function loadOrCreateLocalConfirmSecret(): Buffer {
  const envKey = process.env.SESSION_ENCRYPTION_KEY?.trim();
  if (envKey) {
    return crypto
      .createHash("sha256")
      .update(`mvp-confirm-v1:${envKey}`)
      .digest();
  }
  if (process.env.MVP_SESSION_STORE === "memory") {
    return crypto.randomBytes(32);
  }
  try {
    const keyPath = getDefaultConfirmSecretPath();
    if (fs.existsSync(keyPath)) {
      const existing = fs.readFileSync(keyPath, "utf8").trim();
      if (/^[0-9a-fA-F]{64}$/.test(existing)) {
        return Buffer.from(existing, "hex");
      }
    }
    const fresh = crypto.randomBytes(32);
    fs.mkdirSync(path.dirname(keyPath), { recursive: true });
    fs.writeFileSync(keyPath, fresh.toString("hex"), {
      encoding: "utf8",
      mode: 0o600,
    });
    return fresh;
  } catch {
    return crypto.randomBytes(32);
  }
}

export class MvpApiClient {
  readonly auth: MvpAuthManager;
  readonly metadata: MetadataCache;
  private readonly baseUrl: string;
  private readonly tenant: string;
  private readonly fetchImpl: typeof fetch;
  private readonly timeoutMs: number;
  private readonly confirmSecret: Buffer;
  private readonly nowFn: () => number;
  private readonly maxRetries: number;
  private readonly retryBaseDelayMs: number;
  private readonly maxTotalRetryDelayMs: number;
  private readonly sleepFn: (ms: number) => Promise<void>;

  constructor(options: {
    auth: MvpAuthManager;
    metadata?: MetadataCache;
    baseUrl?: string;
    tenant?: string;
    fetchImpl?: typeof fetch;
    timeoutMs?: number;
    confirmationSecret?: string | Buffer;
    nowFn?: () => number;
    maxRetries?: number;
    retryBaseDelayMs?: number;
    maxTotalRetryDelayMs?: number;
    sleepFn?: (ms: number) => Promise<void>;
  }) {
    this.auth = options.auth;
    this.baseUrl = (options.baseUrl ?? MVP_API_BASE).replace(/\/$/, "");
    this.tenant = options.tenant ?? DEFAULT_TENANT;
    this.fetchImpl = options.fetchImpl ?? fetch;
    this.timeoutMs = options.timeoutMs ?? DEFAULT_API_TIMEOUT_MS;
    this.nowFn = options.nowFn ?? (() => Date.now());
    this.maxRetries = options.maxRetries ?? DEFAULT_MAX_RETRIES;
    this.retryBaseDelayMs =
      options.retryBaseDelayMs ?? DEFAULT_RETRY_BASE_DELAY_MS;
    this.maxTotalRetryDelayMs =
      options.maxTotalRetryDelayMs ?? MAX_TOTAL_RETRY_DELAY_MS;
    this.sleepFn =
      options.sleepFn ??
      ((ms) => new Promise((resolve) => setTimeout(resolve, ms)));
    this.confirmSecret =
      typeof options.confirmationSecret === "string"
        ? crypto
            .createHash("sha256")
            .update(options.confirmationSecret)
            .digest()
        : options.confirmationSecret ?? loadOrCreateLocalConfirmSecret();
    this.metadata =
      options.metadata ??
      new MetadataCache({
        baseUrl: this.baseUrl,
        tenant: this.tenant,
        fetchImpl: this.fetchImpl,
        timeoutMs: this.timeoutMs,
      });
  }

  private signConfirmationToken(binding: {
    action: "create" | "update" | "delete" | "high_impact";
    id: number;
    payloadHash: string;
    existingHash: string;
    allowDuplicate: boolean;
  }): { token: string; expiresAt: string } {
    const exp = this.nowFn() + CONFIRMATION_TTL_MS;
    const msg = `${exp}.${canonicalJson(binding)}`;
    const mac = crypto
      .createHmac("sha256", this.confirmSecret)
      .update(msg)
      .digest("base64url");
    return {
      token: `${exp}.${mac}`,
      expiresAt: new Date(exp).toISOString(),
    };
  }

  private verifyConfirmationToken(
    supplied: string | undefined,
    binding: {
      action: "create" | "update" | "delete" | "high_impact";
      id: number;
      payloadHash: string;
      existingHash: string;
      allowDuplicate: boolean;
    }
  ): { ok: true } | { ok: false; code: string; message: string } {
    if (!supplied || typeof supplied !== "string") {
      return {
        ok: false,
        code: "confirmation_token_required",
        message:
          "confirm=true requires the confirmationToken returned by a prior dry-run preview for this exact payload.",
      };
    }
    const dot = supplied.indexOf(".");
    if (dot <= 0) {
      return {
        ok: false,
        code: "confirmation_token_invalid",
        message: "Malformed confirmationToken. Re-run dry-run preview first.",
      };
    }
    const exp = Number(supplied.slice(0, dot));
    const mac = supplied.slice(dot + 1);
    if (!Number.isFinite(exp) || exp <= 0) {
      return {
        ok: false,
        code: "confirmation_token_invalid",
        message: "Invalid confirmationToken expiry. Re-run dry-run preview first.",
      };
    }
    if (this.nowFn() > exp) {
      return {
        ok: false,
        code: "confirmation_token_expired",
        message:
          "confirmationToken expired (>10 minutes old). Re-run dry-run preview to get a fresh token.",
      };
    }

    const expectedMac = crypto
      .createHmac("sha256", this.confirmSecret)
      .update(`${exp}.${canonicalJson(binding)}`)
      .digest("base64url");
    const a = Buffer.from(mac, "utf8");
    const b = Buffer.from(expectedMac, "utf8");
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      return {
        ok: false,
        code: "confirmation_token_mismatch",
        message:
          "confirmationToken does not match this action, payload, or current server record. Re-run dry-run preview and confirm the updated diff.",
      };
    }
    return { ok: true };
  }

  private async requestJson<T>(
    endpoint: string,
    options: {
      method?: string;
      body?: unknown;
      allowEmptyBody?: boolean;
      allowPrimitiveJson?: boolean;
      retryOn5xx?: boolean;
    } = {},
    allowRetryOn401 = true
  ): Promise<T> {
    const url = `${this.baseUrl}/${endpoint.replace(/^\//, "")}`;
    const method = (options.method ?? "GET").toUpperCase();
    const retryOn5xx =
      options.retryOn5xx ?? (method !== "POST" && method !== "DELETE");

    let res!: Response;
    let totalRetryDelayMs = 0;
    for (let attempt = 0; ; attempt++) {
      const session = await this.auth.getValidSession(false);
      const headers: Record<string, string> = {
        Authorization: `Bearer ${session.mvpAccessToken}`,
        Accept: "application/json",
      };
      if (options.body !== undefined) {
        headers["Content-Type"] = "application/json";
      }

      res = await this.fetchImpl(url, {
        method,
        headers,
        body:
          options.body !== undefined ? JSON.stringify(options.body) : undefined,
        signal: AbortSignal.timeout(this.timeoutMs),
      });

      if (res.status === 401 && allowRetryOn401) {
        await res.body?.cancel().catch(() => {});
        await this.auth.getValidSession(true);
        return this.requestJson<T>(endpoint, options, false);
      }

      const is429 = res.status === 429;
      const isRetryable5xx =
        retryOn5xx && res.status >= 500 && res.status <= 599;
      if ((is429 || isRetryable5xx) && attempt < this.maxRetries) {
        const retryAfterMs = is429
          ? parseRetryAfterMs(res.headers.get("retry-after"), this.nowFn())
          : null;
        const expDelayMs = Math.min(
          MAX_RETRY_DELAY_MS,
          this.retryBaseDelayMs * 2 ** attempt
        );
        const delayMs = retryAfterMs !== null ? retryAfterMs : expDelayMs;
        if (totalRetryDelayMs + delayMs > this.maxTotalRetryDelayMs) {
          break;
        }
        totalRetryDelayMs += delayMs;
        await res.body?.cancel().catch(() => {});
        if (delayMs > 0) {
          await this.sleepFn(delayMs);
        }
        continue;
      }

      break;
    }

    if (res.status === 204) {
      return undefined as T;
    }

    const text = await res.text();
    let parsed: unknown = undefined;
    let isValidJson = false;
    if (text.trim()) {
      try {
        parsed = JSON.parse(text);
        isValidJson = true;
      } catch {
        isValidJson = false;
      }
    }

    if (!res.ok) {
      const errObj =
        isValidJson && parsed && typeof parsed === "object"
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

    if (!text.trim()) {
      if (options.allowEmptyBody) {
        return undefined as T;
      }
      throw new MvpApiError(
        res.status,
        endpoint,
        `Unexpected empty response body on ${method} ${endpoint}`
      );
    }

    if (!isValidJson) {
      throw new MvpApiError(
        res.status,
        endpoint,
        `Expected valid JSON response on ${method} ${endpoint}`
      );
    }

    if (
      !options.allowPrimitiveJson &&
      (parsed === null || typeof parsed !== "object")
    ) {
      throw new MvpApiError(
        res.status,
        endpoint,
        `Expected JSON object/array response on ${method} ${endpoint}`
      );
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
    if (params.isHighImpact !== undefined)
      body.isHighImpact = params.isHighImpact;
    if (params.sortColumn) body.sortColumn = params.sortColumn;
    if (params.sortDescending !== undefined)
      body.sortDescending = params.sortDescending;

    const res = await this.requestJson<{
      communityLeaderActivities?: unknown;
      CommunityLeaderActivities?: unknown;
      filteredCount?: number;
      maxHighImpactReached?: boolean;
    }>("Contributions/CommunityLeaderActivities/search", {
      method: "POST",
      body,
      retryOn5xx: true,
    });

    const rawList =
      res.communityLeaderActivities ?? res.CommunityLeaderActivities;
    if (!Array.isArray(rawList)) {
      throw new MvpApiError(
        502,
        "Contributions/CommunityLeaderActivities/search",
        "Search response missing expected communityLeaderActivities array (possible API schema drift)."
      );
    }

    const activities = rawList as Array<Record<string, unknown>>;
    return {
      activities,
      filteredCount:
        typeof res.filteredCount === "number"
          ? res.filteredCount
          : activities.length,
      maxHighImpactReached: Boolean(res.maxHighImpactReached),
    };
  }

  private async fetchAllActivitiesForDedupe(): Promise<
    ExistingActivitySummary[]
  > {
    const all: ExistingActivitySummary[] = [];
    for (let pageIndex = 1; pageIndex <= DEDUPE_MAX_PAGES; pageIndex++) {
      const page = await this.searchActivities({
        pageIndex,
        pageSize: DEDUPE_PAGE_SIZE,
      });
      for (const a of page.activities) {
        all.push({
          id: Number(a.id),
          title: String(a.title ?? ""),
          date: typeof a.date === "string" ? a.date : null,
          type: typeof a.type === "string" ? a.type : undefined,
          url: typeof a.url === "string" ? a.url : undefined,
        });
      }
      if (
        page.activities.length === 0 ||
        all.length >= page.filteredCount ||
        page.activities.length < DEDUPE_PAGE_SIZE
      ) {
        break;
      }
    }
    return all;
  }

  async getActivity(id: number): Promise<ActivityDetailResult> {
    const record = await this.requestJson<Record<string, unknown>>(
      `Activities/${id}`
    );
    if (Array.isArray(record)) {
      throw new MvpApiError(
        502,
        `Activities/${id}`,
        "Expected Activity object but received array."
      );
    }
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
    return Array.isArray(res.contributions) ? res.contributions : [];
  }

  async planBatch(
    drafts: unknown[],
    options?: { skipDuplicateCheck?: boolean }
  ): Promise<BatchPlanResult> {
    const meta = await this.metadata.get();
    let existing: ExistingActivitySummary[] = [];
    let userProfileId = 0;
    let duplicateCheckStatus: DuplicateCheckStatus = "skipped_by_option";

    if (!options?.skipDuplicateCheck) {
      const session = await this.auth.getValidSession(false);
      userProfileId = session.userProfileId;
      existing = await this.fetchAllActivitiesForDedupe();
      duplicateCheckStatus = "completed";
    }

    const seenInBatch: ExistingActivitySummary[] = [];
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
      const url = typeof rec.url === "string" ? rec.url : undefined;
      const date = typeof rec.date === "string" ? rec.date : "";

      const profileMatches =
        val.valid && duplicateCheckStatus === "completed" && existing.length > 0
          ? findPotentialDuplicates(
              { title, url, date },
              existing,
              "existing_profile"
            )
          : [];

      const batchMatches =
        val.valid && seenInBatch.length > 0
          ? findPotentialDuplicates(
              { title, url, date },
              seenInBatch,
              "batch_draft"
            )
          : [];

      const duplicates = [...profileMatches, ...batchMatches];

      if (val.valid) {
        seenInBatch.push({
          id: -(index + 1),
          title,
          date,
          url,
        });
      }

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
      readyToCreate: items.filter((i) => i.recommendedAction === "create")
        .length,
      potentialDuplicates: items.filter(
        (i) => i.recommendedAction === "skip_duplicate"
      ).length,
      invalidCount: items.filter((i) => i.recommendedAction === "fix_validation")
        .length,
      duplicateCheckStatus,
      driftWarnings: meta.driftWarnings,
      items,
    };
  }

  async createActivity(
    draft: unknown,
    options: {
      confirm?: boolean;
      confirmationToken?: string;
      allowDuplicate?: boolean;
      skipDuplicateCheck?: boolean;
    } = {}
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
    let duplicateCheckStatus: DuplicateCheckStatus = "skipped_unauthenticated";
    if (options.skipDuplicateCheck) {
      duplicateCheckStatus = "skipped_by_option";
    } else if (session) {
      const existing = await this.fetchAllActivitiesForDedupe();
      duplicateCheckStatus = "completed";
      const act = val.serializedPayload.activity;
      duplicates = findPotentialDuplicates(
        {
          title: String(act.title ?? ""),
          url: typeof act.url === "string" ? act.url : undefined,
          date: String(act.date ?? ""),
        },
        existing
      );
    }

    const highConfidenceDupes = duplicates.filter(
      (d) => d.confidence === "high"
    );
    const allowDuplicate = Boolean(options.allowDuplicate);
    const binding = {
      action: "create" as const,
      id: 0,
      payloadHash: sha256Hex(val.serializedPayload),
      existingHash: "none",
      allowDuplicate,
    };
    const signed = this.signConfirmationToken(binding);

    if (!options.confirm) {
      const dupMsg =
        duplicateCheckStatus !== "completed"
          ? `Dry-run passed validation (duplicate check skipped: ${duplicateCheckStatus}).`
          : duplicates.length > 0
            ? `Dry-run passed validation, but found ${duplicates.length} potential duplicate(s). Review before confirming.`
            : "Dry-run passed validation with no duplicates detected. Re-run with confirm=true and confirmationToken to submit.";

      return {
        mode: "dry_run",
        action: "create",
        valid: true,
        duplicates,
        duplicateCheckStatus,
        payload: val.serializedPayload,
        confirmationToken: signed.token,
        confirmationExpiresAt: signed.expiresAt,
        driftWarnings: val.driftWarnings,
        message: dupMsg,
      };
    }

    if (highConfidenceDupes.length > 0 && !allowDuplicate) {
      return {
        mode: "dry_run",
        action: "create",
        valid: false,
        duplicates,
        duplicateCheckStatus,
        issues: [
          {
            field: "_duplicate",
            code: "high_confidence_duplicate",
            message: `Refused to create activity: ${highConfidenceDupes.length} high-confidence duplicate(s) found. Re-run dry-run with allowDuplicate=true if intentional.`,
          },
        ],
        payload: val.serializedPayload,
        driftWarnings: val.driftWarnings,
        message: `Blocked create due to ${highConfidenceDupes.length} high-confidence duplicate(s). Pass allowDuplicate=true to override.`,
      };
    }

    const tokenCheck = this.verifyConfirmationToken(
      options.confirmationToken,
      binding
    );
    if (!tokenCheck.ok) {
      return {
        mode: "dry_run",
        action: "create",
        valid: false,
        duplicates,
        duplicateCheckStatus,
        issues: [
          {
            field: "confirmationToken",
            code: tokenCheck.code,
            message: tokenCheck.message,
          },
        ],
        payload: val.serializedPayload,
        confirmationToken: signed.token,
        confirmationExpiresAt: signed.expiresAt,
        driftWarnings: val.driftWarnings,
        message: tokenCheck.message,
      };
    }

    const created = await this.requestJson<
      { contributionId?: number; id?: number } | undefined
    >("Activities", {
      method: "POST",
      body: val.serializedPayload,
      allowEmptyBody: true,
    });

    const activityId = created?.contributionId ?? created?.id;
    if (!activityId) {
      // Never throw after POST succeeded — throwing invites duplicate retries
      return {
        mode: "executed",
        action: "create",
        valid: true,
        duplicates,
        duplicateCheckStatus,
        verification: "failed",
        verificationError:
          "POST /api/Activities returned success without a contributionId. Do NOT retry blindly; inspect searchActivities first.",
        driftWarnings: val.driftWarnings,
        message:
          "POST /api/Activities succeeded without returning an activityId. Check searchActivities before retrying.",
      };
    }

    // Read-after-write verification (never throw after POST succeeded)
    try {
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
        duplicateCheckStatus,
        activityId,
        savedActivity: readback.activity,
        verification: mismatches.length === 0 ? "verified" : "failed",
        readAfterWriteMismatches: mismatches,
        driftWarnings: [...val.driftWarnings, ...readback.driftWarnings],
        message:
          mismatches.length === 0
            ? `Created and verified activity ${activityId}.`
            : `Created activity ${activityId}, but ${mismatches.length} field(s) differed on read-back.`,
      };
    } catch (err) {
      const verifyErr =
        err instanceof MvpApiError
          ? `HTTP ${err.status}: ${safeErrorMessage(err)}`
          : safeErrorMessage(err);
      return {
        mode: "executed",
        action: "create",
        valid: true,
        duplicates,
        duplicateCheckStatus,
        activityId,
        verification: "failed",
        verificationError: verifyErr,
        driftWarnings: val.driftWarnings,
        message: `Created activity ${activityId}, but read-after-write verification failed (${verifyErr}). Do NOT retry create.`,
      };
    }
  }

  async updateActivity(
    id: number,
    patch: Partial<ActivityDraft>,
    options: { confirm?: boolean; confirmationToken?: string } = {}
  ): Promise<MutationPreviewOrResult> {
    const meta = await this.metadata.get();
    const existingDetail = await this.getActivity(id);
    const existing = existingDetail.activity;

    // Fail closed: require explicit editable === true
    if (existing.editable !== true) {
      return {
        mode: "dry_run",
        action: "update",
        valid: false,
        activityId: id,
        issues: [
          {
            field: "editable",
            code: "not_editable",
            message: `Activity ${id} is not explicitly marked editable=true by the MVP portal (got ${String(existing.editable)}) and cannot be modified.`,
          },
        ],
        driftWarnings: existingDetail.driftWarnings,
        message: `Refused to update non-editable activity ${id}.`,
      };
    }

    const rawExistingProfileId = Number(existing.userProfileId);
    let resolvedUserProfileId =
      Number.isInteger(rawExistingProfileId) && rawExistingProfileId > 0
        ? rawExistingProfileId
        : 0;
    if (resolvedUserProfileId <= 0) {
      const session = await this.auth.getValidSession(false);
      if (
        Number.isInteger(session.userProfileId) &&
        session.userProfileId > 0
      ) {
        resolvedUserProfileId = session.userProfileId;
      } else {
        return {
          mode: "dry_run",
          action: "update",
          valid: false,
          activityId: id,
          issues: [
            {
              field: "userProfileId",
              code: "missing_user_profile_id",
              message: `Activity ${id} is missing a valid userProfileId and no valid session userProfileId is available.`,
            },
          ],
          driftWarnings: existingDetail.driftWarnings,
          message: `Refused to update activity ${id} without a valid userProfileId.`,
        };
      }
    }

    const val = validateAndMergeActivityUpdate(existing, patch, meta, {
      id,
      userProfileId: resolvedUserProfileId,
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
    const binding = {
      action: "update" as const,
      id,
      payloadHash: sha256Hex(val.serializedPayload),
      existingHash: sha256Hex(existing),
      allowDuplicate: false,
    };
    const signed = this.signConfirmationToken(binding);

    if (!options.confirm) {
      return {
        mode: "dry_run",
        action: "update",
        valid: true,
        activityId: id,
        diff,
        payload: val.serializedPayload,
        confirmationToken: signed.token,
        confirmationExpiresAt: signed.expiresAt,
        driftWarnings: [...val.driftWarnings, ...existingDetail.driftWarnings],
        message:
          diff.length === 0
            ? "Dry-run shows no field changes."
            : `Dry-run shows ${diff.length} field change(s). Re-run with confirm=true and confirmationToken to apply.`,
      };
    }

    const tokenCheck = this.verifyConfirmationToken(
      options.confirmationToken,
      binding
    );
    if (!tokenCheck.ok) {
      return {
        mode: "dry_run",
        action: "update",
        valid: false,
        activityId: id,
        diff,
        issues: [
          {
            field: "confirmationToken",
            code: tokenCheck.code,
            message: tokenCheck.message,
          },
        ],
        payload: val.serializedPayload,
        confirmationToken: signed.token,
        confirmationExpiresAt: signed.expiresAt,
        driftWarnings: [...val.driftWarnings, ...existingDetail.driftWarnings],
        message: tokenCheck.message,
      };
    }

    await this.requestJson("Activities", {
      method: "PUT",
      body: val.serializedPayload,
      allowEmptyBody: true,
    });

    const patchedFields = Object.keys(patch).filter(
      (k) => (patch as Record<string, unknown>)[k] !== undefined && k !== "isHighImpact"
    );

    try {
      const readback = await this.getActivity(id);
      const mismatches = verifyReadAfterWrite(
        val.serializedPayload.activity,
        readback.activity,
        patchedFields.length > 0 ? patchedFields : undefined
      );

      return {
        mode: "executed",
        action: "update",
        valid: true,
        activityId: id,
        diff,
        savedActivity: readback.activity,
        verification: mismatches.length === 0 ? "verified" : "failed",
        readAfterWriteMismatches: mismatches,
        driftWarnings: [...val.driftWarnings, ...readback.driftWarnings],
        message:
          mismatches.length === 0
            ? `Updated and verified activity ${id}.`
            : `Updated activity ${id}, but ${mismatches.length} field(s) differed on read-back.`,
      };
    } catch (err) {
      const verifyErr = safeErrorMessage(err);
      return {
        mode: "executed",
        action: "update",
        valid: true,
        activityId: id,
        diff,
        verification: "failed",
        verificationError: verifyErr,
        driftWarnings: [...val.driftWarnings, ...existingDetail.driftWarnings],
        message: `Updated activity ${id}, but read-after-write verification failed (${verifyErr}).`,
      };
    }
  }

  async deleteActivity(
    id: number,
    options: { confirm?: boolean; confirmationToken?: string } = {}
  ): Promise<MutationPreviewOrResult> {
    const existingDetail = await this.getActivity(id);
    const existing = existingDetail.activity;

    // Fail closed: require explicit deletable === true
    if (existing.deletable !== true) {
      return {
        mode: "dry_run",
        action: "delete",
        valid: false,
        activityId: id,
        issues: [
          {
            field: "deletable",
            code: "not_deletable",
            message: `Activity ${id} is not explicitly marked deletable=true by the MVP portal (got ${String(existing.deletable)}) and cannot be deleted.`,
          },
        ],
        driftWarnings: existingDetail.driftWarnings,
        message: `Refused to delete non-deletable activity ${id}.`,
      };
    }

    const previewPayload = {
      id,
      title: existing.title,
      activityTypeName: existing.activityTypeName,
      date: existing.date,
      deletable: true,
    };
    const binding = {
      action: "delete" as const,
      id,
      payloadHash: sha256Hex(previewPayload),
      existingHash: sha256Hex(existing),
      allowDuplicate: false,
    };
    const signed = this.signConfirmationToken(binding);

    if (!options.confirm) {
      return {
        mode: "dry_run",
        action: "delete",
        valid: true,
        activityId: id,
        payload: previewPayload,
        confirmationToken: signed.token,
        confirmationExpiresAt: signed.expiresAt,
        driftWarnings: existingDetail.driftWarnings,
        message: `Dry-run delete preview for activity ${id} ('${String(existing.title ?? "")}'). Re-run with confirm=true and confirmationToken to permanently delete.`,
      };
    }

    const tokenCheck = this.verifyConfirmationToken(
      options.confirmationToken,
      binding
    );
    if (!tokenCheck.ok) {
      return {
        mode: "dry_run",
        action: "delete",
        valid: false,
        activityId: id,
        issues: [
          {
            field: "confirmationToken",
            code: tokenCheck.code,
            message: tokenCheck.message,
          },
        ],
        payload: previewPayload,
        confirmationToken: signed.token,
        confirmationExpiresAt: signed.expiresAt,
        driftWarnings: existingDetail.driftWarnings,
        message: tokenCheck.message,
      };
    }

    await this.requestJson(`Activities/${id}?isApplying=false`, {
      method: "DELETE",
      allowEmptyBody: true,
      allowPrimitiveJson: true,
    });

    // Verify deletion: ONLY HTTP 404 counts as verified removal
    try {
      await this.getActivity(id);
      return {
        mode: "executed",
        action: "delete",
        valid: false,
        activityId: id,
        verification: "failed",
        verificationError: `GET Activities/${id} still returned a record after DELETE.`,
        driftWarnings: existingDetail.driftWarnings,
        message: `DELETE returned success, but GET Activities/${id} still returned a record.`,
      };
    } catch (err) {
      if (err instanceof MvpApiError && err.status === 404) {
        return {
          mode: "executed",
          action: "delete",
          valid: true,
          activityId: id,
          verification: "verified",
          driftWarnings: existingDetail.driftWarnings,
          message: `Deleted activity ${id} and verified removal (HTTP 404).`,
        };
      }
      const verifyErr = safeErrorMessage(err);
      return {
        mode: "executed",
        action: "delete",
        valid: false,
        activityId: id,
        verification: "failed",
        verificationError: verifyErr,
        driftWarnings: existingDetail.driftWarnings,
        message: `DELETE returned success, but removal could not be verified (${verifyErr}).`,
      };
    }
  }

  async setHighImpact(
    id: number,
    isHighImpact: boolean,
    options: { confirm?: boolean; confirmationToken?: string } = {}
  ): Promise<MutationPreviewOrResult> {
    const existingDetail = await this.getActivity(id);
    const existing = existingDetail.activity;

    // Fail closed: require explicit highImpactToggleable === true
    if (existing.highImpactToggleable !== true) {
      return {
        mode: "dry_run",
        action: "high_impact",
        valid: false,
        activityId: id,
        issues: [
          {
            field: "highImpactToggleable",
            code: "not_toggleable",
            message: `Activity ${id} is not explicitly marked highImpactToggleable=true (got ${String(existing.highImpactToggleable)}).`,
          },
        ],
        driftWarnings: existingDetail.driftWarnings,
        message: `Cannot toggle High Impact on activity ${id}.`,
      };
    }

    if (isHighImpact && !existing.isHighImpact) {
      const check = await this.searchActivities({ pageIndex: 1, pageSize: 1 });
      if (check.maxHighImpactReached) {
        return {
          mode: "dry_run",
          action: "high_impact",
          valid: false,
          activityId: id,
          issues: [
            {
              field: "isHighImpact",
              code: "max_high_impact_reached",
              message:
                "Maximum High Impact activity quota has been reached for this profile. Unmark another High Impact activity first.",
            },
          ],
          driftWarnings: existingDetail.driftWarnings,
          message: `Cannot mark activity ${id} as High Impact: quota already reached.`,
        };
      }
    }

    const body = { contribution: { Id: id, IsHighImpact: isHighImpact } };
    const diff: FieldDiff[] = [
      {
        field: "isHighImpact",
        before: Boolean(existing.isHighImpact),
        after: isHighImpact,
      },
    ];
    const binding = {
      action: "high_impact" as const,
      id,
      payloadHash: sha256Hex(body),
      existingHash: sha256Hex(existing),
      allowDuplicate: false,
    };
    const signed = this.signConfirmationToken(binding);

    if (!options.confirm) {
      return {
        mode: "dry_run",
        action: "high_impact",
        valid: true,
        activityId: id,
        diff,
        payload: body,
        confirmationToken: signed.token,
        confirmationExpiresAt: signed.expiresAt,
        driftWarnings: existingDetail.driftWarnings,
        message: `Dry-run High Impact update for activity ${id} (${Boolean(existing.isHighImpact)} -> ${isHighImpact}). Re-run with confirm=true and confirmationToken to apply.`,
      };
    }

    const tokenCheck = this.verifyConfirmationToken(
      options.confirmationToken,
      binding
    );
    if (!tokenCheck.ok) {
      return {
        mode: "dry_run",
        action: "high_impact",
        valid: false,
        activityId: id,
        diff,
        issues: [
          {
            field: "confirmationToken",
            code: tokenCheck.code,
            message: tokenCheck.message,
          },
        ],
        payload: body,
        confirmationToken: signed.token,
        confirmationExpiresAt: signed.expiresAt,
        driftWarnings: existingDetail.driftWarnings,
        message: tokenCheck.message,
      };
    }

    await this.requestJson<Record<string, unknown> | undefined>(
      `Contributions/HighImpact/${id}`,
      {
        method: "PUT",
        body,
        allowEmptyBody: true,
      }
    );

    // Read-back verification (never throw after PUT succeeded)
    try {
      const readback = await this.getActivity(id);
      const verified = Boolean(readback.activity.isHighImpact) === isHighImpact;
      return {
        mode: "executed",
        action: "high_impact",
        valid: verified,
        activityId: id,
        diff,
        savedActivity: readback.activity,
        verification: verified ? "verified" : "failed",
        ...(verified
          ? {}
          : {
              readAfterWriteMismatches: [
                {
                  field: "isHighImpact",
                  submitted: isHighImpact,
                  saved: Boolean(readback.activity.isHighImpact),
                },
              ],
            }),
        driftWarnings: [
          ...existingDetail.driftWarnings,
          ...readback.driftWarnings,
        ],
        message: verified
          ? `Set and verified High Impact=${isHighImpact} on activity ${id}.`
          : `PUT High Impact succeeded, but read-back still shows isHighImpact=${String(readback.activity.isHighImpact)}.`,
      };
    } catch (err) {
      const verifyErr = safeErrorMessage(err);
      return {
        mode: "executed",
        action: "high_impact",
        valid: true,
        activityId: id,
        diff,
        verification: "failed",
        verificationError: verifyErr,
        driftWarnings: existingDetail.driftWarnings,
        message: `Set High Impact=${isHighImpact} on activity ${id}, but read-back verification failed (${verifyErr}).`,
      };
    }
  }
}
