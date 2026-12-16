import {
  DEFAULT_TENANT,
  KNOWN_SITECONTENT_TOP_KEYS,
  MVP_ACTIVITY_TYPE_RULES,
  MVP_API_BASE,
  type ActivityTypeRule,
} from "./constants.js";

const DEFAULT_METADATA_TTL_MS = 30 * 60 * 1000;
const DEFAULT_METADATA_TIMEOUT_MS = 15_000;

export interface SiteContentActivityRole {
  name: string;
  activityRoleLocKey: string;
}

export interface SiteContentActivityType {
  name: string;
  isForEvent: boolean;
  activityTypeLocKey: string;
  supportedActivityRoles?: SiteContentActivityRole[];
}

export interface SiteContentRawResponse {
  data: {
    activityTypes: SiteContentActivityType[];
    technologyArea: Array<{ technologyName: string; [key: string]: unknown }>;
    targetAudience: Array<{ name: string; targetAudienceLocKey?: string }>;
    companySize: Array<{ name: string }>;
    microsoftEvents: Array<{ name: string; microsoftEventNameLocKey?: string }>;
    activityRoles?: SiteContentActivityRole[];
    [key: string]: unknown;
  };
}

export interface DriftWarning {
  kind:
    | "unknown_top_level_key"
    | "unmapped_activity_type"
    | "missing_expected_activity_type"
    | "unknown_response_field";
  field: string;
  detail: string;
}

export interface NormalizedMvpMetadata {
  fetchedAt: string;
  sourceUrl: string;
  tenant: string;
  activityTypes: Array<{
    name: string;
    locKey: string;
    supportedRoles: string[];
    rules: ActivityTypeRule | null;
  }>;
  eventOnlyActivityTypes: string[];
  technologyAreas: string[];
  targetAudiences: string[];
  microsoftEvents: string[];
  companySizes: string[];
  driftWarnings: DriftWarning[];
}

export function normalizeSiteContent(
  raw: SiteContentRawResponse,
  sourceUrl: string,
  tenant = DEFAULT_TENANT
): NormalizedMvpMetadata {
  const data = raw?.data;
  if (!data || !Array.isArray(data.activityTypes)) {
    throw new Error("SiteContent response missing expected .data.activityTypes");
  }

  const driftWarnings: DriftWarning[] = [];

  for (const key of Object.keys(data)) {
    if (!KNOWN_SITECONTENT_TOP_KEYS.has(key)) {
      driftWarnings.push({
        kind: "unknown_top_level_key",
        field: key,
        detail: `New top-level SiteContent key '${key}' returned by API`,
      });
    }
  }

  const nonEventTypes = data.activityTypes.filter((t) => !t.isForEvent);
  const eventOnlyTypes = data.activityTypes
    .filter((t) => t.isForEvent)
    .map((t) => t.name);
  const liveTypeNames = new Set(nonEventTypes.map((t) => t.name));

  for (const t of nonEventTypes) {
    if (!MVP_ACTIVITY_TYPE_RULES[t.name]) {
      driftWarnings.push({
        kind: "unmapped_activity_type",
        field: t.name,
        detail: `Live API returned non-event activityType '${t.name}' without static SPA validation rules`,
      });
    }
  }

  for (const expectedName of Object.keys(MVP_ACTIVITY_TYPE_RULES)) {
    if (!liveTypeNames.has(expectedName)) {
      driftWarnings.push({
        kind: "missing_expected_activity_type",
        field: expectedName,
        detail: `Expected activityType '${expectedName}' no longer present in live SiteContent`,
      });
    }
  }

  return {
    fetchedAt: new Date().toISOString(),
    sourceUrl,
    tenant,
    activityTypes: nonEventTypes.map((t) => ({
      name: t.name,
      locKey: t.activityTypeLocKey,
      supportedRoles: (t.supportedActivityRoles ?? []).map((r) => r.name),
      rules: MVP_ACTIVITY_TYPE_RULES[t.name] ?? null,
    })),
    eventOnlyActivityTypes: eventOnlyTypes,
    technologyAreas: (data.technologyArea ?? []).map((t) => t.technologyName),
    targetAudiences: (data.targetAudience ?? []).map((t) => t.name),
    microsoftEvents: (data.microsoftEvents ?? []).map((t) => t.name),
    companySizes: (data.companySize ?? []).map((t) => t.name),
    driftWarnings,
  };
}

export class MetadataCache {
  private cached: NormalizedMvpMetadata | null = null;
  private cachedAt = 0;
  private readonly baseUrl: string;
  private readonly tenant: string;
  private readonly fetchImpl: typeof fetch;
  private readonly ttlMs: number;
  private readonly timeoutMs: number;
  private readonly nowFn: () => number;

  constructor(options?: {
    baseUrl?: string;
    tenant?: string;
    fetchImpl?: typeof fetch;
    ttlMs?: number;
    timeoutMs?: number;
    nowFn?: () => number;
  }) {
    this.baseUrl = (options?.baseUrl ?? MVP_API_BASE).replace(/\/$/, "");
    this.tenant = options?.tenant ?? DEFAULT_TENANT;
    this.fetchImpl = options?.fetchImpl ?? fetch;
    this.ttlMs = options?.ttlMs ?? DEFAULT_METADATA_TTL_MS;
    this.timeoutMs = options?.timeoutMs ?? DEFAULT_METADATA_TIMEOUT_MS;
    this.nowFn = options?.nowFn ?? (() => Date.now());
  }

  async get(forceRefresh = false): Promise<NormalizedMvpMetadata> {
    const now = this.nowFn();
    if (this.cached && !forceRefresh && now - this.cachedAt < this.ttlMs) {
      return this.cached;
    }
    const url = `${this.baseUrl}/SiteContent/Activity/Common/Data?tenant=${encodeURIComponent(this.tenant)}`;
    const res = await this.fetchImpl(url, {
      headers: { Accept: "application/json" },
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    if (!res.ok) {
      throw new Error(
        `SiteContent metadata request failed with HTTP ${res.status}`
      );
    }
    const text = await res.text();
    let raw: unknown;
    try {
      raw = JSON.parse(text);
    } catch {
      throw new Error("SiteContent metadata endpoint returned non-JSON response.");
    }
    if (!raw || typeof raw !== "object") {
      throw new Error("SiteContent metadata endpoint returned unexpected payload.");
    }
    this.cached = normalizeSiteContent(
      raw as SiteContentRawResponse,
      url,
      this.tenant
    );
    this.cachedAt = now;
    return this.cached;
  }

  clear(): void {
    this.cached = null;
    this.cachedAt = 0;
  }
}
