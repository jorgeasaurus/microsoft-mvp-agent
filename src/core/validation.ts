import { z } from "zod";
import {
  DEFAULT_TENANT,
  KNOWN_ACTIVITY_RESPONSE_FIELDS,
  MVP_ACTIVITY_TYPE_RULES,
} from "./constants.js";
import type { DriftWarning, NormalizedMvpMetadata } from "./metadata.js";

const ISO_DATE_RE =
  /^(\d{4})-(\d{2})-(\d{2})(?:T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))?$/;

const TRACKING_QUERY_PARAMS = new Set([
  "fbclid",
  "gclid",
  "mc_cid",
  "mc_eid",
  "ref",
  "ref_src",
  "source",
  "igshid",
]);

export const ActivityDraftSchema = z
  .object({
    activityTypeName: z.string().min(1),
    title: z.string().min(1).max(100, "Title must be <= 100 characters"),
    description: z
      .string()
      .min(1)
      .max(1000, "Description must be <= 1000 characters"),
    privateDescription: z
      .string()
      .max(1000, "Private description must be <= 1000 characters")
      .optional(),
    date: z.string().min(1, "Start date (ISO 8601) is required"),
    dateEnd: z.string().optional(),
    isCurrent: z.boolean().optional(),
    url: z.string().optional(),
    technologyFocusArea: z.string().min(1),
    additionalTechnologyAreas: z.array(z.string()).max(2).optional(),
    targetAudience: z.array(z.string()).min(1),
    role: z.string().optional(),
    quantity: z.number().int().min(1).optional(),
    numberOfViews: z.number().int().min(0).optional(),
    liveStreamViews: z.number().int().min(0).optional(),
    onDemandViews: z.number().int().min(0).optional(),
    numberOfSessions: z.number().int().min(0).optional(),
    inPersonAttendees: z.number().int().min(0).optional(),
    subscriberBase: z.number().int().min(0).optional(),
    microsoftEvent: z.string().optional(),
    microsoftEventOther: z.string().optional(),
    isHighImpact: z.boolean().optional(),
    imageUrl: z.string().optional(),
  })
  .strict();

export const ActivityPatchSchema = ActivityDraftSchema.partial().strict();

export type ActivityDraft = z.infer<typeof ActivityDraftSchema>;

export interface ValidationIssue {
  field: string;
  code: string;
  message: string;
}

export interface SerializedActivityPayload {
  activity: Record<string, unknown>;
  [key: string]: unknown;
}

export interface ValidationResult {
  valid: boolean;
  issues: ValidationIssue[];
  driftWarnings: DriftWarning[];
  serializedPayload: SerializedActivityPayload | null;
}

export interface ExistingActivitySummary {
  id: number;
  title: string;
  date?: string | null;
  type?: string;
  activityTypeName?: string;
  url?: string;
}

export interface DuplicateMatch {
  existingId: number;
  existingTitle: string;
  existingDate?: string | null;
  reason: "exact_url" | "exact_title" | "similar_title_and_date";
  confidence: "high" | "medium";
  source?: "existing_profile" | "batch_draft";
}

export interface FieldDiff {
  field: string;
  before: unknown;
  after: unknown;
}

export function isValidIsoDate(raw: string): boolean {
  const m = ISO_DATE_RE.exec(raw.trim());
  if (!m) return false;
  const year = Number(m[1]);
  const month = Number(m[2]);
  const day = Number(m[3]);
  if (month < 1 || month > 12 || day < 1 || day > 31) return false;
  const check = new Date(Date.UTC(year, month - 1, day));
  if (
    check.getUTCFullYear() !== year ||
    check.getUTCMonth() !== month - 1 ||
    check.getUTCDate() !== day
  ) {
    return false;
  }
  const parsed = new Date(raw);
  return !Number.isNaN(parsed.getTime());
}

function isoDateDayString(raw: string): string {
  return raw.trim().slice(0, 10);
}

function isValidHttpsUrl(raw: string): boolean {
  if (!raw.startsWith("https://")) return false;
  try {
    const parsed = new URL(raw);
    return parsed.protocol === "https:" && parsed.hostname.includes(".");
  } catch {
    return false;
  }
}

export function normalizeUrlForComparison(raw?: string): string | null {
  if (!raw) return null;
  try {
    const u = new URL(raw.trim());
    u.hash = "";
    const host = u.hostname.toLowerCase().replace(/^www\./, "");
    const pathname = u.pathname.replace(/\/+$/, "") || "/";
    const keptParams: Array<[string, string]> = [];
    for (const [k, v] of u.searchParams.entries()) {
      const lower = k.toLowerCase();
      if (lower.startsWith("utm_") || TRACKING_QUERY_PARAMS.has(lower)) {
        continue;
      }
      keptParams.push([lower, v]);
    }
    keptParams.sort((a, b) =>
      a[0] === b[0] ? a[1].localeCompare(b[1]) : a[0].localeCompare(b[0])
    );
    const search =
      keptParams.length > 0
        ? `?${new URLSearchParams(keptParams).toString()}`
        : "";
    return `${host}${pathname.toLowerCase()}${search}`;
  } catch {
    return raw.trim().toLowerCase().replace(/\/+$/, "");
  }
}

export function normalizeTitle(raw: string): string {
  return raw
    .normalize("NFKC")
    .toLowerCase()
    .replace(/[^\p{L}\p{N}#+\s]/gu, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function tokenJaccard(a: string, b: string): number {
  const sa = new Set(a.split(" ").filter((t) => t.length >= 2));
  const sb = new Set(b.split(" ").filter((t) => t.length >= 2));
  if (sa.size === 0 || sb.size === 0) return 0;
  let inter = 0;
  for (const t of sa) if (sb.has(t)) inter++;
  return inter / (sa.size + sb.size - inter);
}

export function findPotentialDuplicates(
  draft: Pick<ActivityDraft, "title" | "url" | "date">,
  existing: ExistingActivitySummary[],
  source: "existing_profile" | "batch_draft" = "existing_profile"
): DuplicateMatch[] {
  const matches: DuplicateMatch[] = [];
  const draftUrl = normalizeUrlForComparison(draft.url);
  const draftTitle = normalizeTitle(draft.title);
  const draftTime = new Date(draft.date).getTime();

  for (const item of existing) {
    const itemUrl = normalizeUrlForComparison(item.url);
    if (draftUrl && itemUrl && draftUrl === itemUrl) {
      matches.push({
        existingId: item.id,
        existingTitle: item.title,
        existingDate: item.date,
        reason: "exact_url",
        confidence: "high",
        source,
      });
      continue;
    }

    const itemTitle = normalizeTitle(item.title);
    if (draftTitle && itemTitle && itemTitle === draftTitle) {
      matches.push({
        existingId: item.id,
        existingTitle: item.title,
        existingDate: item.date,
        reason: "exact_title",
        confidence: "high",
        source,
      });
      continue;
    }

    const sim = tokenJaccard(draftTitle, itemTitle);
    const itemTime = item.date ? new Date(item.date).getTime() : Number.NaN;
    const within14Days =
      !Number.isNaN(draftTime) &&
      !Number.isNaN(itemTime) &&
      Math.abs(draftTime - itemTime) <= 14 * 24 * 60 * 60 * 1000;

    if (sim >= 0.65 && within14Days) {
      matches.push({
        existingId: item.id,
        existingTitle: item.title,
        existingDate: item.date,
        reason: "similar_title_and_date",
        confidence: "medium",
        source,
      });
    }
  }

  return matches;
}

function validateDomainRules(
  data: ActivityDraft,
  metadata: NormalizedMvpMetadata,
  options: {
    allowPreservedQuantityZero?: boolean;
    enforceQuantitySupport?: boolean;
    enforceNoHighImpactFlag?: boolean;
  } = {}
): {
  issues: ValidationIssue[];
  resolvedRole: string;
  omitDateEnd: boolean;
} {
  const issues: ValidationIssue[] = [];

  if (options.enforceNoHighImpactFlag !== false && data.isHighImpact === true) {
    issues.push({
      field: "isHighImpact",
      code: "use_high_impact_endpoint",
      message:
        "isHighImpact cannot be set directly on create/update. Use setHighImpact / `mvp high-impact` / `mvp_set_high_impact` so High Impact quota and toggleable guards are enforced.",
    });
  }

  const liveType = metadata.activityTypes.find(
    (t) => t.name === data.activityTypeName
  );
  if (!liveType) {
    const isEventOnly = metadata.eventOnlyActivityTypes.includes(
      data.activityTypeName
    );
    issues.push({
      field: "activityTypeName",
      code: isEventOnly ? "event_only_type" : "invalid_taxonomy",
      message: isEventOnly
        ? `'${data.activityTypeName}' is an event-scoped activity type (isForEvent=true) and cannot be submitted via /api/Activities.`
        : `Unknown activityTypeName '${data.activityTypeName}'. Valid MVP types: ${metadata.activityTypes.map((t) => t.name).join(", ")}`,
    });
  }

  const techSet = new Set(metadata.technologyAreas);
  if (!techSet.has(data.technologyFocusArea)) {
    issues.push({
      field: "technologyFocusArea",
      code: "invalid_taxonomy",
      message: `Unknown technologyFocusArea '${data.technologyFocusArea}' (not in live SiteContent list of ${metadata.technologyAreas.length} areas)`,
    });
  }

  for (const extra of data.additionalTechnologyAreas ?? []) {
    if (extra === data.technologyFocusArea) {
      issues.push({
        field: "additionalTechnologyAreas",
        code: "duplicate_primary_tech",
        message: `additionalTechnologyAreas cannot repeat primary technologyFocusArea '${extra}'`,
      });
    }
    if (!techSet.has(extra)) {
      issues.push({
        field: "additionalTechnologyAreas",
        code: "invalid_taxonomy",
        message: `Unknown additional technology area '${extra}'`,
      });
    }
  }

  const audienceSet = new Set(metadata.targetAudiences);
  for (const aud of data.targetAudience) {
    if (!audienceSet.has(aud)) {
      issues.push({
        field: "targetAudience",
        code: "invalid_taxonomy",
        message: `Unknown targetAudience '${aud}'. Valid: ${metadata.targetAudiences.join(", ")}`,
      });
    }
  }

  const startDateValid = isValidIsoDate(data.date);
  if (!startDateValid) {
    issues.push({
      field: "date",
      code: "invalid_date",
      message: `Invalid ISO 8601 date '${data.date}' (expected YYYY-MM-DD or full ISO timestamp)`,
    });
  }

  const rules = MVP_ACTIVITY_TYPE_RULES[data.activityTypeName];
  if (liveType && !rules) {
    // Fail closed on newly added live activity types that do not yet have SPA rules
    issues.push({
      field: "activityTypeName",
      code: "unmapped_activity_type",
      message: `Activity type '${data.activityTypeName}' was returned by live SiteContent but has no verified SPA validation rules yet. Refusing to submit unvalidated fields.`,
    });
  }

  // Always enforce https:// whenever url or imageUrl is provided, even if type rules are absent
  if (data.url && !isValidHttpsUrl(data.url)) {
    issues.push({
      field: "url",
      code: "invalid_url",
      message: `url must be a valid https:// URL (got '${data.url}')`,
    });
  }

  if (data.imageUrl && !isValidHttpsUrl(data.imageUrl)) {
    issues.push({
      field: "imageUrl",
      code: "invalid_url",
      message: `imageUrl must be a valid https:// URL (got '${data.imageUrl}')`,
    });
  }

  let resolvedRole = data.role ?? "";

  if (rules) {
    if (rules.urlRequired && !data.url) {
      issues.push({
        field: "url",
        code: "required",
        message: `url is required for '${data.activityTypeName}' and must use https://`,
      });
    }

    const supportedRoles = liveType?.supportedRoles ?? [];
    if (rules.roleRequired && !data.role) {
      issues.push({
        field: "role",
        code: "required",
        message: `role is required for '${data.activityTypeName}'. Allowed: ${supportedRoles.join(", ")}`,
      });
    } else if (data.role) {
      if (supportedRoles.length === 0) {
        issues.push({
          field: "role",
          code: "invalid_role",
          message: `Activity type '${data.activityTypeName}' does not accept a role (got '${data.role}')`,
        });
      } else if (!supportedRoles.includes(data.role)) {
        issues.push({
          field: "role",
          code: "invalid_role",
          message: `Invalid role '${data.role}' for '${data.activityTypeName}'. Allowed: ${supportedRoles.join(", ")}`,
        });
      }
    } else if (supportedRoles.length === 1) {
      // e.g. Speaker/Presenter types have a single supported role ("Speaker")
      resolvedRole = supportedRoles[0]!;
    }

    const dateEndRequired =
      rules.dateEndMode === "required" ||
      (rules.dateEndMode === "conditional_isCurrent" && !data.isCurrent);

    if (dateEndRequired && !data.dateEnd) {
      issues.push({
        field: "dateEnd",
        code: "required",
        message: `dateEnd is required for '${data.activityTypeName}'`,
      });
    }

    if (data.dateEnd) {
      if (!isValidIsoDate(data.dateEnd)) {
        issues.push({
          field: "dateEnd",
          code: "invalid_date",
          message: `Invalid ISO 8601 dateEnd '${data.dateEnd}' (expected YYYY-MM-DD or full ISO timestamp)`,
        });
      } else if (
        startDateValid &&
        isoDateDayString(data.dateEnd) < isoDateDayString(data.date)
      ) {
        issues.push({
          field: "dateEnd",
          code: "date_order",
          message: `dateEnd (${data.dateEnd}) cannot be earlier than date (${data.date})`,
        });
      }
    }

    if (
      options.enforceQuantitySupport !== false &&
      !rules.supportsQuantity &&
      data.quantity !== undefined &&
      data.quantity !== 1 &&
      !(options.allowPreservedQuantityZero && data.quantity === 0)
    ) {
      issues.push({
        field: "quantity",
        code: "unsupported_field",
        message: `quantity > 1 is not supported for '${data.activityTypeName}'`,
      });
    }

    for (const metric of rules.requiredMetrics) {
      if (data[metric] === undefined) {
        issues.push({
          field: metric,
          code: "required_metric",
          message: `Numeric metric '${metric}' (>= 0) is required for '${data.activityTypeName}'`,
        });
      }
    }

    const eventSet = new Set(metadata.microsoftEvents);
    if (rules.requiresMicrosoftEvent && !data.microsoftEvent) {
      issues.push({
        field: "microsoftEvent",
        code: "required",
        message: `microsoftEvent is required for '${data.activityTypeName}'. Valid: ${metadata.microsoftEvents.join(", ")}`,
      });
    } else if (data.microsoftEvent) {
      if (!eventSet.has(data.microsoftEvent)) {
        issues.push({
          field: "microsoftEvent",
          code: "invalid_taxonomy",
          message: `Unknown microsoftEvent '${data.microsoftEvent}'. Valid: ${metadata.microsoftEvents.join(", ")}`,
        });
      } else if (
        data.microsoftEvent === "Other" &&
        !data.microsoftEventOther?.trim()
      ) {
        issues.push({
          field: "microsoftEventOther",
          code: "required",
          message: `microsoftEventOther is required when microsoftEvent is 'Other'`,
        });
      }
    }
  }

  return {
    issues,
    resolvedRole,
    omitDateEnd: rules?.dateEndMode === "omitted",
  };
}

export function validateAndSerializeActivity(
  input: unknown,
  metadata: NormalizedMvpMetadata,
  context: { userProfileId?: number; id?: number; tenant?: string } = {}
): ValidationResult {
  const issues: ValidationIssue[] = [];
  const parsed = ActivityDraftSchema.safeParse(input);

  if (!parsed.success) {
    for (const err of parsed.error.issues) {
      issues.push({
        field: err.path.join(".") || "_root",
        code: err.code,
        message: err.message,
      });
    }
    return {
      valid: false,
      issues,
      driftWarnings: metadata.driftWarnings,
      serializedPayload: null,
    };
  }

  const data = parsed.data;
  const domain = validateDomainRules(data, metadata);
  if (domain.issues.length > 0) {
    return {
      valid: false,
      issues: domain.issues,
      driftWarnings: metadata.driftWarnings,
      serializedPayload: null,
    };
  }

  const activity: Record<string, unknown> = {
    id: context.id ?? 0,
    userProfileId: context.userProfileId ?? 0,
    tenant: context.tenant ?? DEFAULT_TENANT,
    activityTypeName: data.activityTypeName,
    typeName: data.activityTypeName,
    title: data.title,
    description: data.description,
    privateDescription: data.privateDescription ?? "",
    date: data.date,
    ...(domain.omitDateEnd ? {} : { dateEnd: data.dateEnd }),
    url: data.url ?? "",
    imageUrl: data.imageUrl ?? "",
    technologyFocusArea: data.technologyFocusArea,
    additionalTechnologyAreas: data.additionalTechnologyAreas ?? [],
    targetAudience: data.targetAudience,
    role: domain.resolvedRole,
    quantity: data.quantity ?? 1,
    inPersonAttendees: data.inPersonAttendees ?? 0,
    liveStreamViews: data.liveStreamViews ?? 0,
    subscriberBase: data.subscriberBase ?? 0,
    numberOfSessions: data.numberOfSessions ?? 0,
    numberOfViews: data.numberOfViews ?? 0,
    onDemandViews: data.onDemandViews ?? 0,
    microsoftEvent: data.microsoftEvent ?? "",
    microsoftEventOther: data.microsoftEventOther ?? "",
    isHighImpact: false,
    isCurrent: data.isCurrent ?? false,
  };

  return {
    valid: true,
    issues: [],
    driftWarnings: metadata.driftWarnings,
    serializedPayload: { activity },
  };
}

/**
 * Validates a partial update patch and overlays ONLY explicitly patched keys onto
 * the full existing server record so untouched fields (`reach`, `companyName`,
 * `companySize`, `isPrivate`, `parentEventId`, null fields, `quantity: 0`, etc.)
 * are never silently wiped or coerced on PUT.
 */
export function validateAndMergeActivityUpdate(
  existing: Record<string, unknown>,
  rawPatch: unknown,
  metadata: NormalizedMvpMetadata,
  context: { id: number; userProfileId: number; tenant?: string }
): ValidationResult {
  const parsedPatch = ActivityPatchSchema.safeParse(rawPatch);
  if (!parsedPatch.success) {
    return {
      valid: false,
      issues: parsedPatch.error.issues.map((err) => ({
        field: err.path.join(".") || "_root",
        code: err.code,
        message: err.message,
      })),
      driftWarnings: metadata.driftWarnings,
      serializedPayload: null,
    };
  }

  const patch = parsedPatch.data;

  // Reject attempts to toggle isHighImpact via PUT Activities (must use setHighImpact)
  if (
    patch.isHighImpact !== undefined &&
    patch.isHighImpact !== Boolean(existing.isHighImpact)
  ) {
    return {
      valid: false,
      issues: [
        {
          field: "isHighImpact",
          code: "use_high_impact_endpoint",
          message:
            "isHighImpact cannot be changed via updateActivity. Use setHighImpact / `mvp high-impact` / `mvp_set_high_impact`.",
        },
      ],
      driftWarnings: metadata.driftWarnings,
      serializedPayload: null,
    };
  }

  const existingQuantityIsZero =
    existing.quantity === 0 && patch.quantity === undefined;

  // Build normalized draft representation strictly for schema/domain validation
  const draftForValidation: Record<string, unknown> = {
    activityTypeName:
      patch.activityTypeName ??
      (typeof existing.activityTypeName === "string"
        ? existing.activityTypeName
        : typeof existing.typeName === "string"
          ? existing.typeName
          : ""),
    title: patch.title ?? (typeof existing.title === "string" ? existing.title : ""),
    description:
      patch.description ??
      (typeof existing.description === "string" ? existing.description : ""),
    ...(patch.privateDescription !== undefined
      ? { privateDescription: patch.privateDescription }
      : typeof existing.privateDescription === "string"
        ? { privateDescription: existing.privateDescription }
        : {}),
    date: patch.date ?? (typeof existing.date === "string" ? existing.date : ""),
    ...(patch.dateEnd !== undefined
      ? { dateEnd: patch.dateEnd }
      : typeof existing.dateEnd === "string" && existing.dateEnd
        ? { dateEnd: existing.dateEnd }
        : {}),
    ...(patch.isCurrent !== undefined
      ? { isCurrent: patch.isCurrent }
      : typeof existing.isCurrent === "boolean"
        ? { isCurrent: existing.isCurrent }
        : {}),
    ...(patch.url !== undefined
      ? { url: patch.url }
      : typeof existing.url === "string" && existing.url
        ? { url: existing.url }
        : {}),
    technologyFocusArea:
      patch.technologyFocusArea ??
      (typeof existing.technologyFocusArea === "string"
        ? existing.technologyFocusArea
        : ""),
    additionalTechnologyAreas:
      patch.additionalTechnologyAreas ??
      (Array.isArray(existing.additionalTechnologyAreas)
        ? existing.additionalTechnologyAreas
        : []),
    targetAudience:
      patch.targetAudience ??
      (Array.isArray(existing.targetAudience) ? existing.targetAudience : []),
    ...(patch.role !== undefined
      ? { role: patch.role }
      : typeof existing.role === "string" && existing.role
        ? { role: existing.role }
        : {}),
    ...(patch.quantity !== undefined
      ? { quantity: patch.quantity }
      : typeof existing.quantity === "number" && existing.quantity >= 1
        ? { quantity: existing.quantity }
        : {}),
    ...(patch.numberOfViews !== undefined
      ? { numberOfViews: patch.numberOfViews }
      : typeof existing.numberOfViews === "number"
        ? { numberOfViews: existing.numberOfViews }
        : {}),
    ...(patch.liveStreamViews !== undefined
      ? { liveStreamViews: patch.liveStreamViews }
      : typeof existing.liveStreamViews === "number"
        ? { liveStreamViews: existing.liveStreamViews }
        : {}),
    ...(patch.onDemandViews !== undefined
      ? { onDemandViews: patch.onDemandViews }
      : typeof existing.onDemandViews === "number"
        ? { onDemandViews: existing.onDemandViews }
        : {}),
    ...(patch.numberOfSessions !== undefined
      ? { numberOfSessions: patch.numberOfSessions }
      : typeof existing.numberOfSessions === "number"
        ? { numberOfSessions: existing.numberOfSessions }
        : {}),
    ...(patch.inPersonAttendees !== undefined
      ? { inPersonAttendees: patch.inPersonAttendees }
      : typeof existing.inPersonAttendees === "number"
        ? { inPersonAttendees: existing.inPersonAttendees }
        : {}),
    ...(patch.subscriberBase !== undefined
      ? { subscriberBase: patch.subscriberBase }
      : typeof existing.subscriberBase === "number"
        ? { subscriberBase: existing.subscriberBase }
        : {}),
    ...(patch.microsoftEvent !== undefined
      ? { microsoftEvent: patch.microsoftEvent }
      : typeof existing.microsoftEvent === "string" && existing.microsoftEvent
        ? { microsoftEvent: existing.microsoftEvent }
        : {}),
    ...(patch.microsoftEventOther !== undefined
      ? { microsoftEventOther: patch.microsoftEventOther }
      : typeof existing.microsoftEventOther === "string" &&
          existing.microsoftEventOther
        ? { microsoftEventOther: existing.microsoftEventOther }
        : {}),
    ...(patch.imageUrl !== undefined
      ? { imageUrl: patch.imageUrl }
      : typeof existing.imageUrl === "string" && existing.imageUrl
        ? { imageUrl: existing.imageUrl }
        : {}),
  };

  const parsedMerged = ActivityDraftSchema.safeParse(draftForValidation);
  if (!parsedMerged.success) {
    return {
      valid: false,
      issues: parsedMerged.error.issues.map((err) => ({
        field: err.path.join(".") || "_root",
        code: err.code,
        message: err.message,
      })),
      driftWarnings: metadata.driftWarnings,
      serializedPayload: null,
    };
  }

  const domain = validateDomainRules(parsedMerged.data, metadata, {
    allowPreservedQuantityZero: existingQuantityIsZero,
    enforceQuantitySupport: patch.quantity !== undefined,
    enforceNoHighImpactFlag: false,
  });

  if (domain.issues.length > 0) {
    return {
      valid: false,
      issues: domain.issues,
      driftWarnings: metadata.driftWarnings,
      serializedPayload: null,
    };
  }

  // Start from the FULL existing record so no server field is ever dropped or coerced
  const mergedActivity: Record<string, unknown> = {
    ...existing,
    id: context.id,
    userProfileId: context.userProfileId,
    tenant: context.tenant ?? (typeof existing.tenant === "string" ? existing.tenant : DEFAULT_TENANT),
  };

  for (const [k, v] of Object.entries(patch)) {
    if (v === undefined || k === "isHighImpact") continue;
    mergedActivity[k] = v;
  }

  if (patch.activityTypeName !== undefined) {
    mergedActivity.typeName = patch.activityTypeName;
    if (domain.omitDateEnd && patch.dateEnd === undefined) {
      delete mergedActivity.dateEnd;
    }
  }

  if (patch.role === undefined && !mergedActivity.role && domain.resolvedRole) {
    mergedActivity.role = domain.resolvedRole;
  }

  return {
    valid: true,
    issues: [],
    driftWarnings: metadata.driftWarnings,
    serializedPayload: { activity: mergedActivity },
  };
}

export function detectResponseDrift(
  activityRecord: Record<string, unknown>
): DriftWarning[] {
  const warnings: DriftWarning[] = [];
  for (const key of Object.keys(activityRecord)) {
    if (!KNOWN_ACTIVITY_RESPONSE_FIELDS.has(key)) {
      warnings.push({
        kind: "unknown_response_field",
        field: key,
        detail: `API returned undocumented field '${key}' on Activity record`,
      });
    }
  }
  return warnings;
}

export function computeActivityDiff(
  before: Record<string, unknown>,
  after: Record<string, unknown>
): FieldDiff[] {
  const allKeys = new Set([...Object.keys(before), ...Object.keys(after)]);
  const diffs: FieldDiff[] = [];
  for (const key of Array.from(allKeys).sort()) {
    const hasBefore = Object.prototype.hasOwnProperty.call(before, key);
    const hasAfter = Object.prototype.hasOwnProperty.call(after, key);
    const a = hasBefore ? before[key] : undefined;
    const b = hasAfter ? after[key] : undefined;
    if (JSON.stringify(a) !== JSON.stringify(b)) {
      diffs.push({
        field: key,
        before: a === undefined ? null : a,
        after: b === undefined ? null : b,
      });
    }
  }
  return diffs;
}

export function verifyReadAfterWrite(
  submitted: Record<string, unknown>,
  saved: Record<string, unknown>,
  explicitFields?: string[]
): Array<{ field: string; submitted: unknown; saved: unknown }> {
  const mismatches: Array<{ field: string; submitted: unknown; saved: unknown }> =
    [];
  const keyFields = explicitFields ?? [
    "title",
    "description",
    "privateDescription",
    "activityTypeName",
    "technologyFocusArea",
    "additionalTechnologyAreas",
    "targetAudience",
    "url",
    "role",
    "quantity",
    "numberOfViews",
    "liveStreamViews",
    "onDemandViews",
    "inPersonAttendees",
    "numberOfSessions",
    "subscriberBase",
    "microsoftEvent",
    "microsoftEventOther",
    "isCurrent",
  ];

  for (const key of keyFields) {
    if (!Object.prototype.hasOwnProperty.call(submitted, key)) continue;
    const sub = submitted[key];
    // For full create payloads (no explicitFields), skip unset defaults
    if (!explicitFields && (sub === undefined || sub === "" || sub === 0)) {
      continue;
    }
    const got = saved[key];
    if (typeof sub === "string" && typeof got === "string") {
      if (sub.trim() !== got.trim()) {
        mismatches.push({ field: key, submitted: sub, saved: got });
      }
    } else if (Array.isArray(sub) || Array.isArray(got)) {
      if (JSON.stringify(sub ?? []) !== JSON.stringify(got ?? [])) {
        mismatches.push({ field: key, submitted: sub, saved: got });
      }
    } else if (sub !== got) {
      mismatches.push({ field: key, submitted: sub, saved: got });
    }
  }
  return mismatches;
}
