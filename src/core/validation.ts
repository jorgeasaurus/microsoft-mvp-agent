import { z } from "zod";
import {
  DEFAULT_TENANT,
  KNOWN_ACTIVITY_RESPONSE_FIELDS,
  MVP_ACTIVITY_TYPE_RULES,
} from "./constants.js";
import type { DriftWarning, NormalizedMvpMetadata } from "./metadata.js";

export const ActivityDraftSchema = z.object({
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
  additionalTechnologyAreas: z.array(z.string()).max(2).optional().default([]),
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
  isHighImpact: z.boolean().optional().default(false),
  imageUrl: z.string().optional(),
});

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
}

export interface FieldDiff {
  field: string;
  before: unknown;
  after: unknown;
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
    const pathname = u.pathname.replace(/\/+$/, "") || "/";
    return `${u.hostname.toLowerCase()}${pathname.toLowerCase()}${u.search}`;
  } catch {
    return raw.trim().toLowerCase().replace(/\/+$/, "");
  }
}

function normalizeTitle(raw: string): string {
  return raw
    .toLowerCase()
    .replace(/[^a-z0-9\s]/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function tokenJaccard(a: string, b: string): number {
  const sa = new Set(a.split(" ").filter((t) => t.length > 2));
  const sb = new Set(b.split(" ").filter((t) => t.length > 2));
  if (sa.size === 0 || sb.size === 0) return 0;
  let inter = 0;
  for (const t of sa) if (sb.has(t)) inter++;
  return inter / (sa.size + sb.size - inter);
}

export function findPotentialDuplicates(
  draft: Pick<ActivityDraft, "title" | "url" | "date">,
  existing: ExistingActivitySummary[]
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
      });
      continue;
    }

    const itemTitle = normalizeTitle(item.title);
    if (draftTitle && itemTitle === draftTitle) {
      matches.push({
        existingId: item.id,
        existingTitle: item.title,
        existingDate: item.date,
        reason: "exact_title",
        confidence: "high",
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
      });
    }
  }

  return matches;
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

  for (const extra of data.additionalTechnologyAreas) {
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

  const startDate = new Date(data.date);
  if (Number.isNaN(startDate.getTime())) {
    issues.push({
      field: "date",
      code: "invalid_date",
      message: `Invalid ISO date '${data.date}'`,
    });
  }

  const rules = MVP_ACTIVITY_TYPE_RULES[data.activityTypeName];
  if (rules) {
    if (rules.urlRequired && !data.url) {
      issues.push({
        field: "url",
        code: "required",
        message: `url is required for '${data.activityTypeName}' and must use https://`,
      });
    } else if (data.url && !isValidHttpsUrl(data.url)) {
      issues.push({
        field: "url",
        code: "invalid_url",
        message: `url must be a valid https:// URL (got '${data.url}')`,
      });
    }

    if (rules.roleRequired) {
      if (!data.role) {
        issues.push({
          field: "role",
          code: "required",
          message: `role is required for '${data.activityTypeName}'. Allowed: ${(liveType?.supportedRoles ?? []).join(", ")}`,
        });
      } else if (
        liveType &&
        liveType.supportedRoles.length > 0 &&
        !liveType.supportedRoles.includes(data.role)
      ) {
        issues.push({
          field: "role",
          code: "invalid_role",
          message: `Invalid role '${data.role}' for '${data.activityTypeName}'. Allowed: ${liveType.supportedRoles.join(", ")}`,
        });
      }
    }

    if (
      rules.dateEndMode === "required" ||
      (rules.dateEndMode === "conditional_isCurrent" && !data.isCurrent)
    ) {
      if (!data.dateEnd) {
        issues.push({
          field: "dateEnd",
          code: "required",
          message: `dateEnd is required for '${data.activityTypeName}'`,
        });
      } else {
        const endDate = new Date(data.dateEnd);
        if (Number.isNaN(endDate.getTime())) {
          issues.push({
            field: "dateEnd",
            code: "invalid_date",
            message: `Invalid ISO dateEnd '${data.dateEnd}'`,
          });
        } else {
          const startDay = new Date(startDate);
          startDay.setHours(0, 0, 0, 0);
          if (endDate < startDay) {
            issues.push({
              field: "dateEnd",
              code: "date_order",
              message: `dateEnd (${data.dateEnd}) cannot be earlier than date (${data.date})`,
            });
          }
        }
      }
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

    if (rules.requiresMicrosoftEvent) {
      const eventSet = new Set(metadata.microsoftEvents);
      if (!data.microsoftEvent) {
        issues.push({
          field: "microsoftEvent",
          code: "required",
          message: `microsoftEvent is required for '${data.activityTypeName}'. Valid: ${metadata.microsoftEvents.join(", ")}`,
        });
      } else if (!eventSet.has(data.microsoftEvent)) {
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

  if (issues.length > 0) {
    return {
      valid: false,
      issues,
      driftWarnings: metadata.driftWarnings,
      serializedPayload: null,
    };
  }

  const omitDateEnd = rules?.dateEndMode === "omitted";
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
    ...(omitDateEnd ? {} : { dateEnd: data.dateEnd }),
    url: data.url ?? "",
    imageUrl: data.imageUrl ?? "",
    technologyFocusArea: data.technologyFocusArea,
    additionalTechnologyAreas: data.additionalTechnologyAreas,
    targetAudience: data.targetAudience,
    role: data.role ?? "",
    quantity: data.quantity ?? 1,
    inPersonAttendees: data.inPersonAttendees ?? 0,
    liveStreamViews: data.liveStreamViews ?? 0,
    subscriberBase: data.subscriberBase ?? 0,
    numberOfSessions: data.numberOfSessions ?? 0,
    numberOfViews: data.numberOfViews ?? 0,
    onDemandViews: data.onDemandViews ?? 0,
    microsoftEvent: data.microsoftEvent ?? "",
    microsoftEventOther: data.microsoftEventOther ?? "",
    isHighImpact: data.isHighImpact ?? false,
    isCurrent: data.isCurrent ?? false,
  };

  return {
    valid: true,
    issues: [],
    driftWarnings: metadata.driftWarnings,
    serializedPayload: { activity },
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
  const trackedKeys = [
    "title",
    "description",
    "privateDescription",
    "activityTypeName",
    "technologyFocusArea",
    "additionalTechnologyAreas",
    "targetAudience",
    "date",
    "dateEnd",
    "url",
    "role",
    "quantity",
    "numberOfViews",
    "liveStreamViews",
    "onDemandViews",
    "numberOfSessions",
    "inPersonAttendees",
    "subscriberBase",
    "microsoftEvent",
    "microsoftEventOther",
    "isHighImpact",
    "isCurrent",
    "imageUrl",
  ];

  const diffs: FieldDiff[] = [];
  for (const key of trackedKeys) {
    const a = before[key] ?? null;
    const b = after[key] ?? null;
    if (JSON.stringify(a) !== JSON.stringify(b)) {
      diffs.push({ field: key, before: a, after: b });
    }
  }
  return diffs;
}

export function verifyReadAfterWrite(
  submitted: Record<string, unknown>,
  saved: Record<string, unknown>
): Array<{ field: string; submitted: unknown; saved: unknown }> {
  const mismatches: Array<{ field: string; submitted: unknown; saved: unknown }> =
    [];
  const keyFields = [
    "title",
    "description",
    "privateDescription",
    "activityTypeName",
    "technologyFocusArea",
    "url",
    "role",
    "numberOfViews",
    "liveStreamViews",
    "onDemandViews",
    "inPersonAttendees",
    "numberOfSessions",
    "subscriberBase",
  ];

  for (const key of keyFields) {
    const sub = submitted[key];
    if (sub === undefined || sub === "" || sub === 0) continue;
    const got = saved[key];
    if (typeof sub === "string" && typeof got === "string") {
      if (sub.trim() !== got.trim()) {
        mismatches.push({ field: key, submitted: sub, saved: got });
      }
    } else if (sub !== got) {
      mismatches.push({ field: key, submitted: sub, saved: got });
    }
  }
  return mismatches;
}
