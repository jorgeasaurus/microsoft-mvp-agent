export const MVP_API_BASE = "https://mavenapi-prod.microsoft.com/api";
export const MVP_API_BASE_FALLBACK = "https://mavenapi-prod.azurewebsites.net/api";
export const MVP_PORTAL_ORIGIN = "https://mvp.microsoft.com";
export const MVP_SPA_CLIENT_ID = "e83f495c-dfa2-48e2-b1d9-3680b16e74e4";
export const MVP_API_APP_ID = "6dabb447-da84-4b4c-b68f-99f5215b2ca7";
export const MVP_API_SCOPE = `api://${MVP_API_APP_ID}/User.All openid profile offline_access`;
export const GRAPH_SCOPE = "openid profile User.Read offline_access";
export const ENTRA_AUTHORIZE_URL =
  "https://login.microsoftonline.com/common/oauth2/v2.0/authorize";
export const ENTRA_TOKEN_URL =
  "https://login.microsoftonline.com/common/oauth2/v2.0/token";
export const GRAPH_ME_URL = "https://graph.microsoft.com/v1.0/me";
export const DEFAULT_TENANT = "MVP";

/** Fixed maximum lifetime of Entra ID SPA refresh tokens (AADSTS700084) */
export const SPA_REFRESH_TOKEN_MAX_LIFETIME_MS = 24 * 60 * 60 * 1000;

export const EXIT_CODES = {
  OK: 0,
  VALIDATION_ERROR: 2,
  AUTH_REQUIRED: 3,
  API_OR_RUNTIME_ERROR: 4,
} as const;

export type MetricField =
  | "numberOfViews"
  | "liveStreamViews"
  | "onDemandViews"
  | "numberOfSessions"
  | "inPersonAttendees"
  | "subscriberBase";

export interface ActivityTypeRule {
  dateEndMode: "omitted" | "required" | "conditional_isCurrent";
  urlRequired: boolean;
  roleRequired: boolean;
  requiredMetrics: MetricField[];
  supportsQuantity: boolean;
  requiresMicrosoftEvent: boolean;
  requiresTechnologyFocusArea: boolean;
}

/**
 * Per-activity-type validation rules extracted directly from the live MVP SPA
 * (ActivityResourcePage.BB4E7TEH.chunk.js, schemas _t..Dt and serializer Yt).
 * SiteContent/Activity/Common/Data supplies the dynamic enums (activityTypes,
 * supportedActivityRoles, technologyArea, targetAudience, microsoftEvents),
 * while this table encodes the per-type form rules that SiteContent omits.
 */
export const MVP_ACTIVITY_TYPE_RULES: Record<string, ActivityTypeRule> = {
  Blog: {
    dateEndMode: "omitted",
    urlRequired: true,
    roleRequired: true,
    requiredMetrics: ["numberOfViews"],
    supportsQuantity: true,
    requiresMicrosoftEvent: false,
    requiresTechnologyFocusArea: true,
  },
  Article: {
    dateEndMode: "omitted",
    urlRequired: true,
    roleRequired: true,
    requiredMetrics: ["numberOfViews"],
    supportsQuantity: true,
    requiresMicrosoftEvent: false,
    requiresTechnologyFocusArea: true,
  },
  "Book/E-book": {
    dateEndMode: "omitted",
    urlRequired: true,
    roleRequired: true,
    requiredMetrics: ["numberOfViews"],
    supportsQuantity: false,
    requiresMicrosoftEvent: false,
    requiresTechnologyFocusArea: true,
  },
  Podcast: {
    dateEndMode: "omitted",
    urlRequired: true,
    roleRequired: true,
    requiredMetrics: ["liveStreamViews", "numberOfSessions", "onDemandViews"],
    supportsQuantity: true,
    requiresMicrosoftEvent: false,
    requiresTechnologyFocusArea: true,
  },
  Video: {
    dateEndMode: "omitted",
    urlRequired: true,
    roleRequired: true,
    requiredMetrics: ["liveStreamViews", "numberOfSessions", "onDemandViews"],
    supportsQuantity: false,
    requiresMicrosoftEvent: false,
    requiresTechnologyFocusArea: true,
  },
  "Content Feedback and Editing": {
    dateEndMode: "omitted",
    urlRequired: false,
    roleRequired: false,
    requiredMetrics: [],
    supportsQuantity: true,
    requiresMicrosoftEvent: false,
    requiresTechnologyFocusArea: true,
  },
  "Product Feedback": {
    dateEndMode: "omitted",
    urlRequired: false,
    roleRequired: false,
    requiredMetrics: [],
    supportsQuantity: false,
    requiresMicrosoftEvent: false,
    requiresTechnologyFocusArea: true,
  },
  "Online Support": {
    dateEndMode: "required",
    urlRequired: true,
    roleRequired: true,
    requiredMetrics: [],
    supportsQuantity: true,
    requiresMicrosoftEvent: false,
    requiresTechnologyFocusArea: true,
  },
  "Mentorship/Coaching": {
    dateEndMode: "conditional_isCurrent",
    urlRequired: false,
    roleRequired: true,
    requiredMetrics: [],
    supportsQuantity: true,
    requiresMicrosoftEvent: false,
    requiresTechnologyFocusArea: true,
  },
  "Open Source/Project/Sample code/Tools": {
    dateEndMode: "required",
    urlRequired: true,
    roleRequired: false,
    requiredMetrics: [],
    supportsQuantity: false,
    requiresMicrosoftEvent: false,
    requiresTechnologyFocusArea: true,
  },
  "User Group Owner": {
    dateEndMode: "required",
    urlRequired: true,
    roleRequired: false,
    requiredMetrics: [
      "inPersonAttendees",
      "liveStreamViews",
      "subscriberBase",
      "numberOfSessions",
    ],
    supportsQuantity: false,
    requiresMicrosoftEvent: false,
    requiresTechnologyFocusArea: true,
  },
  "Speaker/Presenter at Microsoft Event": {
    dateEndMode: "omitted",
    urlRequired: true,
    roleRequired: false,
    requiredMetrics: ["inPersonAttendees", "liveStreamViews"],
    supportsQuantity: false,
    requiresMicrosoftEvent: true,
    requiresTechnologyFocusArea: true,
  },
  "Speaker/Presenter at Third-party event": {
    dateEndMode: "omitted",
    urlRequired: true,
    roleRequired: false,
    requiredMetrics: ["inPersonAttendees", "liveStreamViews", "onDemandViews"],
    supportsQuantity: false,
    requiresMicrosoftEvent: false,
    requiresTechnologyFocusArea: true,
  },
};

export const KNOWN_SITECONTENT_TOP_KEYS = new Set([
  "activityTypes",
  "technologyArea",
  "targetAudience",
  "companySize",
  "microsoftEvents",
  "activityRoles",
]);

export const KNOWN_ACTIVITY_RESPONSE_FIELDS = new Set([
  "id",
  "userProfileId",
  "tenant",
  "title",
  "description",
  "privateDescription",
  "date",
  "dateEnd",
  "url",
  "imageUrl",
  "activityTypeName",
  "typeName",
  "activityTypeLocKey",
  "technologyFocusArea",
  "targetAudience",
  "additionalTechnologyAreas",
  "quantity",
  "reach",
  "role",
  "contributionRoleLocKey",
  "companySize",
  "companyName",
  "microsoftEvent",
  "microsoftEventOther",
  "inPersonAttendees",
  "liveStreamViews",
  "subscriberBase",
  "numberOfSessions",
  "numberOfViews",
  "onDemandViews",
  "parentEventId",
  "isHighImpact",
  "isPrivate",
  "isCurrent",
  "editable",
  "deletable",
  "highImpactToggleable",
  "isFirstParty",
  "activityCategoryName",
  "awardCategoryNames",
  "contributionTypeName",
  "isMentorshipCoaching",
  "classificationName",
]);
