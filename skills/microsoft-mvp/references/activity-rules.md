# MVP Activity Type Validation Reference

Extracted from live `https://mvp.microsoft.com/` SPA (`ActivityResourcePage.*.chunk.js`) and `GET /api/SiteContent/Activity/Common/Data?tenant=MVP`.

## Universal Rules

- `title`: required, max **100** chars.
- `description`: required, max **1,000** chars (write in first person).
- `privateDescription`: optional, max **1,000** chars (store user-reported reach periods/ranges here).
- `technologyFocusArea`: required (must match live `SiteContent.technologyArea`).
- `additionalTechnologyAreas`: optional, max **2** items, must not repeat `technologyFocusArea`.
- `targetAudience`: required, at least **1** item from live `SiteContent.targetAudience`.
- `url`: whenever provided, MUST start with `https://` (`http://` is rejected by the portal).

## Per-Activity-Type Matrix (13 Non-Event MVP Types)

| Activity Type | `dateEnd` | `url` | `role` (from live `SiteContent`) | Required Numeric Metrics (>= 0) | Extra Required Fields |
|---|---|---|---|---|---|
| `Blog` | Omitted | Required | Required (`Author`, `Contributor`) | `numberOfViews` | optional `quantity` (>= 1) |
| `Article` | Omitted | Required | Required (`Author`, `Contributor`) | `numberOfViews` | optional `quantity` (>= 1) |
| `Book/E-book` | Omitted | Required | Required (`Author`, `Contributor`) | `numberOfViews` | — |
| `Podcast` | Omitted | Required | Required (`Contributor`, `Host`) | `liveStreamViews`, `numberOfSessions`, `onDemandViews` | optional `quantity` (>= 1) |
| `Video` | Omitted | Required | Required (`Contributor`, `Host`) | `liveStreamViews`, `numberOfSessions`, `onDemandViews` | — |
| `Content Feedback and Editing` | Omitted | Optional | Not required | None | optional `quantity` (>= 1) |
| `Product Feedback` | Omitted | Optional | Not required | None | — |
| `Online Support` | Required (`>= date`) | Required | Required (`Contributor`, `Moderator`) | None | optional `quantity` (>= 1) |
| `Mentorship/Coaching` | Required unless `isCurrent=true` | Optional | Required (`Organizer`, `Mentor`, `Other`) | None | `isCurrent`, optional `quantity` (>= 1) |
| `Open Source/Project/Sample code/Tools` | Required (`>= date`) | Required | Not required | None | — |
| `User Group Owner` | Required (`>= date`) | Required | Not required | `inPersonAttendees`, `liveStreamViews`, `subscriberBase`, `numberOfSessions` | — |
| `Speaker/Presenter at Microsoft Event` | Omitted | Required | Not required | `inPersonAttendees`, `liveStreamViews` | `microsoftEvent` (+ `microsoftEventOther` if `"Other"`) |
| `Speaker/Presenter at Third-party event` | Omitted | Required | Not required | `inPersonAttendees`, `liveStreamViews`, `onDemandViews` | — |
