# Microsoft MVP Portal — Primary Evidence, API Contract & Spike Findings

> Generated from live `https://mvp.microsoft.com/` production SPA (`candidateCommit: 18f9ee06787d3dcdd1af7fd6fcd07d76c70e2c7b`), live `GET /api/SiteContent/Activity/Common/Data?tenant=MVP`, live Entra ID probes, and runnable prototype spikes in `spike/`.

---

## 1. Live API Surface & Drift vs. `MicrosoftMvp.psm1`

Base URL from `/runtime-configuration.js`:
- **Primary (AFD):** `https://mavenapi-prod.microsoft.com/api/` (`REACT_APP_BACKEND_HOST_AFD`)
- **Fallback:** `https://mavenapi-prod.azurewebsites.net/api/` (`REACT_APP_BACKEND_HOST`)

### Endpoints Extracted from `HttpStatusCode.CiwXdO7J.chunk.js` & `ActivitySaga.CRNzrgal.chunk.js`

| Capability | Method & Endpoint | Auth | Notes / Drift vs. `MicrosoftMvp.psm1` |
|---|---|---|---|
| Live taxonomy & roles | `GET /api/SiteContent/Activity/Common/Data?tenant=MVP` | **Public (no auth!)** | Returns 6 arrays (`activityTypes`, `technologyArea` [94], `targetAudience` [6], `companySize` [8], `microsoftEvents` [7], `activityRoles`). **`MicrosoftMvp.psm1` did not filter `isForEvent == false`** (21 total vs. 13 valid non-event activity types). |
| User status / profile ID | `GET /api/UserStatus/{upn}` | Bearer (MVP) | Returns `userStatusModel` (`id`, `userProfileIdentifier`). |
| MVP user profile | `GET /api/mvp/UserProfiles/{id}` / `.../public/{id}` / `.../identifier/{guid}` | Bearer / Public | Not in `MicrosoftMvp.psm1`. |
| Search activities | `POST /api/Contributions/CommunityLeaderActivities/search` | Bearer (MVP) | **`MicrosoftMvp.psm1` misses** `startDate`, `endDate`, `sortColumn`, `sortDescending`, `isHighImpact` in request, and `filteredCount`, `maxHighImpactReached` in response. |
| Get activity | `GET /api/Activities/{id}` | Bearer (MVP) | Returns full activity + `editable`, `deletable`, `isHighImpact`, `isPrivate`, `isCurrent`, `parentEventId`. |
| Get public activity | `GET /api/PublicActivity/{id}` | Public | Not in `MicrosoftMvp.psm1`. |
| Create activity | `POST /api/Activities/` | Bearer (MVP) | Body `{ activity: {...} }`. Returns **201 Created** `{ contributionId }`. |
| Update activity | `PUT /api/Activities/` | Bearer (MVP) | Body `{ activity: {...} }`. Returns **200 OK** with updated activity. |
| Delete activity | `DELETE /api/Activities/{id}?isApplying=false` | Bearer (MVP) | **`MicrosoftMvp.psm1` omits `?isApplying=false`**. |
| Toggle High Impact | `PUT /api/Contributions/HighImpact/{id}` | Bearer (MVP) | Body `{ contribution: { Id, IsHighImpact } }`. Not in `MicrosoftMvp.psm1`. |
| List High Impact | `GET /api/Contributions/HighImpact/{userProfileId}/{tenant}` | Public/Bearer | Not in `MicrosoftMvp.psm1`. |
| Fetch OG preview image | `GET /api/Contributions/FetchOgImage/{encodeURIComponent(btoa(url))}` | Bearer (MVP) | Used by SPA when `useOgImage: true`. Not in `MicrosoftMvp.psm1`. |

### Payload & Validation Drift vs. `MicrosoftMvp.psm1` (from `ActivityResourcePage.BB4E7TEH.chunk.js`)

1. **Character limits:** `title` max **100** chars; `description` max **1,000** chars; `privateDescription` optional, max **1,000** chars.
2. **Additional tech areas:** Max **2** items, and **must not repeat `technologyFocusArea`**.
3. **URL validation:** Must start with **`https://`** (rejects `http://`). Required for 10 of 13 activity types; **optional** only for `Product Feedback`, `Mentorship/Coaching`, and `Content Feedback and Editing`. (`MicrosoftMvp.psm1` hardcoded `url = 'https://mvp.microsoft.com'`.)
4. **`dateEnd` serialization (`Yt()`):** Explicitly **omitted (`undefined`)** for 9 single-date types (`Blog`, `Book/E-book`, `Article`, `Podcast`, `Video`, `Content Feedback and Editing`, `Product Feedback`, `Speaker/Presenter at Microsoft Event`, `Speaker/Presenter at Third-party event`). Required and `>= date` for `Online Support`, `Open Source/Project/Sample code/Tools`, `User Group Owner`. Conditional on `isCurrent` for `Mentorship/Coaching`. (`MicrosoftMvp.psm1` always sent `dateEnd = Get-Date`.)
5. **Per-type required metrics & roles (all omitted by `New-MvpActivity`):**
   - `Blog`, `Article`: `role` (`Author`/`Contributor`), `numberOfViews` (>= 0), optional `quantity` (>= 1)
   - `Book/E-book`: `role` (`Author`/`Contributor`), `numberOfViews` (>= 0)
   - `Podcast`, `Video`: `role` (`Contributor`/`Host`), `liveStreamViews`, `numberOfSessions`, `onDemandViews` (all >= 0); `Podcast` also has optional `quantity` (>= 1)
   - `Content Feedback and Editing`: optional `quantity` (>= 1), optional `url`
   - `Product Feedback`: optional `url`, no required metrics
   - `Online Support`: `dateEnd`, `role` (`Contributor`/`Moderator`), optional `quantity` (>= 1)
   - `Mentorship/Coaching`: `isCurrent`, conditional `dateEnd`, `role` (`Organizer`/`Mentor`/`Other`), optional `quantity` (>= 1), optional `url`
   - `Open Source/Project/Sample code/Tools`: `dateEnd`
   - `User Group Owner`: `dateEnd`, `inPersonAttendees`, `liveStreamViews`, `subscriberBase`, `numberOfSessions`
   - `Speaker/Presenter at Microsoft Event`: `inPersonAttendees`, `liveStreamViews`, `microsoftEvent` (live enum), `microsoftEventOther` (required if `"Other"`)
   - `Speaker/Presenter at Third-party event`: `inPersonAttendees`, `liveStreamViews`, `onDemandViews`

---

## 2. Experimental Findings

### Spike A: Entra ID Auth & Token Lifecycle (`client_id = e83f495c-dfa2-48e2-b1d9-3680b16e74e4`)

| Probe | Observed Result | Implication |
|---|---|---|
| Device Code Flow (`POST /devicecode`) | **HTTP 401 `AADSTS70002`** ("client application must be marked as 'mobile'") | Impossible for this SPA app registration. |
| `redirect_uri=http://localhost:8400/callback` / `:3000` | **Refused** (HTTP 200, no 302 redirect) | Localhost callback server cannot be used. |
| `redirect_uri=https://mvp.microsoft.com/auth/callback` | **Refused** (HTTP 200, no 302 redirect) | Feature-flagged in SPA code, not registered in prod Entra app. |
| `redirect_uri=https://mvp.microsoft.com` (and `/`) | **HTTP 302** (registered!) for both Graph and direct MVP scopes | Must use `https://mvp.microsoft.com` as `redirect_uri` + `Origin`/`Referer` headers on `/token`. |
| Entra SPA Refresh Token Policy | SPA `Origin`-redeemed refresh tokens have a **fixed 24h max lifetime** (`AADSTS700084`) | Silent refresh works cleanly for 24h (eliminating 1h access-token expiry prompts); after 24h, interactive re-auth is unavoidable. |
| macOS Keychain (`security` CLI) | Round-trip write/read/delete verified locally | Refresh + access tokens stay out of plaintext files, logs, and LLM context. |

**Recommendation (Auth):**
1. **Primary login UX:** Headed local Chrome/Edge (via Playwright or CDP) that intercepts the `https://mvp.microsoft.com/#code=...` redirect **before** the React SPA clears `window.location.hash`—zero copy-paste, supports MFA/passkeys, and stores the session in macOS Keychain.
2. **Fallback UX:** Zero-dependency default-browser + URL-paste flow (for environments without browser automation).
3. **Runtime refresh:** Automatic silent refresh on 401 / pre-expiry within the 24h SPA refresh window; when the 24h window expires, return a structured `reauthRequired: true` / exit code `3` telling the user to run `mvp auth login`.

### Spike B: Dynamic Metadata vs. Static Schemas

- **Observed:** `SiteContent/Activity/Common/Data?tenant=MVP` is fast (**268 ms**, unauthenticated) and supplies all dynamic enums (13 non-event types, supported roles per type, 94 tech areas, 6 audiences, 7 Microsoft events), **but does not include per-type required metrics, `dateEnd` rules, or character limits** (those are compiled into the SPA).
- **Recommendation:** Use a **hybrid schema**:
  - Load enums dynamically from live `SiteContent` (cached per session).
  - Keep the 13-type SPA rule table in versioned code (`MVP_ACTIVITY_TYPE_RULES`).
  - Run automated **drift detection** on both `SiteContent` (new/removed activity types or top-level keys) and `GET /api/Activities/{id}` (undocumented response fields), emitting explicit `driftWarnings` instead of silently dropping fields.

### Spike C: MCP vs. CLI + Skill vs. Hybrid (Measured on Shared Core)

Verified via `node spike/benchmark.mjs` and `npx @modelcontextprotocol/inspector --cli node spike/src/mcp-server.ts --method tools/list`:

| Dimension | Stdio MCP Server (`spike/src/mcp-server.ts`) | Thin CLI + Skill (`spike/src/cli.ts` + `SKILL.md`) |
|---|---|---|
| **Context cost (3 ops)** | **3,074 bytes (~769 tokens)** injected on *every* turn even when unused (will grow to ~2–3k tokens at 8–10 tools) | **1,795 bytes (~446 tokens)** loaded **only when Skill activates** (0 tokens on unrelated turns) |
| **Round-trip speed (3 calls)** | **356 ms** (persistent process, cached metadata) | **1,081 ms** (process spawn per call) |
| **Auth-expiry UX (every 24h)** | **Awkward** — headless stdio server cannot cleanly drive interactive browser login mid-turn without an external CLI/helper anyway | **Native** — agent tells user to run `mvp auth login` (or invokes headed login helper) with clean exit code `3` |
| **Structured error recovery** | Good (`isError: true` + JSON payload + MCP tool annotations `readOnlyHint`/`destructiveHint`) | Good (structured JSON stdout + semantic exit codes `0`/`2`/`3`/`4`) |
| **Editorial workflow fit** | Poor alone — MCP tools don't carry first-person voice, reach-note rules, or audit workflow | **Essential** — `SKILL.md` natively encodes `tasks/todo.md` + `tasks/lessons.md` workflow |
| **Host portability** | Works in MCP-capable clients (Claude Code, Codex, Antigravity, Cursor, VS Code) | Works in any agent with shell + skills (Claude Code, Codex, Antigravity, T3 Code) + usable directly by humans in terminal |

**Recommendation (Architecture):** **Hybrid — Shared Core Library + Thin CLI + Workflow Skill (primary), plus an optional Thin MCP Server wrapper over the same core.**
- Why: Because Entra SPA tokens expire every 24h, you *already* need a local CLI command for interactive `auth login` and human dry-run inspection. Making the CLI + `SKILL.md` first-class gives zero idle context bloat, native auth UX, and full editorial workflow—while exposing the exact same core as an optional stdio MCP server takes ~150 LOC for MCP-only clients (or hosts without shell access).
