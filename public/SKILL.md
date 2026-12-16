---
name: microsoft-mvp
description: Audit community contributions, deduplicate against existing Microsoft MVP portal activities, validate against live portal taxonomies, and safely create, update, delete, or mark High Impact activities on https://mvp.microsoft.com/.
---

# Microsoft MVP Portal Workflow

Use the `mvp` CLI (structured JSON stdout) or equivalent `mvp_*` MCP tools to interface with the Microsoft MVP portal (`https://mavenapi-prod.microsoft.com/api/`). Never write directly to the portal API via ad-hoc `curl` or PowerShell—always go through `mvp` / `mvp_*` so live taxonomy checks, SPA field rules, duplicate checks, dry-run previews, and read-after-write verification are enforced.

## 1. Check Auth & Live Taxonomies First

1. Run `mvp auth status` (or `mvp_auth_status`).
   - Exit code `3` or `reauthRequired: true` means no OS credential session exists (macOS Keychain, Windows DPAPI, or Linux Secret Service) or the 24-hour Entra SPA refresh token (`AADSTS700084`) expired.
   - Ask the user to run `mvp auth login` (auto-captures the redirect via local Edge/Chrome CDP on macOS, Windows, and Linux; `--manual` falls back to URL paste) and wait until login succeeds. Never ask the user to paste tokens or bearer headers into chat.
2. Run `mvp metadata` (or `mvp_get_metadata`) to load live non-event `activityTypes` (13 MVP types), `supportedRoles`, `technologyAreas`, `targetAudiences`, and `microsoftEvents`.
   - Never guess or invent taxonomy strings.
   - Never submit event-only types (`isForEvent: true`).
   - If `driftWarnings` is non-empty, surface those warnings to the user immediately.

## 2. Audit & Deduplicate Against Existing Portal Entries

1. Fetch existing activities via `mvp search --limit 1000` (or `mvp_search_activities`) covering the relevant time window.
2. Compare candidate contributions (blog posts, GitHub releases/PRs, talks, videos, community work) against existing records by normalized URL, title, and date.
3. Group related minor updates when appropriate (for example, grouped web-app updates rather than noisy per-commit entries) and skip items already logged unless the user wants an update.

## 3. Editorial & Reach-Reporting Rules

Check if `~/.config/microsoft-mvp/editorial.md` (or `%USERPROFILE%\.config\microsoft-mvp\editorial.md` on Windows) or `./.mvp-editorial.md` exists; if so, apply those overrides on top of these defaults:

- **First-person voice:** Write `description` in first person (e.g., *"I published..."*, *"I submitted..."*).
- **Length limits:** `title` <= 100 chars; `description` <= 1,000 chars; `privateDescription` <= 1,000 chars.
- **No tenant-testing remarks:** Omit internal tenant-testing commentary unless the user explicitly asks to include it.
- **Honest reach reporting:** Use user-supplied reach figures with their stated period in `privateDescription` (e.g., *"Reported 300–400 weekly views"*); never imply a verified cumulative total when the user gave a periodic range or estimate.
- **Per-type form rules:** Consult [references/activity-rules.md](references/activity-rules.md) and `mvp metadata --type "<Name>"` for required metrics (`numberOfViews`, `liveStreamViews`, `onDemandViews`, `inPersonAttendees`, `subscriberBase`, `numberOfSessions`), `role`, `https://` URL requirement, and `dateEnd` rules.

## 4. Dry-Run Plan & Mandatory Confirmation Gate

1. For one or more candidate creates, write a draft JSON array and run:
   - `mvp plan --file <drafts.json>` (or `mvp_plan_activities`) for batch validation + existing-profile & intra-batch duplicate detection.
   - Before each mutation, run the dry-run preview (`confirm: false` / omit `--confirm`) to obtain its short-lived HMAC `confirmationToken` (bound to the exact action, payload, and current server record hash).
2. Fix any validation errors (exit code `2`) and resolve any flagged `duplicates`. High-confidence duplicates are blocked at execution time unless `allowDuplicate: true` / `--allow-duplicate` is explicitly approved.
3. **HARD STOP BEFORE ANY MUTATION:** Present a clear summary table to the user showing every proposed action (create/update/delete/high-impact), activity type, title, date, technology focus area, public description, private notes, metrics, any duplicate flags, and field diffs.
4. Wait for explicit user approval (batch confirmation for the reviewed plan, or per-item changes). Never pass `--confirm` / `confirm: true` without approval.

## 5. Execute & Verify Read-After-Write

1. After approval, execute the confirmed actions passing the `confirmationToken` from the dry-run preview (`mvp create --file ... --confirm --confirm-token <token>`, `mvp update <id> --file ... --confirm --confirm-token <token>`, `mvp delete <id> --confirm --confirm-token <token>`, `mvp high-impact set <id> <true|false> --confirm --confirm-token <token>`).
   - Respect portal lock flags: updates require `editable === true`, deletes require `deletable === true`, and High Impact toggles require `highImpactToggleable === true`.
2. Inspect `verification`, `savedActivity`, `readAfterWriteMismatches`, and `driftWarnings` returned by every confirmed write.
   - If `mode === "executed"` and `verification === "failed"`, **do NOT blindly retry**—the write already succeeded on the server; inspect the returned `activityId` or run `mvp search` first.
3. Report the saved activity IDs, any field mismatches or drift warnings, and confirm every approved item was verified on read-back.
