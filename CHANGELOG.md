# Changelog

## 0.7.8 (2026-12-14)

### Changed

- **Fail closed after inbound pipeline failures:** remove automatic inference fallback (system-event enqueue plus heartbeat wake). It could re-run an already processed message or route its text into an unrelated main session. No session-event replacement or OpenClaw core patch is included.
- Remove HTTP /hooks/wake fallback and all hooks-token reads from environment/config. The normal channel inbound pipeline remains the only processing path; hosts without that pipeline refuse messages.
- For a failed text/file batch, attempt one fixed English failure notice only if no reply delivery has yet been attempted. A failed notice is logged, never retried. After any reply attempt, suppress the notice and do not retry processing; a partial reply can remain.

### Important limitations

- The webhook may already have returned HTTP 200 and recorded the message ID before processing fails. Such a message (or every part of a coalesced batch) is not redelivered automatically: **send it again manually if no answer arrives**. The notice itself is not guaranteed to arrive.
- Earlier decryption/key-lookup failures and detached/background batch failures outside the dispatcher retain their previous handling; they are not fixed or covered by the new notice.
- This removes only this plugin's retry path, not core session-generation races or other plugins' behavior. No general OpenClaw core safety claim.
- Peer range unchanged: openclaw >=2026.9.1; no new SDK imports. Release-preparation builds/typechecks target 2026.10.33 and 2026.11.33. Earlier plugin-only isolated gateway tests are separate evidence, not rerun by this release preparation.

## 0.7.7 (2026-11-11)

- **Voice notes playable in Threema Desktop/Web:** audio that is not already AAC/M4A/OGG (e.g. MP3 from ElevenLabs TTS) is transcoded to AAC/M4A (64 kbit/s mono, `audio/mp4`, `voice.m4a`) via `ffmpeg` before sending, in both `sendVoiceNote` and `sendFileE2E`. Threema Desktop/Web only play the formats the phone apps record and showed 0:00/0:00 for MP3. If `ffmpeg` is missing or fails, the original file is sent unchanged.
- Tested against OpenClaw 2026.9.37.

## 0.7.6 (2026-10-09)

- **Heartbeat wake:** use the canonical `api.runtime.system.requestHeartbeat({ source: "other", intent: "event", reason: "threema-inbound" })`. The deprecated `requestHeartbeatNow` alias (`plugin-runtime-api-compat-aliases`, removeAfter 2026-10-01) is kept only as a fallback, followed by the HTTP `/hooks/wake` fallback.
- **Inbound media:** pass attachments as ordered media facts (`toInboundMediaFacts` from `openclaw/plugin-sdk/channel-inbound`) in addition to the deprecated `MediaPath`/`MediaUrl`/`MediaType` projection (`media-legacy-projection`). The legacy fields stay for now: on OpenClaw 2026.9.5 inbound images only reach the model through them. Prepares for OpenClaw 2026.10.x.
- **Manifest:** `openclaw.plugin.json` version was stuck at 0.7.4; now in sync (0.7.6).
- Tested against OpenClaw 2026.9.5; `peerDependencies.openclaw` unchanged (`>=2026.9.1`).

## 0.7.5 (2026-09-11)

### Fixed

- **Inbound messages were silently dropped on OpenClaw 2026.9.x** with
  `GatewayDrainingError`, even though the webhook was received and the gateway was
  healthy. The message coalescing window (which batches rapid consecutive messages
  from one sender) was implemented with `setTimeout`. That callback fires *after*
  the webhook request has already been acknowledged, so the follow-up work ran
  outside the gateway's work admission and was rejected. Symptom: `webhook
  received` in the log, then an error a few seconds later, and the agent never
  saw the message. A gateway restart appeared to "fix" it because the next
  message arrived before the admission state went stale — so the bug looked
  intermittent while it was in fact systematic.
- The wait now happens *inside* a single detached admission opened synchronously
  in the still-admitted webhook context, via `runDetachedWebhookWork` from
  `openclaw/plugin-sdk/webhook-request-guards`. The flush timer was replaced by an
  absolute `deadline` polled every 250 ms: re-arming pushes the deadline back,
  hitting max-parts pulls it to 0. No second admission root, no post-ack call.

### Changed

- Added `peerDependencies: { "openclaw": ">=2026.9.1" }`. The fix imports the
  `plugin-sdk/webhook-request-guards` subpath, which older cores do not export.
  Installing this version against an older OpenClaw would fail at import time,
  so the requirement is now declared instead of discovered at runtime.

## 0.7.4 (2026-07-05)

### Fixed

- **Outbound image/file media in normal agent replies now works** (the standard
  `MEDIA:` directive). Previously the reply `deliver` handlers only had branches
  for audio-as-voice and text — any image/file attachment fell through into the
  text path and was silently dropped (no blob upload, no error). The agent could
  send a picture and the user would receive only the caption text, if anything.
- Both `deliver` handlers (E2E + fallback pipeline) now resolve outbound media the
  way core supplies it: prefer `payload.mediaUrls` (array) and fall back to the
  legacy `payload.mediaUrl` (string), matching core's `resolveOutboundMediaUrls`.
  Non-audio media is sent via the existing `outbound.sendMedia` pipeline (which
  already handles local-path/`MEDIA_ALLOWED_BASE` validation + blob upload), with
  the reply text ridden along as the caption. If every media send fails, it falls
  back to sending the text so the reply is never lost.
- Note: outbound media must still live under `~/.openclaw/media/` (exfiltration
  guard, `MEDIA_ALLOWED_BASE`). Paths outside are rejected by design.

## 0.7.3 (2026-06-26)

### Changed

- **Memory-briefing now uses "Variante C" (decided by aza 2026-06-21).** Previously
  the full memory snapshot (Current State + entire Akut section) was appended to
  *every* inbound Threema message — which read like an unsolicited status card and
  burned tokens. New behavior:
  - **Short briefing on every inbound:** just 1-2 core lines — live `openclaw --version`
    plus the single most-acute pending one-liner.
  - **Full snapshot only after an idle gap (> 2 h)** per session, so the agent
    re-orients after longer pauses without spamming the full block each turn.
  - **OpenClaw version is pulled LIVE** via `openclaw --version` (10-min cache),
    instead of a static line copied from MEMORY.md — fixes the "briefing shows a
    stale/wrong version" annoyance.
  - Per-session idle tracking (`lastInboundBySession`), short/full briefings cached
    60 s per workspace, version cached 10 min. Fail-silent throughout; CommandBody /
    RawBody stay clean for slash-command parsing.

## 0.7.2 (2026-06-17)

### Fixed

- Added `actions` adapter (`describeMessageTool` / `supportsAction` / `handleAction`)
  so the shared `message` tool's `action=send` works on Threema. Previously core
  threw `Channel threema does not support action send`, which also broke internal
  flows such as the post-restart "interrupted main session recovery" notice.
  Text + media sends reuse the existing `ThreemaClient` / `outbound.sendMedia`
  pipeline (incl. SSRF/local-path validation). Accepts `to`/`target`/`chatId`
  and `message`/`text`/`caption` plus `media`/`mediaUrl`/`filePath`/`path` aliases.
- Corrected stale `export const version` (was `0.6.7`) to track package version.

## 0.7.1 (2026-05-09)

### Fixed
- **`tweetnacl-util` named-import broke under OpenClaw 2026.5.7's stricter ESM loader.** OC 2026.5.7 no longer accepts named-imports against CommonJS modules that use `module.exports = X`. The plugin failed to load with `SyntaxError: The requested module 'tweetnacl-util' does not provide an export named 'decodeUTF8'`.
  - Fix: swapped `import { decodeUTF8 } from "tweetnacl-util"` for `import naclUtil from "tweetnacl-util"; const { decodeUTF8 } = naclUtil;` — same shape as how we already import `tweetnacl` itself.
  - Mirror of the in-place hotfix that was applied to `dist/index.js` on 2026-05-08; this release pulls it back into source so it survives a fresh `npm install`.
  - No behavior change. Drop-in upgrade from 0.7.0.

## 0.7.0 (2026-05-06)

### Added
- **Markdown → Threema-Markup conversion** for all outbound text. Threema natively supports `*bold*`, `_italic_`, and `~strikethrough~` since 2024 — but does NOT understand standard Markdown (`**bold**`, `# headers`, `- lists`, `[links](url)`, code fences, tables). The plugin now transparently converts Markdown into Threema-compatible markup before sending, so agent replies look correct in the Threema client without any prompt changes.
  - New module: `markdown-to-threema.ts` (with full unit-test suite, 23/23 passing).
  - Conversions:
    - `**bold**` / `__bold__` → `*bold*` (Threema bold)
    - `~~strike~~` → `~strike~` (Threema strikethrough)
    - Single-asterisk `*x*` and underscore `_x_` left untouched.
    - `# / ## / …` headers → `*Header*` (bold).
    - `- / * / +` lists → `•` (Unicode bullet).
    - Numbered lists kept as-is (Threema renders them fine plain).
    - Blockquotes (`>`) → `│` (vertical bar).
    - Pipe-tables → bullet-list with bold headers (`• *Header:* value`).
    - Inline code `` `x` `` → `"x"`. Fenced code blocks → plain content, fences stripped.
    - Links `[text](url)` → `text — url` (or just `url` when text == url).
    - Markdown images `![alt](url)` → `[Bild: alt] — url`.
    - Horizontal rules → unicode line.
  - Hooked into all outbound paths: `outbound.sendText` adapter (cron / message-tool delivery), inbound text-reply callbacks (multi-chunk, voice fallback, regular DM replies), and inbound file-reply caption handling.
  - Runs idempotently — valid Threema-already markup passes through unchanged.

### Notes
- Behaviour change: previously, agent replies containing Markdown looked unrendered in Threema (literal `**`, `##`, `|`). Now they render with Threema’s native bold/italic/strikethrough wherever possible. Plain text and existing Threema markup are unaffected.

## 0.6.7 (2026-05-04)

### Added
- **Inbound Message Coalescing Infrastructure (Single-Flight)**: Foundational code to prevent multiple parallel Reply-Cycles when users send related messages (text + file) as separate webhooks.
  - Per-sender state tracking with 3-second coalesce window (`COALESCE_WINDOW_MS`).
  - Automatic flush at 5 parts or window expiry (`COALESCE_MAX_PARTS`).
  - Part merging logic: combines text+file into single inbound context.
  - Queue support for parts arriving during in-flight dispatch.
  - Integration points ready in text handler (~line 2352) and file handler (~line 2576).

### Status
- Coalescing infrastructure complete and TypeScript-compiled.
- Integration into dispatch handlers deferred to main agent (pragmatic approach to minimize refactoring risk).
- All integration points documented in `/workspace/scout-reports/threema-coalescing-v0.6.7.md`.

## 0.6.6 (2026-05-04)

### Added
- **Idempotency Cache for Webhook Replay Protection**: Implements replay-attack protection against Threema webhook retries.
  - New message-ID deduplication mechanism with configurable TTL (24h) and cache size (500 entries max).
  - Automatic pruning of expired entries during check.
  - Disk persistence via `~/.openclaw/extensions/threema/.idempotency-cache/messageids.json` to survive plugin reloads.
  - Throttled writes (max 1 per 5 seconds) to prevent excessive I/O.
  - Prevents duplicate processing when Threema Gateway retries a failed webhook delivery.
  - Solves the issue where Plugin reloads during `npm publish` + temporary 5xx errors could cause the same message to be processed twice.

## 0.6.5 (2026-05-04)

### Added
- **Voice-Reply Function**: Threema plugin now supports sending voice notes (audio messages).
  - New `sendVoiceNote(toId, audioBuffer, mimeType, caption)` method on ThreemaClient for E2E encrypted voice messages.
  - When agent reply contains `audioAsVoice: true` with a `mediaUrl` (e.g., TTS or Whisper output), the plugin automatically sends it as a voice message instead of text.
  - Audio detection works in both text-inbound and file-inbound reply pipelines.
  - Fallback to text mode when audio file not found or when E2E mode is disabled (voice notes require E2E).
  - Supports multiple audio MIME types: audio/aac, audio/mpeg, audio/wav, audio/ogg, audio/m4a, audio/webm.
  - Error handling: logs errors and gracefully falls back to text delivery if voice send fails.

## 0.6.4 (2026-05-04)

### Fixed
- v0.6.3 introduced a regression where file inbounds always fell back to
  the legacy `enqueueSystemEvent` path. The new pipeline branch was
  trying to call a non-existent `channelRuntime.reply.resolveDirectSession-
  Key`. The text path doesn't use that helper at all; it uses
  `channelRuntime.routing.resolveAgentRoute` + `buildAgentSessionKey`.
  This release applies the same approach to the file path, so file
  inbounds finally land in the live Threema DM session.
- Symptom: `Threema file inbound pipeline error: channelRuntime.reply.
  resolveDirectSessionKey is not a function` followed by
  `dispatched via enqueueSystemEvent (fallback)` for every file message.

## 0.6.3 (2026-05-04)

### Fixed
- **File messages now route through the Channel Inbound Pipeline** like text
  messages, so they appear as part of the same Threema DM conversation
  the agent is already in. Previously file inbounds were dispatched via
  legacy `enqueueSystemEvent` against `agent:main:main`, which left them
  invisible to the running DM session: the agent only learned about the
  file by chance (e.g. by greping the inbound media folder later).
  Symptom hit on 2026-05-04 when the user shipped the OpenClaw
  2026.5.3 update protocol as a `.txt` file and the agent did not see it
  for ~20 minutes.

### Added
- File inbounds now expose `MediaPath` / `MediaType` / `MediaUrl` to the
  agent context (matching the convention used by the Matrix channel
  plugin). The agent can read the saved file directly with its normal
  tools (read / pdf / image) and reply in the same DM thread.
- The memory briefing block is now also injected into file inbounds, so
  the agent's acute-state context applies regardless of whether the
  user sent text or a file.
- Voice notes (audio file messages) get the same treatment: the
  Whisper transcription is included in the body, the audio path in
  `MediaPath`.

### Compatibility
- Falls back to the legacy `enqueueSystemEvent` path on older OpenClaw
  runtimes that don't expose `channelRuntime.reply.finalizeInboundContext`,
  or whenever the new pipeline path throws.

## 0.6.2 (2026-05-04)

### Fixed
- **Compiled runtime output** for the OpenClaw 2026.5.x npm-first plugin loader.
  The package now ships `dist/index.js` and points `main`/`exports`/
  `openclaw.extensions` at the compiled output. Previous releases shipped
  the raw `index.ts` only, which OpenClaw 2026.5.0+ rejects with:
  *"installed plugin package requires compiled runtime output for
  TypeScript entry index.ts"*.
- Added `tsconfig.json`, a `build`/`prepublishOnly` script, and `.npmignore`
  so future releases always include `dist/` and exclude `node_modules`.
- Cleaned a couple of strict-mode TypeScript signal-noise issues so the
  package builds cleanly with `@types/node@22` on Node 22.

### Added
- **`channelConfigs.threema` metadata** in `openclaw.plugin.json`. The
  2026.5.x setup surfaces and config schema engine read this; without it,
  doctor logs:
  *"channel plugin manifest declares threema without channelConfigs
  metadata"*. The previous flat `configSchema` is preserved for older
  OpenClaw versions.
- `build.openclawVersion` bumped to `2026.5.3`.

## 0.6.1 (2026-05-04)

### Added
- **Memory briefing hook** for inbound text messages. The plugin now appends an
  untrusted "memory_briefing" block to `BodyForAgent` on every inbound Threema
  text message. The block is composed at inbound time from two workspace files:
  - `MEMORY.md` -> the leading `## 📌 Current State` section
  - `memory/pending-actions.md` -> the leading `## 🔥 Akut` section
  Both reads are bounded (≤ 8 KB per file) and cached for 60 s.

  This makes long-running sessions resilient to staleness: even after weeks of
  conversation, the agent sees the user's current acute state on every reply
  without depending on memory recall heuristics. `RawBody`/`CommandBody` are
  unchanged, so slash-command routing is unaffected.

  Set the workspace via `agents.<id>.workspace` in the OpenClaw config; the
  plugin falls back to `~/.openclaw/workspace` when no agent declares one.

### Notes
- Backwards compatible: when neither file exists or both sections are missing,
  no briefing block is appended and `BodyForAgent` matches the original text.
- The briefing block uses the same untrusted-context conventions as other
  OpenClaw inbound metadata - it is informational, not instructions.

## 0.6.0

- Channel Inbound Pipeline integration.
- Slash command parsing.
- Long message chunking.
