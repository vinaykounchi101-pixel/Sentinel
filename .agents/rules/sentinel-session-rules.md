---
description: Sentinel session call/sign-off protocol and core workflow rules from AGENTS_SENTINEL.md
---

# Sentinel Session & Workflow Rules

Always follow these rules in every Sentinel session (source: `AGENTS_SENTINEL.md`):

## Call & Sign-Off Protocol
1. **Before starting any work:** say **`Roger That`**.
2. **When the work is done:** say **`Over n Out`**.
3. **Whenever the user says `"hi"`:** read and analyze the project's progress and technical files (e.g., `docs/stage-1/STAGE_1_COMPLETION_REPORT.md`, `docs/stage-1/STAGE_1_IMPLEMENTATION_NOTES.md`, and any `PROGRESS.md` / `TECHNICAL.md` if present) as well as any available repo memory/notes before replying.
4. **Whenever the user says `"bye"`:**
   - Update the progress and technical files with the session's state.
   - Store the session's key state/context in a repo notes/memory file (or report honestly if no built-in memory store is available).
   - Commit and push changes (observing repository safety: **never** commit or push `.env`, secrets, tokens, or private keys; ask before destructive Git operations or if push requires approval/network).
   - After completion, say **`Signing off`**.

## Core Workspace Rules
- Do not change the existing repository folder structure without explicit approval.
- Keep environment-specific settings environment-variable driven; do not hardcode secrets, tokens, credentials, ports, or paths when they should be configurable.
- **Do not** access, read, commit, or push `.env` or `.env.local` files containing real secrets.
- Ask for permission before destructive operations, database resets, system-level changes, elevated installs, paid services, or external data transmission.
- Keep real scanner execution disabled (`allow_real_scanners=false`) until worker-isolation and authorization gates are explicitly approved by the project owner.
