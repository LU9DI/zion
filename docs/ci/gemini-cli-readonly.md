# Gemini CLI Action (read-only)

Prepared workflow: `gemini-cli-readonly.yml` in this directory.

## Apply
The Muse GitHub integration lacks Workflows permission (403 when writing
`.github/workflows/*`), so copy this file to
`.github/workflows/gemini-cli-readonly.yml` via the GitHub web UI.

## Secret (owner only)
Add `GEMINI_API_KEY` in Settings > Secrets and variables > Actions.
Never commit the key or paste it in chat/issues/PRs.

## Safety
- Manual `workflow_dispatch` only.
- `permissions: contents: read` (no write to contents/PRs/issues).
- Checkout with `persist-credentials: false`.
- Actions pinned to full commit SHAs.
- Prompt forbids edits/commits/PRs; token permissions enforce read-only.
