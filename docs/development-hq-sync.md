# Development HQ Sync

Central synchronization and governance of GitHub issues and pull requests into personal Project #2.

## Execution model

The workflow now has three coordinated stages:

1. **Governance reconciliation** — labels, event callers, owner-level default templates, Issue normalization for the selected scope, and native dependency reconciliation.
2. **Project ingestion** — repository-scoped addition of Issues/PRs to the central Project.
3. **Project metadata reconciliation** — canonical fields, metadata mirroring, status migration, and canonical views.

See `docs/governance.md` for the full policy and ownership model.

## Modes

- **Incremental**: scans items changed inside the overlap window.
- **Open backfill** (`backfill_open`) includes older open Issues in label and dependency reconciliation. Project ingestion also includes open PRs. Closed items stay outside this scan.
- **Full historical retrofit**: scans all Issues and PRs, including closed items.

Full history takes precedence if both options are enabled. Manual runs default to dry-run. Review the proposed label changes and dependency counts before applying a backfill.

## Schedule

The scheduled workflow runs every two hours during the working day at 09:17, 11:17, 13:17, 15:17, 17:17, and 19:17 America/Sao_Paulo.

The default incremental overlap is 180 minutes.

## Security model

- No credential is committed to the repository.
- The workflow uses only `secrets.PROJECT_SCANNER_TOKEN` for cross-repository/Projects access.
- The built-in `GITHUB_TOKEN` has only `contents: read` in the controller.
- Checkout credentials are not persisted.
- Shell tracing is disabled before handling the token.
- The token is explicitly masked.
- Scripts never log issue/PR titles, bodies, raw API payloads, authorization headers, or private repository names.
- Push-triggered validation remains dry-run.
- Scheduled runs apply incremental reconciliation automatically.

## Required secret

`PROJECT_SCANNER_TOKEN` must be able to:

1. read governed repositories;
2. read/write Issues and labels in governed repositories;
3. create/update the managed governance workflow file;
4. read/write the target GitHub Project.

The existing classic PAT also needs the `workflow` scope to install managed workflow files. Organization repositories may require SSO authorization.

## Optional variables

| Variable | Default | Purpose |
|---|---:|---|
| `DEVELOPMENT_HQ_PROJECT_OWNER` | `joaovpimenta` | Personal Project owner |
| `DEVELOPMENT_HQ_PROJECT_NUMBER` | `2` | Project number |
| `DEVELOPMENT_HQ_LOOKBACK_MINUTES` | `180` | Incremental overlap window |
| `DEVELOPMENT_HQ_MIN_PERMISSION` | `push` | Minimum permission for Project ingestion |
| `DEVELOPMENT_HQ_REPO_ALLOWLIST` | empty | Optional allowlist |
| `DEVELOPMENT_HQ_REPO_DENYLIST` | empty | Optional denylist |
| `DEVELOPMENT_HQ_INCLUDE_ISSUES` | `true` | Include Issues |
| `DEVELOPMENT_HQ_INCLUDE_PRS` | `true` | Include pull requests |
| `DEVELOPMENT_HQ_LOG_LEVEL` | `info` | Sanitized logging level |

No repository registration is required when allowlist/denylist are empty.

## Owner-level .github repositories

They are optional.

The controller installs canonical templates and the event caller directly into governed repositories, so governance does not depend on creating any new repository.

When an owner-level public `.github` repository exists, the controller also mirrors the defaults there so GitHub can use them as native owner-scoped fallbacks.
