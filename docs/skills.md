# Agent skills

An AI agent skill is a folder of instructions and scripts (`SKILL.md`) that an agent loads and follows.
SilicaProxy can control the skills that go through it, as the ecosystem `skill`. The control is **off by
default** (`silicaproxy.skills.enabled`), and once on, a skill is **blocked unless approved**.

## Where it applies

Only traffic that goes through SilicaProxy is seen: an artifact repository with GitHub remote
repositories, or a CI job configured to use the proxy.

> **Do not set `HTTPS_PROXY` to SilicaProxy on workstations.** It only relays `GET` requests; any other
> method is answered 405. Coding agents, `git clone` and most APIs need `POST` and would stop working.

To block the command line tools that install skills, no setting is needed: add `block` rules for their
npm and PyPI packages, as in [`dev/gitops-repo/npm.yaml`](../dev/gitops-repo/npm.yaml) and
[`pypi.yaml`](../dev/gitops-repo/pypi.yaml). Also remove them from the artifact repository's cache, which
would keep serving them.

## What is recognized

| Download | Package | Version |
|---|---|---|
| `raw.githubusercontent.com/{owner}/{repo}/{ref}/…`: `SKILL.md`, or any file under a `skills/` or `.claude-plugin/` directory | `owner/repo` | the ref |
| `api.github.com/repos/{owner}/{repo}/contents/…?ref=`: same files | `owner/repo` | the ref, `HEAD` without `ref` |
| `codeload.github.com/{owner}/{repo}/{zip,tar.gz,…}/{ref}`: archive containing one of these files | `owner/repo` | the ref |
| `clawhub.ai/api/v1/download`, `/api/v1/skills/{slug}/file` | `clawhub:owner/slug`, or `clawhub:slug` when the request names no owner | the version, `latest` without one |

Names are compared in lower case. `github.com/…/archive/…` and `/raw/…` redirect to these hosts, where the
check happens.

## Decision

| Order | Case | Answer |
|---|---|---|
| 1 | A rule of `skills.yaml` matches | `COMPANY_POLICY` |
| 2 | The version is not a full commit SHA (branch, tag, ClawHub version) | 403 `SKILL_UNPINNED` |
| 3 | An external validation service rejects it | 403 `EXTERNAL_VALIDATION` |
| 4 | No verdict yet, or the service failed, **even with `fail-open: true`** | 429 `EXTERNAL_VALIDATION_PENDING` / `EXTERNAL_VALIDATION_UNAVAILABLE` |
| 5 | Every service allows it | allowed, cached like a package |
| 6 | No service validates skills | 403 `SKILL_NOT_VETTED` |

Quarantine, OSV and deps.dev do not apply: they know nothing about skills, and a commit date can be forged.

## Approving a skill

With a rule in `skills.yaml`, next to `npm.yaml` in the GitOps repository (same [syntax](policies.md)):

```yaml
rules:
  - package: "acme/agent-tools"
    version: "0123456789abcdef0123456789abcdef01234567"
    action: "allow"
    reason: "Reviewed, SEC-456"
```

**Pin the commit, do not use `*`.** A branch or tag can change after the review, and GitHub may serve a
commit of a *fork* under the URL of the original repository.

Or with an [external validation service](external-validation.md):

```yaml
silicaproxy:
  external-validation:
    services:
      skill-scanner:
        enabled: true
        url: "https://skill-scanner.yourcompany.com/v1/check"
        mode: async
        blocking: true          # required: startup fails otherwise
        fail-open: false
        ecosystems: [skill]     # default: npm, pypi, maven
```

The verdict is stored for `owner/repo` at that commit, whichever file was requested first. **The service
must therefore scan the whole repository at that commit**, not only the `url` it receives.

## Archives

Only the content of an archive tells whether it holds a skill. GitHub archives are written to the
temporary directory, their **file names** listed, then relayed or blocked. Nothing is extracted and no
content is judged. Other downloads (npm, PyPI, Maven) are still streamed.

- An unreadable archive, or one over `archive-inspection.max-bytes`, is treated as a skill.
- Plan `max-concurrent` × `max-bytes` of temporary disk space (800 MiB by default). Beyond
  `max-concurrent`, a request waits 10 seconds, then gets a 429.
- The download starts for the client once the proxy holds the whole archive.

## Agent instructions (`CLAUDE.md`…)

`CLAUDE.md`, `CLAUDE.local.md`, `AGENTS.md`, `GEMINI.md`, `.cursorrules`, `.mcp.json` and `.claude/` also
influence an agent, but many ordinary repositories have them. `silicaproxy.skills.agent-files-action`:

- `REPORT` (default): relayed, and recorded in the audit log as `ALLOW` / `AGENT_FILES_DETECTED`. A `block`
  rule on the repository still applies.
- `BLOCK`: same rules as a skill.

## Limits

- Detection relies on names: a renamed file or an archive inside an archive is not seen.
- Not recognized: GitLab, gists, GitHub release assets, the Git blobs API, ClawHub plugin packages, and a
  skill shipped inside an npm, PyPI or Maven package (checked as a package only).
- `git clone` through the proxy fails (405) but leaves no audit record.
