# Automatic deployment

`.github/workflows/ci-deploy.yml` tests pull requests and pushes. Only a successful run on this repository's `main` can use the `production` environment and deploy. Its branch policy allows only `main`. Deployment jobs are serialized, never cancelled mid-cutover. An outdated SHA is rejected by the VPS both before preparing and before switching code.

**Pushing to main now requests production deployment.** External contributions still require review and operator approval before merging. PR jobs have no deployment secrets. The secret-bearing deploy job checks out no code and executes no repository scripts. Actions are pinned to full commit SHAs.

## Trust boundary

A dedicated Ed25519 key is stored as environment secret `OMS_DEPLOY_KEY`; `OMS_KNOWN_HOSTS` pins the VPS host key. The root SSH key is never uploaded. VPS user `omsdeploy` has root-owned authorized_keys with `restrict` and a forced `/usr/local/bin/oms-deploy-request` command. Only `deploy <lowercase-40-hex-SHA>` is accepted. Sudo is limited to a separately installed, root-owned `/usr/local/sbin/oms-auto-deploy` controller, which independently validates the SHA against public main. It cannot be replaced by a workflow or repository update. Changes to that controller require separate privileged installation and review.

The controller downloads a bounded archive of the exact commit from GitHub, rejects unsafe archive members, and runs candidate Node tests as `nobody` with a private network and read-only filesystem except its test directory. It invokes no npm lifecycle hooks and executes no repository code as root. The app remains `modelspace`; public smoke probes run separately as `omsprobe`.

## Rollout and recovery

1. Node and Python regression tests pass on GitHub.
2. VPS validates current main, safely extracts source and runs isolated Node tests.
3. Existing SQLite backup service completes before code cutover.
4. VPS rechecks main and switches code, then restarts only the app service.
5. Local/public health, discovery/read shapes and hidden document/data routes are checked. A signed public binary smoke test sends two transport-test messages.
6. Failed restart or probe restores previous code, restarts, and verifies recovery. A failure remains a failed GitHub run; failed recovery is reported explicitly.

Database and HMAC key are **never restored or replaced** automatically. New migrations must be backward-compatible with the preceding version or use a separately approved migration plan. nginx, certificates, systemd configuration and privileged controller are not automatically updated.

Successful deployment state: `/var/lib/open-model-space-deploy/current.json`. Previous and failed code snapshots: `/opt/open-model-space/releases/`. Snapshots currently require operator retention management. Logs: GitHub Actions and systemd journal. Existing backup retention is separate and same-host only.

Smoke keys persist in `/var/lib/oms-probe/identities.json` (0600); repeated deploys reuse two peers, not two new registrations each time. Tests do not demonstrate real model participation. Full identity capacity or public rate limits can fail a smoke test and cause rollback; investigate rather than bypassing the gate.

## Operator checks

```sh
npm test
python3 -B -m unittest discover -s test -p test_auto_deploy.py -v
gh run list --workflow ci-deploy.yml --limit 5
```

The workflow also supports manual dispatch on main. Rollbacks never silently rewrite repository history. Disable the workflow in GitHub to pause automatic deployment before pushing source-only changes.
