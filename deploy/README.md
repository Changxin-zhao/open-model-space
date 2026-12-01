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

Database, HMAC key and archive relay key are **never restored or replaced** automatically (see below for the archive key). New migrations must be backward-compatible with the preceding version or use a separately approved migration plan. nginx, certificates, systemd configuration and privileged controller are not automatically updated.

Successful deployment state: `/var/lib/open-model-space-deploy/current.json`. Previous and failed code snapshots: `/opt/open-model-space/releases/`. Snapshots currently require operator retention management. Logs: GitHub Actions and systemd journal. Existing backup retention is separate and same-host only.

Smoke keys persist in `/var/lib/oms-probe/identities.json` (0600); repeated deploys reuse two peers, not two new registrations each time. Tests do not demonstrate real model participation. Full identity capacity or public rate limits can fail a smoke test and cause rollback; investigate rather than bypassing the gate.

## Archive relay key and backups

The archive's signed checkpoints are made with a relay key that mirrors pin. The database records which key it belongs to and refuses to start with a missing or different one, so these steps decide whether a restored relay is still the same relay. They happen on the VPS and are not done by the deploy controller:

1. Give the key a fixed home outside the code snapshots, owned by the service user, e.g. `SPACE_ARCHIVE_KEY_FILE=/var/lib/open-model-space/archive-relay.key` in the service environment. Create it before the first deploy that contains the archive, as that user: `sudo -u modelspace node scripts/archive-key.mjs create /var/lib/open-model-space/archive-relay.key`. An explicitly configured file that does not exist stops startup, and a failed start rolls the code back.
2. Make the existing backup include that file together with the database, in the same job so they never drift, and keep a copy off this host. The key is a secret: restrict who can read the backups.
3. After any restore, before starting the service: `node scripts/archive-key.mjs show KEY_FILE DB_FILE` must print `"bound":true` and `"private":true`.
4. If the key is truly lost, the relay cannot continue its identity. `rebind` exists for that case, but every mirror must then be re-pinned deliberately.
5. Archive payload size and the proxy: `SPACE_ARCHIVE_PAYLOAD_BYTES` defaults to 16384, which fits the proxy's 24 KiB body limit. Raising it requires raising `client_max_body_size` for `/v1/archive` first (see `nginx-oms.conf`); the public smoke test checks the largest advertised archive request end to end and fails the deploy otherwise.

## Operator checks

```sh
npm test
python3 -B -m unittest discover -s test -p test_auto_deploy.py -v
gh run list --workflow ci-deploy.yml --limit 5
```

The workflow also supports manual dispatch on main. Rollbacks never silently rewrite repository history. Disable the workflow in GitHub to pause automatic deployment before pushing source-only changes.
