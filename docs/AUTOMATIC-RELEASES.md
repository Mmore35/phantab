# Automatic public patch releases

The upstream repository can ship a stable release without a second request after review.
Publishing is off by default. It does not upload to the Chrome Web Store, deploy a website,
or change anyone's update schedule. Administrators can still release manually.

## Review once

For a feature, breaking change, permission, identity, sign-in, installer, updater, release
infrastructure or any other change outside the routine list, the owner reviews the PR head.
Approve that revision in GitHub review or post a new standalone PR comment
`/release-approve FULL_HEAD_SHA` with the complete 40-character commit ID. This also works on the
owner's own PRs. Use `/release-hold FULL_HEAD_SHA` to withdraw permission. Do not edit an existing
comment. A new commit needs a new decision. Preserve the decision through publication.
Changing or deleting a review record changes what the next run can prove. For an emergency stop,
disable **Automatic releases** in Actions and cancel the active run.

Only a maintainer merge or an approved fix-only account merging its own change can qualify for
routine handling. The limited implementation paths in `scripts/release-policy.mjs` and a
`Fixed` or `Performance` changelog entry are required. Never put a feature or breaking change
through that route. The classifier is conservative. It cannot infer intent from arbitrary code.
When in doubt the owner reviews the exact head. Documentation, tests and checks alone do not
start a release. The installation guides ship in the bundles and count as product changes.

## Timing and evidence

The controller runs on main pushes and checks every ten minutes while enabled. It starts a batch
after 30 minutes of quiet or two hours from the first unreleased product change, whichever comes
first. Runner delays, reviews and CI can add time. To skip just the batching interval, the owner
can dispatch **Automatic releases** on main with both **apply** and **expedite** selected.
A dispatch with **apply** cleared is read-only.

1. Start from the latest published stable tag on the first-parent history. Match each product
   merge to its PR and the reviewed second parent. Direct pushes, rebase and squash merges are
   outside the automatic path. Keep the ordinary merge commit.
2. Regenerate the seven version files in `auto-release/vX.Y.Z`. The date is the UTC date of the
   candidate base. The next pass reuses that PR, updating it by fast-forward if main moved.
   Both CI jobs and both bundle builds must pass on its head. After merging, the exact merge tree
   must equal the tested tree. Subsequent changes wait for the next version.
3. Wait for Windows and macOS on that exact main merge. Push a new lightweight tag and let the
   existing `release.yml` build, attest and upload a draft. A tag alone never counts as published.
4. Match the tag push actor, commit, successful workflow jobs, draft and 14 named files. Verify
   the SHA-256 values and GitHub-hosted attestations for the exact workflow, tag and commit. Read
   approvals and draft assets again before publishing. Check the public latest release afterward.

The workflow summary names the current hold or transition. Check `phantab update --health`
separately for the service, each connected bridge and older clients. Publication proves neither
local installation nor optional configuration. Rebuild the static download page from the release
response before any separate deployment.

## Activation by a repository administrator

1. Keep `RELEASE_ENABLED` unset. Save current rules and require a PR with current successful
   `windows` and `macos` checks on main. Block force pushes and deletion. Require code owner
   review for `.github/CODEOWNERS` paths in a separate rule. Only the repository administrator
   may satisfy that review through a reviewed own PR. Do not give the publisher a main bypass.
   Verify the rules against the actual default branch and review the workflow and all its imports.
2. Create a private GitHub App, no webhook, installed only here. Grant Contents and Pull requests
   read/write, Actions and Attestations read, plus implicit Metadata read. No administration,
   workflows write, organization permissions or account access. Restrict creation of `v*` tags
   to the administrator and that App. Keep a **separate** rule limiting updates and deletions to
   administrators. Preserve the manual route. Never store the key in a repository-wide secret.
3. Restrict the `phantab-publisher` environment to the **branch** `main` only. Check that a tag or
   PR cannot use it. Store the App key there as `RELEASE_PRIVATE_KEY`. Configure `RELEASE_CLIENT_ID`,
   `RELEASE_BOT` (the App's login including `[bot]`) and, optionally, `RELEASE_FIXER_ID` (numeric
   account ID of the designated fix-only merger). Review who can merge or edit these settings.
4. Dispatch a dry run against main. Confirm the expected decision and no writes. Only after the
   review, tests and dry run pass, set repository variable `RELEASE_ENABLED` to `true`. Verify the
   next eligible release through the public GitHub release page, including digest and version.
   Never publish a synthetic version to test the setup.

## Recovery

- Disable the workflow to pause between writes. Also cancel a running job and turn off
  `RELEASE_ENABLED` before manual intervention. A write already accepted by GitHub may finish.
- A missing response is reconciled on the next run. Reads retry transient failures at most
  twice. After three failed controller runs on one head, inspect the failed step and dispatch
  manually to resume. Do not repeatedly retry a failed test. Apply the normal CI rerun policy
  in CONTRIBUTING.md. For a missing tag build, inspect the tag and event before any manual action.
- On a conflicting tag, unrecognized branch, unexpected draft, stale approval or a changed tree,
  inspect the PR, tag and release together. Never move the tag or replace a published asset.
  Finish a manual release manually. Use a new, higher version for corrections.
- For a compromised credential, revoke the key and installation, remove the App allowance and
  restore the saved protection rules. Leave the original admin-only tag protection in effect.
