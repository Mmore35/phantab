# Automatic public patch releases

The upstream repository can ship a stable release without a second request after review.
Publishing is off by default. It does not deploy a website or change anyone's update schedule.
Each published release also goes to the Chrome Web Store, by a [workflow of its own](#chrome-web-store). Administrators can still release manually.

## Review once

For a feature, breaking change, permission, identity, sign-in, installer, updater, release
infrastructure or any other change outside the routine list, the owner reviews the PR head.
Approve that revision in GitHub review or post a new standalone PR comment
`/release-approve FULL_HEAD_SHA` with the complete 40-character commit ID. This also works on the
owner's own PRs. Use `/release-hold FULL_HEAD_SHA` to withdraw permission. Do not edit an existing
comment. A new commit needs a new decision. Preserve the decision through publication.
Changing or deleting a review record changes what the next run can prove. For an emergency stop,
disable **Automatic releases** in Actions and cancel the active run.

A maintainer merge, or the designated fix-only account merging a PR from itself or the
owner in this repository, can qualify for routine handling. The controller examines the
new bullets under `Unreleased` in that merge. Each must be under `Fixed` or `Performance`.
The routine list covers only mouse transaction bookkeeping in `input.rs`, the bodies of three mouse
methods (`send_mouse`, `mouse_click`, `mouse_press_release`) and the profile refusal diagnostic
(`not_allowed`). Other edits in those mixed files, including keyboard parsing and dispatch,
passkey handling and profile selection, need explicit approval. So do all changes to fill guards, redaction and handoff.
Changes to the checks and controller do not start a batch by themselves but require an exact
owner decision before the next release.
The controller reconstructs each product merge from the reviewed parents and verifies its tree. Never put a feature or breaking change
through that route. The classifier is conservative. It cannot infer intent from arbitrary code.
Anyone using the owner's GitHub identity acts as the owner. An agent must have the owner's
permission for that exact decision. The controller cannot distinguish account users.
When in doubt the owner reviews the exact head. Documentation, tests and checks alone do not
start a release. The installation guides ship in the bundles and count as product changes.

## Timing and evidence

On each main push a read-only job waits until 30 minutes of quiet or two hours from the
first unreleased product change, whichever comes first. This can occupy a Linux runner for
up to 30 minutes per push. It holds no publisher credential or writer lock. When main moves,
the newer push owns the timer. An open version skips the wait. Changes after a version
merge get their own deadline. A successful publication checks once for an already-due
next batch, without applying any earlier expedite request.

The owner's new approval command and successful completion of the publisher's version PR,
main tests and tag build also start checks of current state. Notifications grant no authority.
Only the protected default branch runs. The controller still fetches approval records and
verifies each run and every asset. GitHub recorded no scheduled events for over four hours
after rollout, even though pushes and manual runs worked. Keep the ten-minute schedule as
a backup. Runner delays, reviews and CI can add time. To skip just the batching interval, the owner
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

A due candidate stays due. Until the version PR actually merges, a newer main commit requires
a fresh eligibility check, a refreshed PR head and another CI pass. This can delay a release
during sustained development. The version merge freezes the contents. Never tag a stale
side branch to meet a time goal. A read-only dry run can see a successful tag workflow
without permission to see the draft. It will report that limitation without publishing.

The workflow summary names the current hold or transition. Check `phantab update --health`
separately for the service, each connected bridge and older clients. Publication proves neither
local installation nor optional configuration. Rebuild the static download page from the release
response before any separate deployment.

## Activation by a repository administrator

1. Keep `RELEASE_ENABLED` unset. Save current rules. Require a PR and enable **Require branches to
   be up to date before merging** on main. Require `windows` and `macos` from GitHub Actions
   (App 15368) with no bypass. Verify the live rules with `GET /repos/{owner}/{repo}/rules/branches/main`.
   Block force pushes and deletion. In a separate rule require code owner review for
   `.github/CODEOWNERS` paths and dismiss stale reviews on push. GitHub authors cannot approve
   their own PRs. Allow only the repository administrator a pull-request-only bypass of this
   review rule for independently reviewed owner PRs. The release decision still applies.
   The controller checks both rules before advancing. Give the publisher no bypass on main.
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
   When replacing the publisher App, update its numeric bot user ID in the workflow, policy
   and regression fixtures. The bot user ID differs from the App and installation IDs.
4. Dispatch a dry run against main. Confirm the expected decision and no writes. Only after the
   review, tests and dry run pass, set repository variable `RELEASE_ENABLED` to `true`. Verify the
   next eligible release through the public GitHub release page, including digest and version.
   Never publish a synthetic version to test the setup.

## Chrome Web Store

`store-upload.yml` sends the latest published release's extension to the Chrome Web Store, whether the
release was automatic or by hand. It goes live once Google approves it, and the listing keeps the
visibility set in the dashboard. A Store problem never holds a release.

It runs when a release is published, once a day, and by hand. Each run reads the Store and does what is due:

1. Download the release's `extension.zip`, verify its attestation and turn it into the Store package.
   These are the released files with the Store's manifest. Nothing is built again.
2. Stop if the owner has to decide: other permissions, any manifest difference from
   `onboarding/store-package.json` except the version, or another bridge `PROTOCOL`. Chrome updates the
   extension before people update phantab, so every phantab in use must accept it
   (`onboarding/README.md`). The permissions the owner allowed are also in `scripts/store-upload.mjs`.
3. Wait while Google reviews an earlier version. A later run sends the release that is the latest by then.
4. Stop if the last submission was rejected or cancelled, or Google warned about the listing.
5. Upload the package and submit it.

A stop is a failed run whose summary gives the reason. The daily run fails again until it is settled, and
GitHub tells the person who last changed its schedule. After a rejection, submit the corrected version once in
the dashboard. Uploads go on from there. If an upload succeeded but its submission did not, the next run
sends it again. If that keeps failing, submit the draft in the dashboard.

Merging a change to `store-upload.yml`, `scripts/store-upload.mjs` or a file they read is itself the
owner's decision: it runs with Store access at the next release or daily run, before any
`/release-approve`.

To pause uploads, set `STORE_UPLOAD_ENABLED` to anything but `true`. To end them for good, also remove
the service account on the dashboard's **Settings** page.

### Turn it on

No key is stored anywhere. Google trusts GitHub's own signed statement of which workflow is running and
gives that one job a token for 15 minutes.

1. Create the GitHub environment `chrome-web-store`, limited to the **branch** `main`, before this
   workflow first runs: GitHub makes a missing environment with no limits.
2. In a Google Cloud project of the publisher's own account, run this in Cloud Shell. The numeric
   repository ID comes from `gh api repos/OWNER/REPO --jq .id`.

   ```sh
   P=$(gcloud config get-value project); N=$(gcloud projects describe "$P" --format='value(projectNumber)')
   REPO=Mmore35/phantab REPO_ID=1457298890
   gcloud services enable chromewebstore.googleapis.com iam.googleapis.com iamcredentials.googleapis.com \
     sts.googleapis.com cloudresourcemanager.googleapis.com
   gcloud iam service-accounts create store-upload --display-name='Phantab Store upload'
   gcloud iam workload-identity-pools create github --location=global
   gcloud iam workload-identity-pools providers create-oidc phantab --location=global \
     --workload-identity-pool=github --issuer-uri=https://token.actions.githubusercontent.com \
     --attribute-mapping='google.subject=assertion.sub,attribute.repository_id=assertion.repository_id' \
     --attribute-condition="assertion.repository_id == '$REPO_ID' && assertion.environment == 'chrome-web-store' && assertion.workflow_ref == '$REPO/.github/workflows/store-upload.yml@refs/heads/main'"
   gcloud iam service-accounts add-iam-policy-binding "store-upload@$P.iam.gserviceaccount.com" \
     --role=roles/iam.workloadIdentityUser \
     --member="principalSet://iam.googleapis.com/projects/$N/locations/global/workloadIdentityPools/github/attribute.repository_id/$REPO_ID"
   ```

   Give the account no other role and create no key for it.
3. Add the service account's email under **Settings** in the Chrome Web Store Developer Dashboard. A
   publisher can have one. It can manage every item of that publisher, not just this one.
4. Set the environment's variables: `STORE_SERVICE_ACCOUNT` (its email), `STORE_IDENTITY_PROVIDER`
   (`projects/N/locations/global/workloadIdentityPools/github/providers/phantab`) and `STORE_PUBLISHER`
   (the ID in the dashboard's address).
5. Phantab 0.6.21 and earlier accept only Store version 0.6.11, and Chrome updates the extension by itself. Go on
   only when the Store installs in use run phantab 0.6.23 or later, or the owner accepts that the others
   stop working until they update.
6. Run the workflow by hand. It checks and packs, and sends nothing. Then set the **repository** variable
   `STORE_UPLOAD_ENABLED` to `true` and run it again.

## Recovery

- Disable the workflow to pause between writes. Also cancel a running job and turn off
  `RELEASE_ENABLED` before manual intervention. A write already accepted by GitHub may finish.
- If a notification is missing, check the Actions history. Dispatch on main with **apply**
  and leave **expedite** off to resume the normal checks. A paused workflow must stay paused
  until an administrator resolves the reason for the pause.
- A missing response is reconciled on the next run. Reads retry transient failures at most
  twice. After three failed controller runs on one head, inspect the failed step and dispatch
  manually to resume. Do not repeatedly retry a failed test. Apply the normal CI rerun policy
  in CONTRIBUTING.md. For a missing tag build, inspect the tag and event before any manual action.
- If GitHub refuses a tag or draft after another workflow change reached main, pause and
  inspect the exact versions of the workflows. Keep the App's permissions unchanged.
  Use the administrator's manual release path after verifying the original tested commit.
- On a conflicting tag, unrecognized branch, unexpected draft, stale approval or a changed tree,
  inspect the PR, tag and release together. Never move the tag or replace a published asset.
  Finish a manual release manually. Use a new, higher version for corrections.
- For a compromised credential, revoke the key and installation, remove the App allowance and
  restore the saved protection rules. Leave the original admin-only tag protection in effect.
