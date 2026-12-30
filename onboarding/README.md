# Preparing Phantab downloads and a store draft

Run from the repository root with Node 22 or later. These commands only build local files.

- `node onboarding/build.mjs` reads the latest published release once and writes a static website to
  `dist/site/`. Pass the path of a saved release API response to build offline. Open index.html locally.
  Rebuild for every new release. The page embeds the exact tag, sizes and digests, offers ZIPs until
  Setup ships and reads selected downloads locally. Serve only this directory over HTTPS after approval.
  The public page at https://mmore35.github.io/phantab/ has its own design. It lives in the
  `Mmore35/mmore35.github.io` repository under `phantab/`; replace the block between its `release:start`
  and `release:end` marks with this build's links and checks.
- `npm --prefix extension ci --ignore-scripts`, then `node onboarding/store.mjs` compiles the production
  bridge into a temporary directory and produces `dist/store/phantab-draft.zip`. This skips the unpacked
  build's public key. It never rewrites the native host or normal extension. See [listing](listing.md)
  for the permission descriptions, review steps and identity dependency.
- On Windows after both builds, run `./onboarding/artwork.ps1` with Chrome installed. It renders a
  440 × 280 promotional tile and 1280 × 800 screenshot of the shared first-task guide using disposable
  profiles. Check the final screenshot against the actual store build before submitting.
- `npm --prefix extension test` includes the site, store, task picker and connection tests. The Windows
  release build tests Setup against a scratch profile and registration. No website
  deployment runs from CI. Store uploads do: `docs/AUTOMATIC-RELEASES.md` § Chrome Web Store.

## Store compatibility preview

The Store listing has ID `pfkhlgghhmahofkhjapdddkjjbfadlak`. Run
`node onboarding/store.mjs --verify-id pfkhlgghhmahofkhjapdddkjjbfadlak onboarding/store-public.txt`
to verify its dashboard public key. The production unpacked ID stays separate. The preview pins the
0.6.11 draft manifest and file digests in `onboarding/store-package.json`. That is the oldest version
phantab accepts. Chrome updates Store extensions by itself, on its own day, so phantab also accepts a newer
version that Google signed. Each release is uploaded by itself, and stops when one of these does not hold
(`scripts/store-upload.mjs`). The third it can only check in part: messages are the reviewer's to watch.

- Its manifest must be the one in `store-package.json` but for `version`. For any other change, such as a
  permission, first release a phantab that accepts both manifests: every phantab before it refuses the upload.
- Its version is three numbers, such as `0.6.22`. Phantab refuses any other form.
- It must work with every phantab since the one that accepts newer versions, which people update later than
  Chrome does. Keep the bridge protocol (`PROTOCOL` in `extension/src/background.ts`) and add to messages,
  never change them.
- Keep the pin where it is. Raising it refuses everyone whose Chrome has not updated the extension yet.

A Google-delivered installation must pass the following checks.

1. On a separate test machine or OS account, install a build with this change. Use the normal
   `phantab install` command with the intended client and profile arguments. A first install uses
   the store bridge; on an existing one add `--bridge-source store`. This persists on reinstall.
   Run it while no agent page is open: the install then stops the service, and says so if it could not.
2. Use the matching Google-distributed store build in the chosen Chrome profile only. The test
   must use an actual store installation. Loading the ZIP unpacked cannot pass the origin checks.
   Other profile bindings stay saved but are unavailable while using the store bridge.
3. Verify `phantab doctor`, the profile, a first task at example.com, toolbar stop, a restart,
   and refusal of a second profile. Check both Windows and Apple silicon. If Google rewrote the
   manifest or the actual signed package differs, reconcile those differences before distribution.
4. To roll back, remove the store extension and repeat the same install command with
   `--bridge-source unpacked`. Load the original unpacked copy, and verify
   the original profile and agent registration.

The `store-test` workflow does steps 1 to 4 on GitHub's Windows and Apple silicon runners
(`docs/TESTING.md` § Store installation). Both passed on 2026-12-22 with phantab 0.6.20 and bridge 0.6.11.

A private dashboard draft is needed to obtain the actual store identity. The ZIP by itself cannot
connect to a host that trusts only the current unpacked ID. Follow
[Chrome’s extension ID guide](https://developer.chrome.com/docs/extensions/reference/manifest/key)
and [artwork requirements](https://developer.chrome.com/docs/webstore/images).
