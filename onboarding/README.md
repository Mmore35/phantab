# Preparing Phantab downloads and a store draft

Run from the repository root with Node 22 or later. These commands only build local files.

- `node onboarding/build.mjs` reads the latest published release once and writes a static website to
  `dist/site/`. Pass the path of a saved release API response to build offline. Open index.html locally.
  Rebuild for every new release. The page embeds the exact tag, sizes and digests, offers ZIPs until
  Setup ships and reads selected downloads locally. Serve only this directory over HTTPS after approval.
- `npm --prefix extension ci --ignore-scripts`, then `node onboarding/store.mjs` compiles the production
  bridge into a temporary directory and produces `dist/store/phantab-draft.zip`. This skips the unpacked
  build's public key. It never rewrites the native host or normal extension. See [listing](listing.md)
  for the permission descriptions, review steps and identity dependency.
- On Windows after both builds, run `./onboarding/artwork.ps1` with Chrome installed. It renders a
  440 × 280 promotional tile and 1280 × 800 screenshot of the shared first-task guide using disposable
  profiles. Check the final screenshot against the actual store build before submitting.
- `npm --prefix extension test` includes the site, store, task picker and connection tests. The Windows
  release build tests Setup against a scratch profile and registration. No deployment or store upload
  runs from CI.

A private dashboard draft is needed to obtain the actual store identity. The ZIP by itself cannot
connect to a host that trusts only the current unpacked ID. Follow
[Chrome’s extension ID guide](https://developer.chrome.com/docs/extensions/reference/manifest/key)
and [artwork requirements](https://developer.chrome.com/docs/webstore/images).
