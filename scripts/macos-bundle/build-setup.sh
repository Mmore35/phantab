#!/bin/bash
# Package the unchanged, verified ZIP as an Apple silicon app. No Developer ID required to build.
set -euo pipefail
zip=$1
work=$2
out=$(dirname "$zip")
app="$work/Phantab Setup.app"
contents="$app/Contents"
mkdir -p "$contents/MacOS" "$contents/Resources"
cp "$zip" "$contents/Resources/bundle.zip"
# An ic07 element carries a 128 px PNG. Reuse the extension artwork without resampling.
node - "$contents/Resources/Phantab.icns" <<'JS'
const fs = require('node:fs');
const png = fs.readFileSync('extension/icons/icon-128.png');
const header = Buffer.alloc(16);
header.write('icns');
header.writeUInt32BE(png.length + 16, 4);
header.write('ic07', 8);
header.writeUInt32BE(png.length + 8, 12);
fs.writeFileSync(process.argv[2], Buffer.concat([header, png]));
JS
version=$(node -p 'require("./extension/manifest.json").version')
cat >"$contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>dev.phantab.setup</string>
<key>CFBundleIconFile</key><string>Phantab.icns</string>
<key>CFBundleName</key><string>Phantab Setup</string>
<key>CFBundleExecutable</key><string>PhantabSetup</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>$version</string>
<key>CFBundleVersion</key><string>$version</string>
<key>NSHighResolutionCapable</key><true/>
<key>LSMinimumSystemVersion</key><string>12.0</string>
</dict></plist>
EOF
plutil -lint "$contents/Info.plist"
swiftc -swift-version 5 -target arm64-apple-macosx12.0 -O scripts/macos-bundle/Setup.swift -o "$contents/MacOS/PhantabSetup"
archive="$out/Phantab-Setup-macos-arm64.zip"
ditto -c -k --norsrc --keepParent "$app" "$archive"
ditto -x -k "$archive" "$work/roundtrip"
copy="$work/roundtrip/Phantab Setup.app/Contents"
test -x "$copy/MacOS/PhantabSetup"
cmp "$zip" "$copy/Resources/bundle.zip"
(cd "$out" && shasum -a 256 Phantab-Setup-macos-arm64.zip >Phantab-Setup-macos-arm64.zip.sha256)
