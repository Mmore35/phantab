<#
.SYNOPSIS
  The Windows bundle's test: installs a built bundle zip from the zip alone into a throwaway user
  folder, checks every write, uninstalls, and checks it all came back. scripts/bundle-windows.sh runs it.

.DESCRIPTION
  powershell -NoProfile -ExecutionPolicy Bypass -File scripts\windows-bundle\test-bundle.ps1 -Zip <zip>

  The install runs with USERPROFILE and LOCALAPPDATA pointed at a temp folder holding a fake Chrome
  profile set, PATH cut down to Windows' own folders (so no cargo, rustc, node or MinGW DLL can be
  found), and the native host registered under a scratch HKCU key (install.ps1 -NativeHostKey). The
  machine's real phantab install is never touched: the test hashes its native host registration, its
  runtime config and the real ~/.claude.json before and after, and fails if any changed.
#>
param(
    [Parameter(Mandatory = $true)][string]$Zip,
    [string]$Setup,
    [switch]$Keep
)
$ErrorActionPreference = 'Stop'
$failures = 0
function Pass($what) { Write-Host "  pass: $what" }
function Fail($what) { Write-Host "  FAIL: $what" -ForegroundColor Red; $script:failures++ }
function Check($cond, $what) { if ($cond) { Pass $what } else { Fail $what } }
function Hash-Of($path) {
    if (Test-Path -LiteralPath $path) { (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash } else { '<absent>' }
}
function Entry-Of($path) {
    if (-not (Test-Path -LiteralPath $path)) { return '<absent>' }
    # Not ConvertFrom-Json: a real .claude.json on Windows holds project keys that differ only in case
    # (c:/x and C:/x), and Windows PowerShell 5.1's ConvertFrom-Json refuses those as duplicates.
    Add-Type -AssemblyName System.Web.Extensions
    $json = New-Object System.Web.Script.Serialization.JavaScriptSerializer
    $json.MaxJsonLength = [int]::MaxValue
    $data = $json.DeserializeObject((Get-Content -LiteralPath $path -Raw))
    if (-not $data.ContainsKey('mcpServers')) { return '<none>' }
    return $json.Serialize($data['mcpServers'])
}
function Live-State {
    $key = 'HKCU:\Software\Google\Chrome\NativeMessagingHosts\dev.phantab.bridge'
    $value = '<absent>'
    if (Test-Path $key) { $value = (Get-Item $key).GetValue('') }
    $realLocal = [Environment]::GetFolderPath('LocalApplicationData')
    $realHome = [Environment]::GetFolderPath('UserProfile')
    return @(
        "host=$value",
        "runtime-config=$(Hash-Of (Join-Path $realLocal 'phantab\config.json'))",
        "runtime-record=$(Hash-Of (Join-Path $realLocal 'phantab\registration-v2.json'))",
        # Only the entry: Claude Code rewrites the rest of .claude.json all the time.
        "claude=$(Entry-Of (Join-Path $realHome '.claude.json'))",
        "codex=$(Hash-Of (Join-Path $realHome '.codex\config.toml'))"
    ) -join "`n"
}

$Zip = (Resolve-Path -LiteralPath $Zip).Path
$id = [guid]::NewGuid().ToString('N').Substring(0, 12)
$tmp = Join-Path ([IO.Path]::GetTempPath()) "phantab-bundle-test-$id"
$userHome = Join-Path $tmp 'home'
$local = Join-Path $userHome 'AppData\Local'
$runtime = Join-Path $local 'phantab'
$bin = Join-Path $runtime 'bin\phantab.exe'
$scratchRoot = "Software\phantab-bundle-test-$id"
$scratchKey = "HKCU\$scratchRoot\NativeMessagingHosts\dev.phantab.bridge"
$saved = @{}
foreach ($v in 'USERPROFILE', 'LOCALAPPDATA', 'PATH', 'PHANTAB_RUNTIME', 'CARGO_HOME', 'RUSTUP_HOME') {
    $saved[$v] = [Environment]::GetEnvironmentVariable($v, 'Process')
}

$before = Live-State
try {
    Write-Host "Bundle test: $Zip"
    Write-Host "  scratch user folder $userHome, scratch native host key $scratchKey"
    # The zip alone: unpacked into an empty folder, nothing from the checkout.
    $unzip = Join-Path $tmp 'unzipped'
    Expand-Archive -LiteralPath $Zip -DestinationPath $unzip
    $folder = Get-ChildItem -LiteralPath $unzip -Directory | Select-Object -First 1
    $script = Join-Path $folder.FullName 'install.ps1'
    Check (Test-Path $script) 'the zip holds one folder with install.ps1'

    # What ships beside the program: the licences, each listed in SHA256SUMS.txt, and a build-info that
    # names no folder, user or machine (bundle-windows.sh copies release.sh's).
    $sumsText = Get-Content -LiteralPath (Join-Path $folder.FullName 'SHA256SUMS.txt') -Raw
    foreach ($f in 'LICENSE', 'NOTICE', 'THIRD-PARTY-LICENSES', 'build-info.txt') {
        $listed = $sumsText -match "(?m)^[0-9a-f]{64}  $([regex]::Escape($f))\r?$"
        Check ((Test-Path -LiteralPath (Join-Path $folder.FullName $f)) -and $listed) "$f ships, listed in SHA256SUMS.txt"
    }
    $info = @(Get-Content -LiteralPath (Join-Path $folder.FullName 'build-info.txt'))
    foreach ($k in 'version', 'sha', 'target', 'rustc', 'cargo_lock_sha256', 'extension_lock_sha256', 'build_only') {
        Check (@($info | Where-Object { $_ -match "^$k=." }).Count -eq 1) "build-info.txt records $k"
    }
    $odd = @($info | Where-Object { $_ -notmatch '^[A-Za-z][A-Za-z0-9_. -]*=' -or $_ -match '[\\/]' })
    Check ($odd.Count -eq 0) "build-info.txt is key=value lines with no path in them ($($odd -join ' | '))"
    $names = @($env:USERNAME, $env:COMPUTERNAME) | Where-Object { $_ -and $_.Length -ge 3 }
    $named = @($names | Where-Object { ($info -join "`n") -match "(?i)\b$([regex]::Escape($_))\b" })
    Check ($named.Count -eq 0) "build-info.txt names neither this user nor this machine"

    # A fake Chrome user-data dir: two profiles, the last-used one not "Default", so the test sees
    # install.ps1 pick Chrome's last-used profile rather than a fixed name.
    $userData = Join-Path $local 'Google\Chrome\User Data'
    # Guest Profile and System Profile: Chrome's own folders, with Preferences but not in Local State's
    # list, which install.ps1 must not offer.
    foreach ($p in 'Default', 'Profile 7', 'Guest Profile', 'System Profile') {
        New-Item -ItemType Directory -Force -Path (Join-Path $userData $p) | Out-Null
        Set-Content -LiteralPath (Join-Path $userData "$p\Preferences") -Value '{}' -Encoding Ascii
    }
    Set-Content -LiteralPath (Join-Path $userData 'Local State') -Encoding Ascii -Value `
        '{"profile":{"last_used":"Profile 7","info_cache":{"Default":{"name":"Personal"},"Profile 7":{"name":"Work"}}}}'
    # Codex present (an empty config), Claude Code's file absent: install.ps1 must create it.
    New-Item -ItemType Directory -Force -Path (Join-Path $userHome '.codex') | Out-Null
    Set-Content -LiteralPath (Join-Path $userHome '.codex\config.toml') -Value '' -Encoding Ascii
    $claude = Join-Path $userHome '.claude.json'
    $codex = Join-Path $userHome '.codex\config.toml'

    $env:USERPROFILE = $userHome
    $env:LOCALAPPDATA = $local
    $env:PATH = "$env:SystemRoot\System32;$env:SystemRoot;$env:SystemRoot\System32\WindowsPowerShell\v1.0"
    foreach ($v in 'PHANTAB_RUNTIME', 'CARGO_HOME', 'RUSTUP_HOME') { [Environment]::SetEnvironmentVariable($v, $null, 'Process') }
    $ps = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"

    & $ps -NoProfile -Command 'if (Get-Command cargo, rustc, node, gcc, npm -ErrorAction SilentlyContinue) { exit 1 }'
    Check ($LASTEXITCODE -eq 0) 'no cargo, rustc, node, gcc or npm on the install PATH'

    Write-Host '--- a changed file is refused'
    $bad = Join-Path $tmp 'tampered'
    Copy-Item -LiteralPath $folder.FullName -Destination $bad -Recurse
    Add-Content -LiteralPath (Join-Path $bad 'extension\manifest.json') -Value ' '
    $said = & $ps -NoProfile -ExecutionPolicy Bypass -File (Join-Path $bad 'install.ps1') -CheckOnly *>&1 | Out-String
    Check ($LASTEXITCODE -eq 1 -and $said -match 'does not match SHA256SUMS') 'install.ps1 refuses a bundle whose file changed'

    # From here on, Constrained Language Mode: what AppLocker or WDAC puts an unsigned script in. Not
    # $env:__PSLockdownPolicy: Windows 11's PowerShell 5.1 ignores it in a process environment. Instead
    # each run lowers its own session to CLM first, and a script file it then starts inherits that mode
    # when no system policy is enforced (the probe proves it). The trap makes an error that ends the
    # script exit 1, as -File would.
    function Invoke-Clm($file, [string]$arguments) {
        & $ps -NoProfile -ExecutionPolicy Bypass -Command "trap { exit 1 }; `$ExecutionContext.SessionState.LanguageMode = 'ConstrainedLanguage'; & '$file' $arguments; exit `$LASTEXITCODE"
    }
    $probe = Join-Path $tmp 'probe.ps1'
    Set-Content -LiteralPath $probe -Encoding Ascii -Value '$ExecutionContext.SessionState.LanguageMode; exit 0'
    $mode = Invoke-Clm $probe ''
    Check ("$mode" -eq 'ConstrainedLanguage') "install.ps1 runs in Constrained Language Mode ($mode)"

    Write-Host '--- install.ps1 -CheckOnly'
    Invoke-Clm $script '-CheckOnly'
    Check ($LASTEXITCODE -eq 0) 'install.ps1 -CheckOnly exits 0'
    Check (-not (Test-Path $runtime)) '-CheckOnly installs nothing'

    Write-Host '--- phantab.exe itself refused, the test program allowed'
    $denied = Join-Path $tmp 'denied'
    Copy-Item -LiteralPath $folder.FullName -Destination $denied -Recurse
    # Execute denied to this user on this copy's phantab.exe alone: Windows then refuses to start it with
    # "Access is denied", what an attack surface reduction rule gave in #121. Reading it (the hash check)
    # and deleting it still work.
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    & icacls (Join-Path $denied 'phantab.exe') /deny "*$($sid):(X)" | Out-Null
    Check ($LASTEXITCODE -eq 0) "icacls denies this user execute on the copy's phantab.exe"
    $said = Invoke-Clm (Join-Path $denied 'install.ps1') '-CheckOnly' *>&1 | Out-String
    Check ($LASTEXITCODE -eq 1 -and $said -match 'ok: unsigned-check.exe from %LOCALAPPDATA%' -and
        $said -match 'blocking phantab\.exe itself' -and $said -match '-SkipCheck\) will not help') `
        'a refused phantab.exe says Windows blocks phantab itself and that -SkipCheck will not help'
    Check ($said -notmatch 'run this again with -SkipCheck|usually AppLocker or WDAC') `
        'it neither suggests -SkipCheck nor guesses AppLocker or WDAC'
    Check (-not (Test-Path $runtime)) 'a refused phantab.exe installs nothing'

    if ($Setup) {
        # Exercise the same embedded payload and noninteractive launch as the wizard.
        $assembly = [Reflection.Assembly]::LoadFile((Resolve-Path -LiteralPath $Setup).Path)
        $bundle = $assembly.GetType('Bundle', $true)
        $choices = $bundle::Profiles()
        Check ($choices.Count -eq 2 -and $choices['Default'] -eq 'Personal  (Default)') 'setup offers named Chrome profiles only'
        # Chrome can also create a custom folder with --profile-directory. Keep the
        # original two-profile fixture for the manual installer tests below.
        $statePath = Join-Path $userData 'Local State'
        $original = Get-Content -LiteralPath $statePath -Raw
        $state = $original | ConvertFrom-Json
        $custom = "--Work Caf$([char]0xe9)"
        foreach ($p in 'Work', $custom, 'Unlisted') {
            New-Item -ItemType Directory -Path (Join-Path $userData $p) | Out-Null
            Set-Content -LiteralPath (Join-Path $userData "$p\Preferences") -Value '{}' -Encoding Ascii
        }
        New-Item -ItemType Directory -Path (Join-Path $userData 'No Preferences') | Out-Null
        # The cache can spell the same directory differently on a case-insensitive volume.
        $cached = if (Test-Path -LiteralPath (Join-Path $userData 'work')) { 'work' } else { 'Work' }
        foreach ($p in $cached, $custom, 'Guest Profile', 'System Profile', 'Missing', 'No Preferences', './Default', 'Default\') {
            $state.profile.info_cache | Add-Member -NotePropertyName $p -NotePropertyValue @{name='Office'}
        }
        [IO.File]::WriteAllText($statePath, ($state | ConvertTo-Json -Depth 6))
        $choices = $bundle::Profiles()
        Check ($choices.Count -eq 4 -and $choices['Work'] -eq 'Office  (Work)' -and $choices.ContainsKey($custom) -and
            $choices.ContainsKey('Default') -and $choices.ContainsKey('Profile 7')) 'setup lists only real, listed user profiles, including custom folders'
        $bundle::Install($custom, $false, $scratchKey)
        Check ($bundle::ExistingProfile() -ceq $custom -and $bundle::Profiles().ContainsKey($bundle::ExistingProfile())) 'setup recognizes the installed custom profile on reopening'
        # Exercise the real redirected pipe without starting a service. Doctor writes
        # UTF-8 even when the calling console uses a different code page.
        $doctorHome = Join-Path $tmp 'doctor'
        $doctorBin = Join-Path $doctorHome 'phantab\bin'
        New-Item -ItemType Directory -Path $doctorBin | Out-Null
        Add-Type -OutputAssembly (Join-Path $doctorBin 'phantab.exe') -OutputType ConsoleApplication -TypeDefinition @'
public class FakeDoctor {
    public static void Main() {
        byte[] json = System.Text.Encoding.UTF8.GetBytes(
            "{\"connected\":true,\"profileVerified\":true,\"profile\":\"--Work Caf\u00e9\"}");
        System.Console.OpenStandardOutput().Write(json, 0, json.Length);
    }
}
'@
        $encoding = [Console]::OutputEncoding
        try {
            $env:LOCALAPPDATA = $doctorHome
            [Console]::OutputEncoding = [Text.Encoding]::GetEncoding(437)
            Check (!$bundle::Connection($bundle::Doctor(), $custom, $true)) 'setup recognizes a UTF-8 profile from doctor'
        } finally {
            [Console]::OutputEncoding = $encoding
            $env:LOCALAPPDATA = $local
        }
        Invoke-Clm $script '-Uninstall -RemoveFiles'
        Set-Content -LiteralPath $statePath -Encoding Ascii -Value $original
        $refused = $false
        try { $bundle::Install('Guest Profile', $false, $scratchKey) } catch { $refused = $true }
        Check ($refused -and !(Test-Path $runtime)) 'setup refuses a missing profile before install'
        # Several profiles need the folder loaded by hand; one profile gets the Store's.
        $bundle::Install('Default', $true, $scratchKey)
        Check (!$bundle::Store()) 'several profiles: the unpacked bridge'
        Invoke-Clm $script '-Uninstall -RemoveFiles'
        $bundle::Install('Default', $false, $scratchKey)
        Check ($bundle::Store()) 'one profile: the Store bridge'
        $link = $bundle::StoreLink()
        Check ($link.Arguments -eq ('"--profile-directory=Default" ' + $bundle::StorePage) -and $link.FileName -like '*chrome*') 'the Store opens in the chosen profile'
        Check ($bundle::Connection('{"connected":false,"profile":"Default"}', 'Default', $true) -like '*Web Store*') 'a missing Store bridge says where to add it'
        Check ($bundle::Clients() -eq 'Claude Code and Codex') 'both agent entries point at this executable'
        $healthy = '{"connected":true,"profile":"Default","profileVerified":true}'
        Check (!$bundle::Connection($healthy, 'Default', $false)) 'verified bridge in the chosen profile'
        Check ($bundle::Connection($healthy, 'Profile 7', $false) -like '*another profile*') 'different profile is flagged'
        Check ($bundle::Connection('{"connected":false,"profile":"Default"}', 'Default', $false) -like '*enable*') 'missing bridge gives next action'
        Check ($bundle::Connection('{"connected":true,"profile":"Default"}', 'Default', $false) -like '*folder*') 'unverified is not ready'
        Check ($bundle::Connection('{"staleBridge":"old","profile":"Default"}', 'Default', $false) -like '*Reload*') 'stale bridge gives reload steps'
        Check ($bundle::ExistingProfile() -eq 'Default') 'setup installs the chosen profile over last used'
        Check ((Hash-Of $bin) -eq (Hash-Of (Join-Path $folder.FullName 'phantab.exe'))) 'setup embeds the release binary'
        Check (Test-Path (Join-Path $runtime 'extension\manifest.json')) 'setup installs the Chrome extension'
        $refused = $false
        try { $bundle::Install('Profile 7', $false, $scratchKey) } catch { $refused = $true }
        Check ($refused -and $bundle::ExistingProfile() -eq 'Default') 'setup preserves an existing binding'
        $info = $bundle::Activity('{"version":"0.6.11","agentPages":3,"lastError":"do not show"}')
        Check ($info -like '*0.6.11*3' -and $info -notlike '*do not show*') 'control center shows version and activity only'
        Check ($bundle::Permissions() -like '*parity*off') 'control center shows permission defaults'
        Check ($bundle::VaultStatus() -eq 'No password manager configured') 'a new installation has no provider'
        $provider = '{"providers":[{"source":"bitwarden","pin":"ok","lock":"unlocked"}]}'
        Check ($bundle::VaultState($provider) -eq 'Bitwarden is unlocked') 'only a verified and unlocked vault shows as ready'
        Check ($bundle::VaultState($provider.Replace('ok','changed')) -like '*changed*') 'a changed provider needs review'
        $bw = Join-Path $userHome 'Test Tool/bw.exe'
        New-Item -ItemType Directory -Path (Split-Path $bw) | Out-Null
        # A file to register, never launched or connected. No real password manager is used.
        Set-Content -LiteralPath $bw -Value 'fixture' -Encoding Ascii
        $bundle::AddBitwarden($bw, $scratchKey)
        $settings = Get-Content -LiteralPath (Join-Path $runtime 'config.json') -Raw | ConvertFrom-Json
        Check ($settings.signInProviders[0].bitwarden.bw -eq $bw) 'the provider path survives spaces and JSON quoting'
        $refused = $false
        try { $bundle::AddBitwarden($bw, $scratchKey) } catch { $refused = $true }
        Check $refused 'guided setup never replaces an existing provider'
        Invoke-Clm $script '-Uninstall -RemoveFiles'
        Check ($LASTEXITCODE -eq 0 -and !(Test-Path $runtime)) 'setup install can be removed'
    }

    Write-Host '--- install.ps1'
    $said = Invoke-Clm $script "-NativeHostKey '$scratchKey'" *>&1 | Out-String
    Write-Host $said
    Check ($LASTEXITCODE -eq 0) 'install.ps1 exits 0'
    Check ($said -match 'click Add to Chrome' -and $said -notmatch 'Load unpacked') 'a first install sends the user to the Chrome Web Store'
    Check ($said -notmatch 'Guest Profile|System Profile') "only Local State's profiles are offered"
    Check ((Hash-Of $bin) -eq (Hash-Of (Join-Path $folder.FullName 'phantab.exe'))) 'the installed binary is the bundled one'
    Check (Test-Path (Join-Path $runtime 'extension\manifest.json')) 'the extension is installed'
    Check (-not (Test-Path (Join-Path $local 'phantab-check'))) 'the unsigned-check copy is cleaned up'
    $hostValue = $null
    if (Test-Path "HKCU:\$scratchRoot\NativeMessagingHosts\dev.phantab.bridge") {
        $hostValue = (Get-Item "HKCU:\$scratchRoot\NativeMessagingHosts\dev.phantab.bridge").GetValue('')
    }
    Check ($hostValue -eq (Join-Path $runtime 'native-host.json')) "native host registered under the scratch key ($hostValue)"
    $manifest = Get-Content -LiteralPath (Join-Path $runtime 'native-host.json') -Raw | ConvertFrom-Json
    Check ($manifest.path -eq $bin) 'the native host manifest names the installed binary'
    $config = Get-Content -LiteralPath (Join-Path $runtime 'config.json') -Raw | ConvertFrom-Json
    Check ($config.profileDirectory -eq 'Profile 7') "bound to Chrome's last-used profile ($($config.profileDirectory))"
    Check ($config.userDataDir -eq $userData) 'bound to the Chrome user-data dir'
    $c = Get-Content -LiteralPath $claude -Raw
    Check ($c[0] -ne [char]0xFEFF) '.claude.json has no BOM'
    $entry = ($c | ConvertFrom-Json).mcpServers.'phantab'
    Check ($entry.command -eq $bin) "Claude Code entry phantab runs the installed binary"
    Check (($entry.args -join ' ') -eq 'mcp') "Claude Code entry args ($($entry.args -join ' '))"
    Check ((Get-Content -LiteralPath $codex -Raw) -match '\[mcp_servers\."phantab"\]') 'Codex entry added'
    $help = & $bin install --help
    Check ($LASTEXITCODE -eq 0 -and ($help -join "`n") -match 'Usage: phantab install') 'the installed binary runs on the bare PATH'

    # An update after the other profile was used last: it must stay bound where it was.
    Write-Host '--- install.ps1 again (an update over itself, another profile used last)'
    Set-Content -LiteralPath (Join-Path $userData 'Local State') -Encoding Ascii -Value `
        '{"profile":{"last_used":"Default","info_cache":{"Default":{"name":"Personal"},"Profile 7":{"name":"Work"}}}}'
    Invoke-Clm $script "-NativeHostKey '$scratchKey'"
    Check ($LASTEXITCODE -eq 0) 'a second install.ps1 exits 0'
    Check ((Get-Content -LiteralPath (Join-Path $runtime 'config.json') -Raw | ConvertFrom-Json).storeBridge) 'an update keeps the Store bridge'
    $said = Invoke-Clm $script "-NativeHostKey '$scratchKey' -BridgeSource Unpacked" *>&1 | Out-String
    Check ($said -match 'Load unpacked') '-BridgeSource, in any case, gives the folder steps'
    $config = Get-Content -LiteralPath (Join-Path $runtime 'config.json') -Raw | ConvertFrom-Json
    Check ($config.profileDirectory -eq 'Profile 7') "an update keeps the bound profile ($($config.profileDirectory))"
    Invoke-Clm $script "-NativeHostKey '$scratchKey' -ChromeProfile Default"
    $config = Get-Content -LiteralPath (Join-Path $runtime 'config.json') -Raw | ConvertFrom-Json
    Check ($LASTEXITCODE -eq 0 -and $config.profileDirectory -eq 'Default') "-ChromeProfile rebinds ($($config.profileDirectory))"

    # Uninstall first, then -RemoveFiles on its own run: the second run must see the finished uninstall
    # and only delete the folder (a second `phantab uninstall` would refuse).
    Write-Host '--- install.ps1 -Uninstall'
    Invoke-Clm $script '-Uninstall'
    Check ($LASTEXITCODE -eq 0) 'install.ps1 -Uninstall exits 0'
    Check (Test-Path $bin) '-Uninstall alone keeps the files'
    Write-Host '--- install.ps1 -Uninstall -RemoveFiles (after the uninstall finished)'
    Invoke-Clm $script '-Uninstall -RemoveFiles'
    Check ($LASTEXITCODE -eq 0) 'install.ps1 -Uninstall -RemoveFiles exits 0 after a finished uninstall'
    Check (-not (Test-Path $runtime)) 'the runtime folder is gone'
    $after = Get-Content -LiteralPath $claude -Raw | ConvertFrom-Json
    Check (-not ($after.mcpServers -and $after.mcpServers.'phantab')) 'Claude Code entry removed'
    Check (-not ((Get-Content -LiteralPath $codex -Raw) -match '\[mcp_servers\."phantab"\]')) 'Codex entry removed'
    $hostAfter = $null
    if (Test-Path "HKCU:\$scratchRoot\NativeMessagingHosts\dev.phantab.bridge") {
        $hostAfter = (Get-Item "HKCU:\$scratchRoot\NativeMessagingHosts\dev.phantab.bridge").GetValue('')
    }
    Check (-not $hostAfter) 'scratch native host registration removed'
} catch {
    Fail "the test itself failed: $($_.Exception.Message) at line $($_.InvocationInfo.ScriptLineNumber)"
} finally {
    foreach ($v in $saved.Keys) { [Environment]::SetEnvironmentVariable($v, $saved[$v], 'Process') }
    if (Test-Path "HKCU:\$scratchRoot") { Remove-Item -LiteralPath "HKCU:\$scratchRoot" -Recurse -Force }
    if (-not $Keep -and (Test-Path $tmp)) { Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue }
}
$afterLive = Live-State
Check ($afterLive -eq $before) "this machine's real phantab install, Claude and Codex configs are unchanged"
if ($afterLive -ne $before) { Write-Host "before:`n$before`nafter:`n$afterLive" }

if ($failures -eq 0) { Write-Host 'RESULT: PASSED'; exit 0 }
Write-Host "RESULT: FAILED ($failures)"; exit 1
