param([string]$Chrome = "$env:ProgramFiles\Google\Chrome\Application\chrome.exe")
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path 'dist/store').Path
function Export-StoreImage($source, $name, $width, $height) {
    $uri = [uri]::new((Resolve-Path -LiteralPath $source).Path)
    $profile = Join-Path $root ("render-" + [guid]::NewGuid().ToString('N'))
    $target = Join-Path $root "$name.png"
    New-Item -ItemType Directory -Path $profile | Out-Null
    try {
        $arguments = @('--headless', '--no-first-run', '--disable-background-networking', '--hide-scrollbars',
            '--force-device-scale-factor=1', "--window-size=$width,$height", "--user-data-dir=`"$profile`"",
            "--screenshot=`"$target`"", $uri.AbsoluteUri)
        $process = Start-Process -FilePath $Chrome -WindowStyle Hidden -ArgumentList $arguments -Wait -PassThru
        if ($process.ExitCode -or !(Test-Path -LiteralPath $target)) { throw "Could not render $name" }
        $bytes = [IO.File]::ReadAllBytes($target)
        if (($bytes[16]*16777216+$bytes[17]*65536+$bytes[18]*256+$bytes[19]) -ne $width -or
            ($bytes[20]*16777216+$bytes[21]*65536+$bytes[22]*256+$bytes[23]) -ne $height) { throw "Unexpected size for $name" }
    } finally {
        if ((Split-Path -Parent (Resolve-Path -LiteralPath $profile).Path) -eq $root) {
            Remove-Item -LiteralPath $profile -Force -Recurse
        }
    }
}
Export-StoreImage dist/store/tile.html tile 440 280
Export-StoreImage dist/site/guide.html screenshot 1280 800
