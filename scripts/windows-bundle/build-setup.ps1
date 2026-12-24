# Use Roslyn for deterministic builds, targeting the Framework already on Windows.
param([Parameter(Mandatory)][string]$Zip)
$ErrorActionPreference = 'Stop'
$zipPath = (Resolve-Path -LiteralPath $Zip).Path
$output = Join-Path (Split-Path $zipPath) 'Phantab-Setup.exe'
$sdk = dotnet --version
$compiler = Join-Path (Split-Path (Get-Command dotnet.exe).Source) "sdk\$sdk\Roslyn\bincore\csc.dll"
$framework = "$env:SystemRoot\Microsoft.NET\Framework64\v4.0.30319"
$refs = 'mscorlib','System','System.Core','System.Drawing','System.Windows.Forms','System.Web.Extensions',
    'System.IO.Compression','System.IO.Compression.FileSystem' | ForEach-Object { "/reference:$framework\$_.dll" }
$logo = (Resolve-Path "$PSScriptRoot\..\..\extension\icons\icon-128.png").Path
# A one-entry ICO can carry the original PNG as-is.
$icon = [IO.Path]::GetTempFileName()
try {
    $png = [IO.File]::ReadAllBytes($logo)
    [byte[]]$header = 0,0,1,0,1,0,128,128,0,0,1,0,32,0
    [IO.File]::WriteAllBytes($icon, ($header + [BitConverter]::GetBytes($png.Length) + @(22,0,0,0) + $png))
    & dotnet $compiler /nologo /noconfig /nostdlib /target:winexe /platform:x64 /deterministic /optimize+ `
        /warnaserror+ @refs "/win32icon:$icon" "/resource:$zipPath,bundle" "/resource:$logo,logo" `
        "/out:$output" "$PSScriptRoot\Setup.cs" "$PSScriptRoot\Desktop.cs"
    if ($LASTEXITCODE) { throw 'Could not build Phantab Setup' }
} finally {
    Remove-Item -LiteralPath $icon
}
