# Finds a button of Chrome by its accessible name and presses it, or lists what is there.
#   uia.ps1 -Mode press|click|find|list [-Name <regex>] [-Seconds 20]
#   uia.ps1 -Mode folder|shot -Name <path>    answers an open folder picker; saves the screen
#   uia.ps1 -Mode address -Name <address>     goes there in the front Chrome window's address bar
# click posts the mouse messages: a toolbar extension button has no InvokePattern.
param([string]$Mode = 'press', [string]$Name = '.', [int]$Seconds = 20)
$ErrorActionPreference = 'Stop'
if ($env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'Only for a GitHub-hosted runner: this presses buttons in the Chrome it finds.' }
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, System.Windows.Forms, System.Drawing
if ($Mode -eq 'shot') {
    $r = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
    $image = [System.Drawing.Bitmap]::new($r.Width, $r.Height)
    [System.Drawing.Graphics]::FromImage($image).CopyFromScreen(0, 0, 0, 0, $image.Size)
    $image.Save($Name); exit 0
}
if ($Mode -in 'folder', 'address') {
    # The picker opens with the folder field focused, and a new Chrome window comes to the front.
    Start-Sleep 3
    if ($Mode -eq 'address') { [System.Windows.Forms.SendKeys]::SendWait('^l'); Start-Sleep 1 }
    else {
        # A picker that opens in the wanted folder goes there again at every Enter and never chooses it.
        foreach ($keys in 'C:\', '{ENTER}', '^a') { [System.Windows.Forms.SendKeys]::SendWait($keys); Start-Sleep 2 }
    }
    [System.Windows.Forms.SendKeys]::SendWait($Name); Start-Sleep 1
    if ($Mode -eq 'address') { [System.Windows.Forms.SendKeys]::SendWait('{ENTER}'); Start-Sleep 3; exit 0 }
    # An Enter may only close the suggestions or open the folder; the last one chooses it.
    Add-Type 'using System; using System.Runtime.InteropServices; public static class Picker { [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern IntPtr FindWindow(string c, string t); }'
    foreach ($i in 1..5) {
        if ([Picker]::FindWindow('#32770', 'Select the extension directory.') -eq [IntPtr]::Zero) {
            if ($i -eq 1) { 'no folder picker'; exit 1 }
            "chosen after $($i - 1) Enter"; exit 0
        }
        [System.Windows.Forms.SendKeys]::SendWait('{ENTER}'); Start-Sleep 3
    }
    'the folder picker did not close'; exit 1
}
Add-Type @'
using System; using System.Runtime.InteropServices;
public static class Native {
    [StructLayout(LayoutKind.Sequential)] public struct Point { public int X, Y; }
    [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
    [DllImport("user32.dll")] public static extern bool ScreenToClient(IntPtr h, ref Point p);
    [DllImport("user32.dll")] public static extern bool PostMessage(IntPtr h, uint m, IntPtr w, IntPtr l);
}
'@
$null = [Native]::SetProcessDPIAware()
$A = [System.Windows.Automation.AutomationElement]
$T = [System.Windows.Automation.TreeScope]
# A toolbar extension button has no pattern; the "Remove extension" row of a details page is no button.
$button = New-Object System.Windows.Automation.OrCondition(
    (New-Object System.Windows.Automation.PropertyCondition($A::ControlTypeProperty, [System.Windows.Automation.ControlType]::Button)),
    (New-Object System.Windows.Automation.PropertyCondition($A::IsInvokePatternAvailableProperty, $true)))
$end = (Get-Date).AddSeconds($Seconds)
do {
    $pids = @(Get-Process chrome -ErrorAction SilentlyContinue).Id
    $windows = $A::RootElement.FindAll($T::Children, [System.Windows.Automation.Condition]::TrueCondition) | Where-Object { $_.Current.ProcessId -in $pids }
    foreach ($w in $windows) {
        foreach ($b in $w.FindAll($T::Descendants, $button)) {
            $n = $b.Current.Name
            if ($Mode -eq 'list') { if ($n) { "$($w.Current.Name) | $($b.Current.ControlType.ProgrammaticName) | $n" }; continue }
            if ($n -notmatch $Name) { continue }
            "found $n"
            if ($Mode -eq 'find') { exit 0 }
            # Chrome ignores input on an install prompt for a moment after showing it.
            Start-Sleep 2
            $pattern = $null
            if ($Mode -eq 'press') {
                foreach ($p in [System.Windows.Automation.InvokePattern]::Pattern, [System.Windows.Automation.TogglePattern]::Pattern) {
                    if (-not $b.TryGetCurrentPattern($p, [ref]$pattern)) { continue }
                    if ($pattern -is [System.Windows.Automation.TogglePattern]) { $pattern.Toggle() } else { $pattern.Invoke() }
                    'pressed'; exit 0
                }
            }
            $r = $b.Current.BoundingRectangle; $h = [IntPtr]$w.Current.NativeWindowHandle
            $at = New-Object Native+Point; $at.X = [int]($r.X + $r.Width / 2); $at.Y = [int]($r.Y + $r.Height / 2)
            $null = [Native]::ScreenToClient($h, [ref]$at)
            $l = [IntPtr](($at.Y -shl 16) -bor ($at.X -band 0xffff))
            foreach ($m in @(0x200, 0), @(0x201, 1), @(0x202, 0)) {
                $null = [Native]::PostMessage($h, $m[0], [IntPtr]$m[1], $l); Start-Sleep -Milliseconds 100
            }
            "clicked $($at.X),$($at.Y)"; exit 0
        }
    }
    if ($Mode -eq 'list') { exit 0 }
    Start-Sleep -Milliseconds 500
} while ((Get-Date) -lt $end)
"not found: $Name"; exit 1
