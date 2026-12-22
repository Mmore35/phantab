# Finds a button of Chrome by its accessible name and presses it, or lists what is there.
#   uia.ps1 -Mode press|find|list [-Name <regex>] [-Seconds 20]
param([string]$Mode = 'press', [string]$Name = '.', [int]$Seconds = 20)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes
$A = [System.Windows.Automation.AutomationElement]
$T = [System.Windows.Automation.TreeScope]
$button = New-Object System.Windows.Automation.PropertyCondition($A::ControlTypeProperty, [System.Windows.Automation.ControlType]::Button)
$end = (Get-Date).AddSeconds($Seconds)
do {
    $pids = @(Get-Process chrome -ErrorAction SilentlyContinue).Id
    $windows = $A::RootElement.FindAll($T::Children, [System.Windows.Automation.Condition]::TrueCondition) | Where-Object { $_.Current.ProcessId -in $pids }
    foreach ($w in $windows) {
        foreach ($b in $w.FindAll($T::Descendants, $button)) {
            $n = $b.Current.Name
            if ($Mode -eq 'list') { if ($n) { "$($w.Current.Name) | $n" }; continue }
            if ($n -notmatch $Name) { continue }
            "found $n"
            if ($Mode -eq 'find') { exit 0 }
            # Chrome ignores input on an install prompt for a moment after showing it.
            Start-Sleep 2
            $b.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke()
            'pressed'; exit 0
        }
    }
    if ($Mode -eq 'list') { exit 0 }
    Start-Sleep -Milliseconds 500
} while ((Get-Date) -lt $end)
"not found: $Name"; exit 1
