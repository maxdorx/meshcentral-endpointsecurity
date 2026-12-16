# Parses every agent PowerShell script with the running PowerShell (CI runs it
# under Windows PowerShell 5.1, the version the agent uses) and fails on any
# syntax error.
$ErrorActionPreference = 'Stop'
$dir = Join-Path (Split-Path -Parent $PSScriptRoot) 'agent\ps'
$failed = 0
foreach ($file in Get-ChildItem -LiteralPath $dir -Filter '*.ps1') {
    $tokens = $null; $errors = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$tokens, [ref]$errors)
    if ($errors.Count -gt 0) {
        $failed += $errors.Count
        foreach ($e in $errors) { Write-Output ("{0}:{1}: {2}" -f $file.Name, $e.Extent.StartLineNumber, $e.Message) }
    } else { Write-Output ("{0}: OK" -f $file.Name) }
}
Write-Output ("PowerShell " + $PSVersionTable.PSVersion)
if ($failed -gt 0) { exit 1 }
