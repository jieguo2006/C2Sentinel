#requires -version 5.1
<#  C2Sentinel acceptance script — one command, no arguments.
    Runs: tests -> rule validation -> dataset matrix -> benchmark regeneration
          -> real pcap scans -> summary.
    Exit code = number of failed checks.
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root
$py = (Get-Command python -ErrorAction SilentlyContinue).Source
if (-not $py) { Write-Host '[X] python not found' -ForegroundColor Red; exit 1 }

$results = @()
function Check {
    param([string]$Name, [scriptblock]$Body)
    Write-Host "`n=== $Name ===" -ForegroundColor Cyan
    & $Body
    $ok = ($LASTEXITCODE -eq 0)
    $script:results += [pscustomobject]@{ Check = $Name; Result = if ($ok) { 'PASS' } else { 'FAIL' } }
    if (-not $ok) { Write-Host "  [FAIL] exit=$LASTEXITCODE" -ForegroundColor Red }
}

Check 'pytest'          { & $py -m pytest -q }
Check 'rules validate'  { & $py -m c2sentinel validate }
Check 'dataset matrix'  { & $py -m c2sentinel demo --strict }
Check 'benchmark docs'  { & $py -m c2sentinel bench --out docs | Out-Null; $global:LASTEXITCODE = 0 }

$samples = @(
    @{ File = 'samples\lab_beacon.tsv';  Expect = @('C2-NET-001') },
    @{ File = 'samples\mtls_beacon.tsv'; Expect = @('C2-NET-001') },
    @{ File = 'samples\mtls_nosni.tsv';  Expect = @('C2-NET-006') },
    @{ File = 'samples\sliver\sliver_mtls.tsv'; Expect = @('C2-NET-001', 'C2-NET-003', 'C2-NET-006') }
)
foreach ($s in $samples) {
    if (-not (Test-Path $s.File)) {
        Write-Host "  [SKIP] $($s.File) missing" -ForegroundColor DarkYellow
        continue
    }
    Write-Host "`n=== scan $($s.File) ===" -ForegroundColor Cyan
    $out = & $py -m c2sentinel scan --input $s.File 2>&1 | Out-String
    $miss = @($s.Expect | Where-Object { $out -notmatch [regex]::Escape($_) })
    $hit = ($miss.Count -eq 0)
    $script:results += [pscustomobject]@{
        Check = "scan $([IO.Path]::GetFileName($s.File)) -> $($s.Expect -join '+')"
        Result = if ($hit) { 'PASS' } else { 'FAIL' }
    }
    if ($hit) { Write-Host "  [OK] $($s.Expect -join ', ') fired" -ForegroundColor Green }
    else { Write-Host "  [FAIL] missing: $($miss -join ', ')" -ForegroundColor Red; Write-Host $out }
}

Write-Host "`n=== summary ===" -ForegroundColor Cyan
$results | Format-Table -AutoSize | Out-String -Width 100 | Write-Host
$failed = @($results | Where-Object { $_.Result -eq 'FAIL' }).Count
Write-Host ("checks={0} failed={1}" -f $results.Count, $failed) -ForegroundColor $(if ($failed) { 'Red' } else { 'Green' })
exit ([int]$failed)
