param()
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path "$PSScriptRoot/../..").Path
. "$root/scripts/env.ps1"
$info = [Diagnostics.ProcessStartInfo]::new()
$info.FileName = (Get-Command cargo.exe).Source
$info.Arguments = 'test --locked --test analytics_rate -- --ignored --nocapture'
$info.WorkingDirectory = $PSScriptRoot
$info.UseShellExecute = $false
$info.CreateNoWindow = $true
$info.WindowStyle = [Diagnostics.ProcessWindowStyle]::Hidden
$info.RedirectStandardOutput = $true
$info.RedirectStandardError = $true
$cargoProcess = [Diagnostics.Process]::Start($info)
$out = $cargoProcess.StandardOutput.ReadToEndAsync()
$err = $cargoProcess.StandardError.ReadToEndAsync()
$first = $null
$last = $null
$peak = 0
while (-not $cargoProcess.HasExited) {
    $test = Get-Process -Name 'analytics_rate-*' -ErrorAction SilentlyContinue |
        Where-Object { $_.Path -and $_.Path.StartsWith($PSScriptRoot, [StringComparison]::OrdinalIgnoreCase) } |
        Select-Object -First 1
    if ($test) {
        $snapshot = [PSCustomObject]@{ Time = [DateTime]::UtcNow; Seconds = $test.CPU }
        if (-not $first) { $first = $snapshot }
        $last = $snapshot
        $peak = [Math]::Max([long]$peak, [long]$test.PeakWorkingSet64)
    }
    Start-Sleep -Milliseconds 50
}
$cargoProcess.WaitForExit()
Write-Output $err.Result
Write-Output $out.Result
if ($cargoProcess.ExitCode -ne 0) { throw 'Benchmark failed' }
if ($last -and $last.Time -gt $first.Time) {
    $elapsed=($last.Time-$first.Time).TotalSeconds
    $cpu=$last.Seconds-$first.Seconds
    [PSCustomObject]@{
        SampledWallSeconds=$elapsed
        ProcessCPUSeconds=$cpu
        LogicalProcessors=[Environment]::ProcessorCount
        CPUSharePercent=100*$cpu/$elapsed/[Environment]::ProcessorCount
        PeakWorkingSetMiB=$peak/1MB
    }
}
