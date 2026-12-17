# Run in the same PowerShell process as cargo test. All files belong to this
# run. Never reuse a junction or write a sentinel through one.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$FixtureDirectory)

$ErrorActionPreference = 'Stop'
$state = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..\.agy-worker-state'))
$root = [IO.Path]::GetFullPath($FixtureDirectory)
if ($root -ne $FixtureDirectory -or [IO.Path]::GetDirectoryName($root) -ne $state -or
    [IO.Path]::GetFileName($root) -notmatch '^[a-zA-Z0-9][a-zA-Z0-9_-]*\.fixtures$') {
    throw 'Expected an absolute per-run .agy-worker-state/<job>.fixtures path'
}

$path = [IO.Path]::GetPathRoot($root)
foreach ($part in @('') + $root.Substring($path.Length).Split('\')) {
    if ($part) { $path = Join-Path $path $part }
    $item = Get-Item -LiteralPath $path -Force
    if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Expected an ordinary fixture directory and ancestors at $path"
    }
}

$target = Join-Path $root 'pf-reparse-target'
$junction = Join-Path $root 'pf-reparse-root'
if (Get-ChildItem -LiteralPath $root -Force | Where-Object Name -In 'pf-reparse-root','pf-reparse-target') {
    throw 'Reparse fixture already exists. Use a fresh run directory.'
}
New-Item -ItemType Directory -Path $target | Out-Null
$sentinel = '{"schema_version":1,"updated_at_utc":1700000000,"payload":[{"id":"pf-reparse-sentinel","owner":{"kind":"reservation"},"forward_type":"local","local_port":18080,"remote_target":"127.0.0.1:80","description":"Synthetic fixture sentinel"}]}'
[IO.File]::WriteAllText((Join-Path $target 'port_forwards.json'), $sentinel, [Text.UTF8Encoding]::new($false))
New-Item -ItemType Junction -Path $junction -Target $target | Out-Null
$link = Get-Item -LiteralPath $junction -Force
if ($link.LinkType -ne 'Junction' -or @($link.Target).Count -ne 1 -or @($link.Target)[0] -ne $target) {
    throw 'Failed to verify the port forwarding fixture junction'
}

$env:SHELLAXON_TEST_FIXTURES_DIR = $root
$env:SHELLAXON_PF_REPARSE_ROOT = $junction
$env:SHELLAXON_PF_REPARSE_TARGET = $target
