# Phase 3 exit test C5: a burst of 100 form posts from one IP is refused, and nothing is saved.
# Run from the repo root: .\checks\p3-c5-burst.ps1   (reads the domain from the git-ignored shell.local.json)
# Run it at least 60 seconds after p3-cross-site.ps1, so the Worker's own limit starts fresh.
$ErrorActionPreference = 'Stop'
$cfg  = Get-Content (Join-Path $PSScriptRoot '..\shell.local.json') -Raw | ConvertFrom-Json
$api  = "https://api.$($cfg.domain)/forms/sample"
$good = $cfg.allowedOrigins[0]
$body = New-TemporaryFile; Set-Content $body '{"name":"Burst test","email":"burst-test@example.com","message":"C5 burst","turnstileToken":"not-a-real-token-123"}' -NoNewline
$tally = @{}
for ($i = 1; $i -le 100; $i++) {
  # %header{x-request-id} is only set by our Worker, so an empty value means Cloudflare's edge answered.
  $r = & curl.exe -s -o NUL -w '%{http_code} %header{x-request-id}' -X POST $api -H "origin: $good" -H 'content-type: application/json' --data-binary "@$($body.FullName)"
  $p = $r -split ' ', 2
  $who = if ($p.Count -gt 1 -and $p[1].Trim()) { 'Worker' } else { 'edge' }
  $k = "$($p[0]) from $who"; $tally[$k] = 1 + [int]$tally[$k]
}
Remove-Item $body
$tally.GetEnumerator() | Sort-Object Name | Format-Table @{n='Answer';e={$_.Name}}, @{n='Count';e={$_.Value}} -AutoSize
$saved   = ($tally.Keys | Where-Object { $_ -like '201*' } | ForEach-Object { $tally[$_] } | Measure-Object -Sum).Sum
$limited = ($tally.Keys | Where-Object { $_ -like '429*' } | ForEach-Object { $tally[$_] } | Measure-Object -Sum).Sum
$edge    = ($tally.Keys | Where-Object { $_ -like '429 from edge' } | ForEach-Object { $tally[$_] } | Measure-Object -Sum).Sum
"saved (201): $([int]$saved)   rate-limited (429): $([int]$limited)   stopped at the edge: $([int]$edge)"
if ([int]$saved -eq 0 -and [int]$limited -ge 90 -and [int]$edge -ge 1) { 'RESULT: PASS - the burst was stopped (edge first, Worker behind it) and nothing was saved' } else { 'RESULT: FAIL' }
