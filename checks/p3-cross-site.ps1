# Phase 3 exit test (checklist C5 / CORS): only our own site, with a real Turnstile token, can use the form API.
# Run from the repo root: .\checks\p3-cross-site.ps1   (reads the domain from the git-ignored shell.local.json)
$ErrorActionPreference = 'Stop'
$cfg  = Get-Content (Join-Path $PSScriptRoot '..\shell.local.json') -Raw | ConvertFrom-Json   # domain stays out of the repo
$api  = "https://api.$($cfg.domain)/forms/sample"
$good = $cfg.allowedOrigins[0]                                   # our own site
$evil = 'https://evil.example'                                   # any other site
$withFake = New-TemporaryFile; Set-Content $withFake '{"name":"Exit test","email":"exit-test@example.com","message":"cross-site check","turnstileToken":"not-a-real-token-123"}' -NoNewline
$noToken  = New-TemporaryFile; Set-Content $noToken  '{"name":"Exit test","email":"exit-test@example.com","message":"no token check"}' -NoNewline
$fails = 0
function Probe([string]$label, [string]$expect, [bool]$mustHaveNoCors, [string[]]$curlArgs) {
  $h = (& curl.exe -s -o NUL -D - @curlArgs) -join "`n"                       # response headers only
  $code = if ($h -match 'HTTP/\S+ (\d{3})') { $Matches[1] } else { '???' }
  $cors = $h -match '(?im)^access-control-allow-origin:'                       # the browser's "allowed" header
  $ok = ($code -eq $expect) -and (-not $mustHaveNoCors -or -not $cors)
  if (-not $ok) { $script:fails++ }
  '{0,-4} {1,-52} got {2} (expected {3}){4}' -f ($(if ($ok) {'PASS'} else {'FAIL'})), $label, $code, $expect, $(if ($cors) {', has CORS approval'} else {', no CORS approval'})
}
Probe 'POST from another site'                 '403' $true  @('-X','POST',$api,'-H',"origin: $evil",'-H','content-type: application/json','--data-binary',"@$($withFake.FullName)")
Probe 'POST with no Origin (script, not a page)' '403' $true  @('-X','POST',$api,'-H','content-type: application/json','--data-binary',"@$($withFake.FullName)")
Probe 'CORS preflight from another site'       '403' $true  @('-X','OPTIONS',$api,'-H',"origin: $evil",'-H','access-control-request-method: POST')
Probe 'POST from our site, no Turnstile token' '403' $false @('-X','POST',$api,'-H',"origin: $good",'-H','content-type: application/json','--data-binary',"@$($noToken.FullName)")
Probe 'POST from our site, fake Turnstile token' '403' $false @('-X','POST',$api,'-H',"origin: $good",'-H','content-type: application/json','--data-binary',"@$($withFake.FullName)")
Remove-Item $withFake, $noToken
if ($fails -eq 0) { 'RESULT: PASS - other sites, scripts and requests without a real Turnstile token are all refused' } else { "RESULT: FAIL ($fails)" }
