param([Parameter(Mandatory)][string]$Output,[Parameter(Mandatory)][string]$NodeLicense)
$ErrorActionPreference = 'Stop'
$destination = [IO.Path]::GetFullPath($Output)
$license = (Resolve-Path -LiteralPath $NodeLicense).Path
if ((Test-Path -LiteralPath $destination) -or !$destination.EndsWith('.zip')) { throw 'Choose a new ZIP file.' }
Push-Location (Join-Path $PSScriptRoot '..')
try {
  $node = (Get-Command node.exe -CommandType Application | Select-Object -First 1).Source
  if ((Get-FileHash $node).Hash -ne '9A4EB5F1C29C6A2E93852EAD46B999E284A6A5CA8BAB4D4E241D587D025A52DE' -or
      (Get-FileHash $license).Hash -ne '148EACF7863EF4329224A29398623077200A27194AA075569FAF4A0A85566CA5') {
    throw 'Use the pinned Windows x64 Node 24.18.0 executable and corresponding upstream LICENSE.'
  }
  & $node --input-type=module -e "import {planQualification} from './lib/plan-qualification.mjs';if(!planQualification())process.exit(1)"
  if ($LASTEXITCODE) { throw 'Check controller evidence and the native Windows verifier.' }
  & $node --input-type=module -e "import {verifyBinary} from './delivery/binary.mjs';import {verifyPostgres} from './delivery/postgres.mjs';verifyBinary();verifyPostgres()"
  if ($LASTEXITCODE) { throw 'Prepare Temporal Server and PostgreSQL first.' }
  & $node --test test/scope106.test.mjs test/qa106-receipts.test.mjs
  if ($LASTEXITCODE) { throw 'Studio 1.06 evidence check failed.' }
  $files = & $node scripts/operator-files.mjs
  if ($LASTEXITCODE -or $files.Count -lt 20) { throw 'Manifest unavailable.' }
  $temp = Join-Path $env:TEMP ('studio-package-' + [guid]::NewGuid().ToString('N'))
  $folder = Join-Path $temp 'Insight Studio'
  New-Item -ItemType Directory -Path $folder | Out-Null
  foreach ($file in $files) {
    if ($file -notmatch '^[A-Za-z0-9_ /.+-]+$' -or $file.Contains('..') -or [IO.Path]::IsPathRooted($file)) { throw 'Invalid file.' }
    $src = Get-Item -LiteralPath $file
    if ($src.PSIsContainer -or ($src.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw "Unsafe entry $file" }
    $path = Join-Path $folder $file
    [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($path))
    Copy-Item -LiteralPath $src.FullName -Destination $path
  }
  Copy-Item -LiteralPath $node -Destination $folder
  Copy-Item -LiteralPath $license -Destination (Join-Path $folder 'NODE-LICENSE.txt')
  Push-Location $folder
  try {
    & npm.cmd ci --omit=dev --ignore-scripts --no-audit --no-fund
    if ($LASTEXITCODE) { throw 'Locked dependency installation failed.' }
    & npm.cmd ci --prefix delivery --omit=dev --ignore-scripts --no-audit --no-fund
    if ($LASTEXITCODE) { throw 'Locked Temporal dependency installation failed.' }
    & .\node.exe --input-type=module -e "import {planQualification} from './lib/plan-qualification.mjs';if(!planQualification())process.exit(1);await import('./scripts/studio-plans.mjs')"
    if ($LASTEXITCODE) { throw 'Packaged operator failed verification.' }
  } finally { Pop-Location }
  & tar.exe -a -cf $destination -C $temp 'Insight Studio'
  if ($LASTEXITCODE) { throw 'Unable to create ZIP.' }
  (Get-FileHash -LiteralPath $destination).Hash
} finally { Pop-Location }
