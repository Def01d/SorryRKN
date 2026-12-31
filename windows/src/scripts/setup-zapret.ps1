# Hydrate pinned Flowseal 2.0.0 / zapret2 v1.0.9 runtime (winws2.exe, Lua scripts, payloads, and lists).
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$zapret = Join-Path $root 'runtime/zapret'
$cache = Join-Path $root 'dist/zapret-cache'
New-Item -ItemType Directory -Force $zapret,$cache | Out-Null

$commit = '88eb5d4a216c6d68ca3acd23a331038b52d3b889'
$expectedHash = '3FA249869D741789FB510879E2ACA163CB07A668317324D19C9659C2A7D51682'
$archive = Join-Path $cache "zapret-discord-youtube-$commit.zip"

if (-not (Test-Path -LiteralPath $archive) -or (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -ne $expectedHash) {
    Invoke-WebRequest -Uri "https://codeload.github.com/Flowseal/zapret-discord-youtube/zip/$commit" -OutFile $archive -MaximumRetryCount 2 -RetryIntervalSec 3
}
if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -ne $expectedHash) {
    throw 'Zapret2 upstream archive checksum mismatch'
}

$extractDir = Join-Path $cache 'extracted'
if (Test-Path -LiteralPath $extractDir) { Remove-Item -LiteralPath $extractDir -Recurse -Force }
Expand-Archive -LiteralPath $archive -DestinationPath $extractDir -Force
$upstream = Join-Path $extractDir "zapret-discord-youtube-$commit"

foreach ($dirName in @('bin', 'lua', 'lists')) {
    $dest = Join-Path $zapret $dirName
    New-Item -ItemType Directory -Force $dest | Out-Null
    Copy-Item -Path (Join-Path $upstream "$dirName/*") -Destination $dest -Recurse -Force
}

$legacyWinws = Join-Path $zapret 'bin/winws.exe'
if (Test-Path -LiteralPath $legacyWinws) {
    Remove-Item -LiteralPath $legacyWinws -Force
}

$listsDir = Join-Path $zapret 'lists'
$instagramFile = Join-Path $listsDir 'instagram.txt'
if (-not (Test-Path -LiteralPath $instagramFile)) {
    [IO.File]::WriteAllText($instagramFile, "instagram.com`ncdninstagram.com`nig.me`nfbcdn.net`nfacebook.com`nfacebook.net`n")
}
[IO.File]::WriteAllText((Join-Path $listsDir 'list-general-user.txt'), "domain.example.abc`n")
[IO.File]::WriteAllText((Join-Path $listsDir 'list-exclude-user.txt'), "dns.comss.one`n")
[IO.File]::WriteAllText((Join-Path $listsDir 'ipset-exclude-user.txt'), "195.133.25.16`n")

$prevGOOS = $env:GOOS; $prevGOARCH = $env:GOARCH
try {
    Remove-Item Env:GOOS -ErrorAction SilentlyContinue
    Remove-Item Env:GOARCH -ErrorAction SilentlyContinue
    go -C $root run ./cmd/catalog $upstream $zapret
    if ($LASTEXITCODE -ne 0) { throw 'Zapret2 catalog generation failed' }
} finally {
    if ($prevGOOS) { $env:GOOS = $prevGOOS }
    if ($prevGOARCH) { $env:GOARCH = $prevGOARCH }
}
