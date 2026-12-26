# SPDX-License-Identifier: MIT
# Run the local Linux CLI from PowerShell 7, preserving arguments verbatim.
$ErrorActionPreference = 'Stop'
$binary = Join-Path $PSScriptRoot 'linux-amd64/rv'
if (-not (Test-Path -LiteralPath $binary -PathType Leaf)) {
    $binary = Join-Path (Split-Path -Parent $PSScriptRoot) 'rust/target/release/rv'
}
if (-not (Test-Path -LiteralPath $binary -PathType Leaf)) {
    throw 'Build rv-cli for Linux with cargo build --release --locked --offline -p rv-cli from rust/ first.'
}
if ($PWD.Provider.Name -ne 'FileSystem') {
    throw 'Run rv from a filesystem directory.'
}
$launcher = @'
set -eu
binary=$(wslpath -a -u "$1")
shift
if [ "$(id -u)" = 0 ]; then
    exec /usr/bin/setpriv --reuid=1000 --regid=1000 --clear-groups --no-new-privs "$binary" "$@"
fi
exec "$binary" "$@"
'@
$forward = @('GIT_AUTHOR_NAME', 'GIT_AUTHOR_EMAIL', 'GIT_COMMITTER_NAME', 'GIT_COMMITTER_EMAIL') |
    Where-Object { [Environment]::GetEnvironmentVariable($_) }
$saved = $env:WSLENV
try {
    $env:WSLENV = (@($saved) + $forward | Where-Object { $_ }) -join ':'
    wsl.exe --cd $PWD.ProviderPath --exec /bin/sh -c ($launcher.Replace("`r", '')) rv $binary @args
    $result = $LASTEXITCODE
}
finally {
    $env:WSLENV = $saved
}
exit $result
