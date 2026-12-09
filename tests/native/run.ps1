# Publishes idbparser.dll, checks its exports against the header, builds smoke.c with MSVC and runs it.
# Usage: run.ps1 [database] [cycles] [til file]. Defaults come from IDBPARSER_SAMPLES; without a
# database it stops after the build. Needs Visual Studio or the Build Tools with the C++ workload.
param(
    [string]$Database = $(if ($env:IDBPARSER_SAMPLES) { "$env:IDBPARSER_SAMPLES\ctdata.o.i64" } else { "" }),
    [int]$Cycles = 1000,
    [string]$Til = $(if ($env:IDBPARSER_SAMPLES) { "$env:IDBPARSER_SAMPLES\3dpinball-ps2.elf.til" } else { "" })
)
$ErrorActionPreference = "Stop"
$root = Resolve-Path "$PSScriptRoot\..\.."
$out = if ($env:IDBPARSER_NATIVE_OUT) { $env:IDBPARSER_NATIVE_OUT } else { "$root\artifacts\native\win-x64" }
$dotnet = if ($env:DOTNET) { $env:DOTNET } else { "dotnet" }

& $dotnet publish "$root\src\IdbParser.Native" -c Release -r win-x64 -o $out -nologo -v quiet
if ($LASTEXITCODE -ne 0) { exit 1 }

$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
$vs = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
$vcvars = "$vs\VC\Auxiliary\Build\vcvars64.bat"

$exports = cmd /c "`"$vcvars`" >nul && dumpbin /nologo /exports `"$out\idbparser.dll`"" |
    Select-String -Pattern '^\s+\d+\s+[0-9A-F]+\s+[0-9A-F]+\s+(idb_\w+)' | ForEach-Object { $_.Matches[0].Groups[1].Value } | Sort-Object -CaseSensitive
$declared = Select-String -Path "$root\include\idbparser.h" -Pattern '\b(idb_[a-z0-9_]+)\(' -AllMatches |
    ForEach-Object { $_.Matches } | ForEach-Object { $_.Groups[1].Value } | Sort-Object -CaseSensitive -Unique
$diff = Compare-Object $declared $exports
if ($diff) {
    Write-Output "exports differ from include/idbparser.h:"
    $diff | Format-Table | Out-String | Write-Output
    exit 1
}

cmd /c "`"$vcvars`" >nul && cl /nologo /std:c11 /W4 /WX /O1 /I`"$root\include`" `"$root\tests\native\smoke.c`" /Fo`"$out\\`" /Fe`"$out\smoke.exe`" /link `"$out\idbparser.lib`" psapi.lib"
if ($LASTEXITCODE -ne 0) { exit 1 }
if (-not $Database -or -not (Test-Path $Database)) {
    Write-Output "no database (set IDBPARSER_SAMPLES or pass one); built only"
    exit 0
}
$arguments = @($Database, $out, $Cycles)
if ($Til -and (Test-Path $Til)) { $arguments += $Til }
& "$out\smoke.exe" @arguments
exit $LASTEXITCODE
