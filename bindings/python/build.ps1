# Publishes idbparser.dll for win-x64 into the package and builds a py3-none-win_amd64 wheel into dist\.
# Needs the .NET SDK, Visual Studio or the Build Tools (C++ workload) and pip with setuptools and wheel.
$ErrorActionPreference = "Stop"
$here = $PSScriptRoot
$root = Resolve-Path "$here\..\.."
$dotnet = if ($env:DOTNET) { $env:DOTNET } else { "dotnet" }
$python = if ($env:PYTHON) { $env:PYTHON } else { "python" }
$native = "$root\artifacts\native\win-x64"

& $dotnet publish "$root\src\IdbParser.Native" -c Release -r win-x64 -o $native -nologo -v quiet
if ($LASTEXITCODE -ne 0) { exit 1 }
Copy-Item "$native\idbparser.dll" "$here\src\idbparser\"
Copy-Item "$root\include\idbparser.h" "$here\src\idbparser\"
foreach ($folder in "$here\build", "$here\dist") {
    if (Test-Path $folder) { Remove-Item -Recurse -Force $folder }
}
& $python -m pip wheel --no-deps --no-build-isolation -w "$here\dist" $here
exit $LASTEXITCODE
