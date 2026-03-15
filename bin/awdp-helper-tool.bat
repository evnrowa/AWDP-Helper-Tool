@echo off
setlocal enabledelayedexpansion

rem Resolve <tool_root> from this script location
set "SCRIPT_DIR=%~dp0"
for %%I in ("%SCRIPT_DIR%..") do set "TOOL_ROOT=%%~fI"

set "JAVA_BIN=java"
if defined JAVA_HOME (
  if exist "%JAVA_HOME%\bin\java.exe" set "JAVA_BIN=%JAVA_HOME%\bin\java.exe"
)
call :require_java_21

set "GHIDRA_HOME_ENV=%GHIDRA_HOME%"
set "GHIDRA_HOME="

rem 1) Prefer explicit GHIDRA_HOME (env)
if not "%GHIDRA_HOME_ENV%"=="" (
  if exist "%GHIDRA_HOME_ENV%\Ghidra\application.properties" (
    set "GHIDRA_HOME=%GHIDRA_HOME_ENV%"
    goto :ghidra_found
  )
)

rem 2) Dev layout: <tool_root>\ghidra
if exist "%TOOL_ROOT%\ghidra\Ghidra\application.properties" (
  set "GHIDRA_HOME=%TOOL_ROOT%\ghidra"
  goto :ghidra_found
)

rem 3) Downloaded layout: <tool_root>\ghidra\ghidra_*
for /d %%D in ("%TOOL_ROOT%\ghidra\ghidra_*") do (
  if exist "%%~fD\Ghidra\application.properties" (
    set "GHIDRA_HOME=%%~fD"
    goto :ghidra_found
  )
)

rem 4) Auto download
call :download_ghidra

rem 5) Re-scan after download
for /d %%D in ("%TOOL_ROOT%\ghidra\ghidra_*") do (
  if exist "%%~fD\Ghidra\application.properties" (
    set "GHIDRA_HOME=%%~fD"
    goto :ghidra_found
  )
)
if exist "%TOOL_ROOT%\ghidra\Ghidra\application.properties" (
  set "GHIDRA_HOME=%TOOL_ROOT%\ghidra"
  goto :ghidra_found
)

:ghidra_found
if "%GHIDRA_HOME%"=="" (
  echo ERROR: Ghidra not found; set GHIDRA_HOME or ensure it exists under %TOOL_ROOT%\ghidra 1>&2
  exit /b 2
)

if "%AWDP_MAX_HEAP%"=="" set "AWDP_MAX_HEAP=2G"
set "JVM_OPTS=-Xmx%AWDP_MAX_HEAP% -Dghidra.home=%GHIDRA_HOME%"
set "JVM_OPTS=%JVM_OPTS% --add-opens=java.base/java.lang=ALL-UNNAMED"
set "JVM_OPTS=%JVM_OPTS% --add-opens=java.base/java.lang.reflect=ALL-UNNAMED"
set "JVM_OPTS=%JVM_OPTS% --add-opens=java.base/java.io=ALL-UNNAMED"
set "JVM_OPTS=%JVM_OPTS% --add-opens=java.base/java.nio=ALL-UNNAMED"
set "JVM_OPTS=%JVM_OPTS% --add-opens=java.base/java.util=ALL-UNNAMED"
set "JVM_OPTS=%JVM_OPTS% --add-opens=java.desktop/java.awt=ALL-UNNAMED"
set "JVM_OPTS=%JVM_OPTS% --add-opens=java.desktop/javax.swing=ALL-UNNAMED"
if not "%AWDP_JAVA_OPTS%"=="" set "JVM_OPTS=%JVM_OPTS% %AWDP_JAVA_OPTS%"

"%JAVA_BIN%" %JVM_OPTS% -jar "%TOOL_ROOT%\lib\awdp-helper-tool-all.jar" %*

endlocal

exit /b 0

:require_java_21
set "JAVA_VERSION_LINE="
for /f "usebackq delims=" %%V in (`"%JAVA_BIN%" -XshowSettings:properties -version 2^>^&1 ^| findstr /b /c:"    java.version = "`) do (
  set "JAVA_VERSION_LINE=%%V"
)
if not defined JAVA_VERSION_LINE (
  echo ERROR: Failed to detect Java version from %JAVA_BIN%. Please use JDK 21 or newer. 1>&2
  exit /b 2
)

set "JAVA_VERSION_RAW="
for /f "tokens=2 delims== " %%V in ("%JAVA_VERSION_LINE%") do (
  set "JAVA_VERSION_RAW=%%V"
)
if not defined JAVA_VERSION_RAW (
  echo ERROR: Failed to parse Java version from %JAVA_BIN%. Please use JDK 21 or newer. 1>&2
  exit /b 2
)

set "JAVA_MAJOR="
for /f "tokens=1,2 delims=." %%A in ("%JAVA_VERSION_RAW%") do (
  if "%%A"=="1" (
    set "JAVA_MAJOR=%%B"
  ) else (
    set "JAVA_MAJOR=%%A"
  )
)
if not defined JAVA_MAJOR (
  echo ERROR: Failed to parse Java major version from %JAVA_VERSION_RAW%. 1>&2
  exit /b 2
)

set /a JAVA_MAJOR_NUM=%JAVA_MAJOR% >nul 2>&1
if errorlevel 1 (
  echo ERROR: Failed to parse Java major version from %JAVA_VERSION_RAW%. 1>&2
  exit /b 2
)

if %JAVA_MAJOR_NUM% LSS 21 (
  echo ERROR: Java 21 or newer is required, but found Java %JAVA_MAJOR_NUM% at %JAVA_BIN%. 1>&2
  echo Please set JAVA_HOME to a JDK 21+ installation or put a compatible java on your PATH. 1>&2
  exit /b 2
)

exit /b 0

:download_ghidra
set "REQ_VER=latest"
if exist "%TOOL_ROOT%\ghidra-version.txt" (
  for /f "usebackq delims=" %%V in ("%TOOL_ROOT%\ghidra-version.txt") do (
    if not "%%V"=="" set "REQ_VER=%%V"
    goto :have_ver
  )
)
:have_ver

if not exist "%TOOL_ROOT%\ghidra" mkdir "%TOOL_ROOT%\ghidra"

echo Ghidra not found; downloading (%REQ_VER%)... 1>&2

powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$ErrorActionPreference='Stop';" ^
  "$version='%REQ_VER%';" ^
  "$dest='%TOOL_ROOT%\\ghidra';" ^
  "function Pick-AssetUrl($release){ " ^
  "  foreach($a in $release.assets){ $n=$a.name.ToLower(); if($n.EndsWith('.zip') -and $n.Contains('ghidra_') -and $n.Contains('public')){ return $a.browser_download_url } }" ^
  "  foreach($a in $release.assets){ $n=$a.name.ToLower(); if($n.EndsWith('.zip') -and $n.Contains('ghidra_')){ return $a.browser_download_url } }" ^
  "  return $null" ^
  "}" ^
  "$headers=@{ 'User-Agent'='AWDP-Helper-Tool' };" ^
  "if($version -eq '' -or $version.ToLower() -eq 'latest'){" ^
  "  $rel=Invoke-RestMethod -Headers $headers -Uri 'https://api.github.com/repos/NationalSecurityAgency/ghidra/releases/latest';" ^
  "  $url=Pick-AssetUrl $rel;" ^
  "} else {" ^
  "  $rels=Invoke-RestMethod -Headers $headers -Uri 'https://api.github.com/repos/NationalSecurityAgency/ghidra/releases?per_page=100';" ^
  "  $url=$null;" ^
  "  foreach($r in $rels){" ^
  "    foreach($a in $r.assets){ $n=$a.name.ToLower(); if($n.StartsWith(('ghidra_'+$version.ToLower())) -and $n.EndsWith('.zip')){ $url=$a.browser_download_url; break } }" ^
  "    if($url){ break }" ^
  "    if($r.name -and $r.name.ToLower().Contains($version.ToLower())){ $url=Pick-AssetUrl $r; if($url){ break } }" ^
  "  }" ^
  "}" ^
  "if(-not $url){ throw ('No ghidra zip asset found for version=' + $version) }" ^
  "$tmp=New-Item -ItemType Directory -Force -Path ([System.IO.Path]::Combine([System.IO.Path]::GetTempPath(), [System.Guid]::NewGuid().ToString()));" ^
  "$zip=[System.IO.Path]::Combine($tmp.FullName,'ghidra.zip');" ^
  "Invoke-WebRequest -Uri $url -OutFile $zip;" ^
  "$extract=[System.IO.Path]::Combine($tmp.FullName,'extract'); New-Item -ItemType Directory -Force -Path $extract | Out-Null;" ^
  "Expand-Archive -Path $zip -DestinationPath $extract -Force;" ^
  "$dir=Get-ChildItem -Path $extract -Directory -Filter 'ghidra_*' | Select-Object -First 1;" ^
  "if(-not $dir){ throw 'Failed to locate extracted Ghidra directory' }" ^
  "$target=[System.IO.Path]::Combine($dest, $dir.Name);" ^
  "if(Test-Path $target){ Write-Host ('Ghidra already present at ' + $target) | Out-Null } else { Move-Item -Path $dir.FullName -Destination $target }"

exit /b 0
