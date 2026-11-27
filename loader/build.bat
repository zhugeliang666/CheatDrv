@echo off
setlocal

set "CONFIG=Release"
if /i "%~1"=="debug" set "CONFIG=Debug"
if /i "%~1"=="singlemode" set "CONFIG=SingleMode"
if /i "%~1"=="single" set "CONFIG=SingleMode"
if /i "%~1"=="clean" goto do_clean

set "MSBUILD=C:\Program Files\Microsoft Visual Studio\2022\Professional\MSBuild\Current\Bin\amd64\MSBuild.exe"
if not exist "%MSBUILD%" (
    set "MSBUILD=C:\Program Files\Microsoft Visual Studio\2022\Professional\MSBuild\Current\Bin\MSBuild.exe"
)

echo [*] MSBuild: "%MSBUILD%"
echo [*] Config: %CONFIG% ^| x64
echo.

"%MSBUILD%" "%~dp0loader.sln" /p:Configuration=%CONFIG% /p:Platform=x64 /v:m /nologo
if errorlevel 1 (
    echo [x] Build failed!
    exit /b 1
)

if /i "%CONFIG%"=="SingleMode" (
    echo [v] Build succeeded: "%~dp0..\bin\SingleMode\loader.exe"
) else (
    echo [v] Build succeeded: "%~dp0..\bin\loader.exe"
)
exit /b 0

:do_clean
echo [*] Cleaning outputs...
if exist "%~dp0..\bin\SingleMode\loader.exe" del /f /q "%~dp0..\bin\SingleMode\loader.exe"
if exist "%~dp0..\bin\loader.exe" del /f /q "%~dp0..\bin\loader.exe"
if exist "%~dp0build" rd /s /q "%~dp0build"
if exist "%~dp0.vs" rd /s /q "%~dp0.vs"
echo [v] Clean complete.
exit /b 0
