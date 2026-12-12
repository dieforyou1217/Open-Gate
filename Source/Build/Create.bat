@echo off
setlocal EnableExtensions EnableDelayedExpansion

set "ScriptDir=%~dp0"
set "ProjectFile=%ScriptDir%Template\Open-Gate.csproj"
set "OutputRoot=%ScriptDir%..\..\Testing"

echo [Open-Gate] Build started.
echo.

where dotnet >nul 2>nul

if errorlevel 1 (
    echo [ERROR] .NET SDK was not found on PATH.
    echo         Install .NET 10 SDK from: https://dotnet.microsoft.com/download
    goto Fail
)

for /f "delims=" %%V in ('dotnet --version 2^>nul') do set "DotnetVersion=%%V"

if "%DotnetVersion%"=="" (
    echo [ERROR] Unable to read dotnet SDK version.
    goto Fail
)

echo [INFO] .NET SDK version: %DotnetVersion%

dotnet --list-sdks >nul 2>nul

if errorlevel 1 (
    echo [ERROR] Unable to query installed .NET SDKs.
    goto Fail
)

if not exist "%ProjectFile%" (
    echo [ERROR] Project file not found:
    echo         %ProjectFile%
    goto Fail
)

echo [INFO] Project: %ProjectFile%

if exist "%OutputRoot%\Cache" (
    echo.
    echo [INFO] Removing cache...
    rmdir /s /q "%OutputRoot%\Cache"
    if exist "%OutputRoot%\Cache" (
        echo [ERROR] Failed to remove cache: %OutputRoot%\Cache
        echo         Close any running Open-Gate processes and try again.
        goto Fail
    )
)

if exist "%OutputRoot%\Debug" (
    echo [INFO] Removing Debug output...
    rmdir /s /q "%OutputRoot%\Debug"
    if exist "%OutputRoot%\Debug" (
        echo [ERROR] Failed to remove Debug output: %OutputRoot%\Debug
        echo         Close any running Open-Gate processes and try again.
        goto Fail
    )
)

if exist "%OutputRoot%\Release" (
    echo [INFO] Removing Release output...
    rmdir /s /q "%OutputRoot%\Release"
    if exist "%OutputRoot%\Release" (
        echo [ERROR] Failed to remove Release output: %OutputRoot%\Release
        echo         Close any running Open-Gate processes and try again.
        goto Fail
    )
)

if exist "%OutputRoot%\ServerBuild" (
    echo [INFO] Removing old server build output...
    rmdir /s /q "%OutputRoot%\ServerBuild"
)

if exist "%OutputRoot%\ServerPublish" (
    echo [INFO] Removing old server publish output...
    rmdir /s /q "%OutputRoot%\ServerPublish"
)

echo.
echo [INFO] Restoring packages...
dotnet restore "%ProjectFile%"
if errorlevel 1 (
    echo [ERROR] Restore failed.
    echo         Check internet connection, NuGet sources, and SDK installation.
    goto Fail
)

echo.
echo [INFO] Building Debug (x64)...
dotnet publish "%ProjectFile%" -c Debug --no-restore
if errorlevel 1 (
    echo [ERROR] Debug build failed.
    goto Fail
)

echo.
echo [INFO] Building Release (x64)...
dotnet publish "%ProjectFile%" -c Release --no-restore
if errorlevel 1 (
    echo [ERROR] Release build failed.
    goto Fail
)

if not exist "%OutputRoot%\Debug\Open-Gate.exe" (
    echo [ERROR] Expected Debug output missing: %OutputRoot%\Debug\Open-Gate.exe
    goto Fail
)

if not exist "%OutputRoot%\Release\Open-Gate.exe" (
    echo [ERROR] Expected Release output missing: %OutputRoot%\Release\Open-Gate.exe
    goto Fail
)

echo.
echo [OK] Build completed successfully.
echo.
echo [OK] Debug:   %OutputRoot%\Debug\Open-Gate.exe
echo [OK] Release: %OutputRoot%\Release\Open-Gate.exe
echo.

pause
exit /b 0

:Fail
echo.
echo [FAILED] Build did not complete.
echo.

pause
exit /b 1
