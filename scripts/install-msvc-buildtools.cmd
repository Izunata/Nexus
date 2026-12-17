@echo off
setlocal
echo ========================================================================
echo  NEXUS Build Prerequisite: Microsoft Visual Studio 2022 C++ Build Tools
echo ========================================================================
echo.
echo Script ini akan menginstall MSVC C++ Compiler + Windows SDK via WinGet.
echo Jika muncul jendela konfirmasi Administrator (UAC), klik YES.
echo.
winget install --id Microsoft.VisualStudio.2022.BuildTools --exact --accept-package-agreements --accept-source-agreements --override "--wait --passive --norestart --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"

echo.
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if exist "%VSWHERE%" (
    echo Memeriksa instalasi MSVC C++ Build Tools:
    "%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property displayName
) else (
    echo [PERINGATAN] vswhere.exe belum ditemukan. Jika instalasi dibatalkan, jalankan ulang script ini sebagai Administrator.
)
echo.
pause
