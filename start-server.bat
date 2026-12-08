@echo off
title NetPulse Studio 2.0 - Hybrid C11 + C++17 Native Server
cd /d "%~dp0"
if not exist netpulse.exe (
    echo netpulse.exe belum ditemukan, memulai kompilasi...
    call build.bat
    if errorlevel 1 exit /b 1
)
echo Menjalankan NetPulse Studio 2.0 di http://localhost:8765 ...
netpulse.exe --serve --port 8765 --open
pause
