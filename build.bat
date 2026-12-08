@echo off
setlocal
set PATH=%USERPROFILE%\scoop\apps\mingw\current\bin;%PATH%
echo Mengompilasi NetPulse Hybrid C11 + C++17 Engine...
mingw32-make -j4
if errorlevel 1 (
    echo Kompilasi GAGAL!
    exit /b 1
)
echo Kompilasi BERHASIL: netpulse.exe
.\netpulse.exe --self-test
