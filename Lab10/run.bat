@echo off
setlocal
cd /d "%~dp0"
chcp 65001 >nul
set "PYTHONUTF8=1"
set "PYTHONDONTWRITEBYTECODE=1"
echo === LAB 10 - SECURE GROUP MULTICAST VA ABAC ===

set "PY=python"
python -c "import sys; sys.exit(sys.version_info < (3, 10))" >nul 2>&1
if not errorlevel 1 goto ready
set "PY=py -3"
py -3 -c "import sys; sys.exit(sys.version_info < (3, 10))" >nul 2>&1
if not errorlevel 1 goto ready
echo Can cai Python 3.10 tro len va them Python vao PATH.
pause
exit /b 1

:ready
%PY% -c "from cryptography.hazmat.primitives.ciphers.aead import AESGCM" >nul 2>&1
if not errorlevel 1 goto run
echo Dang cai thu vien tu requirements.txt...
%PY% -m pip install -r "code\requirements.txt"
if errorlevel 1 (
    echo Cai dat that bai. Kiem tra pip va ket noi mang.
    pause
    exit /b 1
)

:run
%PY% -u "code\main.py"
set "RESULT=%errorlevel%"
echo.
if not "%RESULT%"=="0" echo Lab 10 gap loi. Xem thong bao o tren.
pause
exit /b %RESULT%
