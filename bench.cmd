@echo off
rem Benchmark harness on Windows: the same commands and options as bench.sh.
rem
rem   bench.cmd run   --mode kerberos --pairs 8 --repeats 5
rem   bench.cmd sweep --modes none,psk,kerberos,kerberos-wrap --pairs 1,2,4,8,16 --repeats 5
rem   bench.cmd plot  results\<batch>          (needs matplotlib)
rem
rem --pairs N is the scale: N Alice-Bob pairs at once = 2N participants, one container each.
rem See docs/BENCHMARK.md. Needs Docker Desktop (Linux containers) and Python 3.12+.
setlocal
cd /d "%~dp0"
set "PYTHONPATH=src"
set "PYTHONUTF8=1"

set "PY=py -3"
%PY% -c "import sys; sys.exit(sys.version_info < (3, 12))" >nul 2>&1
if not errorlevel 1 goto run
set "PY=python"
%PY% -c "import sys; sys.exit(sys.version_info < (3, 12))" >nul 2>&1
if not errorlevel 1 goto run
echo Python 3.12 or newer not found. Get it from https://www.python.org/downloads/ 1>&2
exit /b 1

:run
if "%~1"=="" goto help
%PY% -m qkdsim.bench %*
exit /b %errorlevel%

:help
%PY% -m qkdsim.bench --help
exit /b %errorlevel%
