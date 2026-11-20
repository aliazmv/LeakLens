@echo off
rem LeakLens via Docker - behaves like a locally installed `leaklens` command (Windows).
rem Owner: Fizuli Gasimov (Reporting & CI/CD Engineer)
rem Put this folder on PATH (or copy the file into one), then from inside a repository run:
rem   leaklens scan .            reports go to .\reports
rem Works in PowerShell and cmd; no execution-policy change needed.
setlocal
if "%LEAKLENS_IMAGE%"=="" set "LEAKLENS_IMAGE=aliazmv/leaklens:latest"
rem Mount under the folder's own name so reports are named after the repository.
for %%I in ("%cd%") do set "NAME=%%~nxI"
docker run --rm -t -v "%cd%:/src/%NAME%" -w "/src/%NAME%" %LEAKLENS_IMAGE% %*
exit /b %ERRORLEVEL%
