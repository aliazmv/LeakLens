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
rem DefectDojo and alert settings are passed through when set (use host.docker.internal for
rem a DefectDojo on this machine). Unset variables are not passed.
docker run --rm -t -e DD_URL -e DD_API_KEY -e DD_PRODUCT_TYPE -e DD_ENGAGEMENT -e TELEGRAM_BOT_TOKEN -e TELEGRAM_CHAT_ID -e TELEGRAM_API_URL -e SLACK_WEBHOOK_URL -e DISCORD_WEBHOOK_URL -e LEAKLENS_WEBHOOK_URL -v "%cd%:/src/%NAME%" -w "/src/%NAME%" %LEAKLENS_IMAGE% %*
exit /b %ERRORLEVEL%
