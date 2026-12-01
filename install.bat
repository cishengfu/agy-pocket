@echo off
setlocal EnableDelayedExpansion
chcp 65001 >nul

echo ================================================
echo   正在安装 随身哈基米 · AGY Pocket (agy-pocket)
echo ================================================
echo.

set "SCRIPT_DIR=%~dp0"
set "NO_PAUSE=0"
set "PASS_ARGS="
:parse_args
if "%~1"=="" goto after_args
if /i "%~1"=="--no-pause" (
  set "NO_PAUSE=1"
  shift
  goto parse_args
)
set "PASS_ARGS=!PASS_ARGS! %1"
shift
goto parse_args
:after_args

set "RUNTIME="
if defined APPDATA (
  if exist "%APPDATA%\Antigravity\bin\agy-node.cmd" (
    set "RUNTIME=%APPDATA%\Antigravity\bin\agy-node.cmd"
  )
)
if not defined RUNTIME (
  for /f "delims=" %%I in ('where agy-node 2^>nul') do (
    if not defined RUNTIME set "RUNTIME=%%I"
  )
)
if not defined RUNTIME (
  for /f "delims=" %%I in ('where node 2^>nul') do (
    if not defined RUNTIME set "RUNTIME=%%I"
  )
)

if not defined RUNTIME (
  echo [错误] 未检测到 Antigravity 内置 agy-node 或系统 Node.js 运行时。
  echo 请先安装 Google Antigravity 或 Node.js (^>=20^) 后重试。
  if "!NO_PAUSE!"=="0" pause
  exit /b 1
)

echo 使用运行时: !RUNTIME!
call "!RUNTIME!" "!SCRIPT_DIR!scripts\install.mjs" !PASS_ARGS!
set "EXIT_CODE=!ERRORLEVEL!"
echo.
if not "!EXIT_CODE!"=="0" (
  echo [失败] 安装未完成，请检查上方错误信息。
  if "!NO_PAUSE!"=="0" pause
  exit /b !EXIT_CODE!
)

echo [完成] 安装成功！可在 Antigravity 的 Plugins / Customizations 中启用或新开会话体验。
if "!NO_PAUSE!"=="0" pause
exit /b 0
