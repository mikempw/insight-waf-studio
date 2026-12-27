@echo off
cd /d "%~dp0"
if exist node.exe (
  ".\node.exe" studio.mjs
) else (
  node.exe studio.mjs
)
if errorlevel 1 pause
