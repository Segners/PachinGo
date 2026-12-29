@echo off
title Build PachinGo Desktop
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\build-desktop.ps1"
if errorlevel 1 (
    echo.
    pause
)
