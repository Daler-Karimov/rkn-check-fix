@echo off
chcp 65001 >nul
title Network Diagnostics v3.1
cd /d "%~dp0"

echo Running Network Diagnostics...
python main.py
pause