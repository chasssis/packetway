@echo off
title PacketWay server
cd /d "%~dp0"
venv\Scripts\python.exe backend\server.py
pause
