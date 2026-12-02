@echo off
cd /d "%~dp0"
python monitor.pyw --eight-hours
if errorlevel 1 pause
