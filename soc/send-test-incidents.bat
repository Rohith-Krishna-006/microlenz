@echo off
REM Examples:  send-test-incidents.bat            (all 5 examples)
REM            send-test-incidents.bat 02_impossible_travel.json
REM            send-test-incidents.bat --random 10
cd /d "%~dp0backend"
call .venv\Scripts\activate.bat
python scripts\send_test_incident.py %*
