@echo off
REM One-time setup on Windows. Run from this folder:  setup-windows.bat
cd /d "%~dp0backend"
python -m venv .venv || goto :err
call .venv\Scripts\activate.bat
python -m pip install --upgrade pip
python -m pip install -r requirements.txt || goto :err
python -m spacy download en_core_web_sm || goto :err
python -m spacy download en_core_web_lg || goto :err
if not exist .env copy .env.example .env
cd /d "%~dp0frontend"
call npm install || goto :err
echo.
echo Setup done. Now run start-backend.bat, then start-frontend.bat in a second window.
goto :eof
:err
echo.
echo Setup failed - copy the error above and send it.
exit /b 1
