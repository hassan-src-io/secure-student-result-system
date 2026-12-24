@echo off
rem Opens the Server, Phone and Client windows. The first run also installs what is needed.
cd /d "%~dp0"
if exist ".venv\Lib\site-packages\cryptography" if exist ".venv\Lib\site-packages\bcrypt" goto run
echo Installing, this happens only once...
python -m venv .venv || goto failed
.venv\Scripts\python -m pip install -r requirements.txt || goto failed
:run
start "" ".venv\Scripts\pythonw.exe" gui.py
exit /b
:failed
echo.
echo The installation failed. Check that Python 3.12 or newer is installed and you are online.
pause
