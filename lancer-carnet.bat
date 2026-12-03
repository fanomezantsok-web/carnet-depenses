@echo off
setlocal

rem ============================================================
rem  Lanceur du Carnet de depenses (serveur Flask local)
rem
rem  Ce fichier doit etre place A LA RACINE du projet :
rem
rem    App_Web_Local\
rem      lancer-carnet.bat   <- ce fichier
rem      venv\
rem      serveur\  (app.py, carnet.db)
rem      index.html, css\, js\, lib\
rem ============================================================

rem --- Reglages a adapter si besoin ---
set "PORT=5000"
set "RACINE=%~dp0"
set "DOSSIER_SERVEUR=%RACINE%serveur"
set "FICHIER_SERVEUR=app.py"
set "FICHIER_BASE=carnet.db"
set "PYTHON_VENV=%RACINE%venv\Scripts\python.exe"
set "ADRESSE=http://localhost:%PORT%"

title Carnet de depenses - serveur local

rem --- 1. Le fichier du serveur existe-t-il ? ---
if not exist "%DOSSIER_SERVEUR%\%FICHIER_SERVEUR%" goto :erreur_serveur

rem --- 2. Choisir Python : celui du venv de preference ---
set "PYTHON="
if exist "%PYTHON_VENV%" set "PYTHON=%PYTHON_VENV%"
if not defined PYTHON where python >nul 2>nul && set "PYTHON=python"
if not defined PYTHON goto :erreur_python

"%PYTHON%" --version >nul 2>nul
if errorlevel 1 goto :erreur_python_ne_marche_pas

"%PYTHON%" -c "import flask" >nul 2>nul
if errorlevel 1 goto :erreur_flask

rem --- 3. Le serveur est-il deja lance ? ---
rem Detection independante de la langue de Windows
rem (netstat ecrit ECOUTE en francais et non LISTENING)
powershell -NoProfile -Command "if (Get-NetTCPConnection -LocalPort %PORT% -State Listen -ErrorAction SilentlyContinue) { exit 0 } else { exit 1 }" >nul 2>nul
if errorlevel 1 goto :demarrage
echo Le serveur est deja lance sur le port %PORT%.
echo Ouverture de l'application dans le navigateur...
start "" "%ADRESSE%"
timeout /t 3 >nul
exit /b 0

:demarrage
rem Se placer dans le dossier du serveur (la ou se trouve carnet.db)
cd /d "%DOSSIER_SERVEUR%"

rem --- 4. Sauvegarde du jour de la base (serveur arrete : copie sure) ---
if not exist "%FICHIER_BASE%" goto :apres_sauvegarde
if not exist "sauvegardes" mkdir "sauvegardes"
set "DATE_JOUR="
for /f %%D in ('powershell -NoProfile -Command "Get-Date -Format yyyy-MM-dd"') do set "DATE_JOUR=%%D"
if not defined DATE_JOUR set "DATE_JOUR=sans-date"
copy /Y "%FICHIER_BASE%" "sauvegardes\carnet_%DATE_JOUR%.db" >nul
echo Sauvegarde du jour : serveur\sauvegardes\carnet_%DATE_JOUR%.db
:apres_sauvegarde

rem --- 5. Ouvrir le navigateur dans 2 secondes (le temps que le serveur demarre) ---
start "" /min cmd /c "ping -n 3 127.0.0.1 >nul & start %ADRESSE%"

rem --- 6. Lancer le serveur : la fenetre doit rester ouverte ---
echo.
echo ============================================================
echo   Carnet de depenses - serveur local
echo   Adresse : %ADRESSE%
echo   Pour ARRETER le serveur : fermez cette fenetre ou Ctrl+C
echo ============================================================
echo.

"%PYTHON%" "%FICHIER_SERVEUR%"

echo.
echo Le serveur s'est arrete.
pause
exit /b 0


rem ============================================================
rem  Messages d'erreur
rem ============================================================

:erreur_serveur
echo [ERREUR] Fichier du serveur introuvable :
echo %DOSSIER_SERVEUR%\%FICHIER_SERVEUR%
echo Ce fichier .bat doit etre a la racine du projet, a cote du dossier serveur.
pause
exit /b 1

:erreur_python
echo [ERREUR] Python est introuvable.
echo Le venv attendu est : %PYTHON_VENV%
pause
exit /b 1

:erreur_python_ne_marche_pas
echo [ERREUR] Python ne fonctionne pas : %PYTHON%
pause
exit /b 1

:erreur_flask
echo [ERREUR] Flask n'est pas installe pour ce Python.
echo Activez le venv puis tapez : pip install flask
pause
exit /b 1