@echo off
rem Lance le site en mode developpement sur http://localhost:8080
rem Les secrets sont lus dans des variables d'environnement (ils ne sont pas ecrits dans les fichiers du projet).
setlocal
if not exist dev-data\org.p12 (
  echo Cle de l'organisation introuvable. Lancez d'abord scripts\creer-cle-organisation.bat
  exit /b 1
)
if "%DOCSIGN_KEYSTORE_PASSWORD%"=="" set /p DOCSIGN_KEYSTORE_PASSWORD=Mot de passe de la cle de l'organisation :
if "%DOCSIGN_BOOTSTRAP_ADMIN_PASSWORD%"=="" set /p DOCSIGN_BOOTSTRAP_ADMIN_PASSWORD=Mot de passe temporaire du premier administrateur (12 car. min.) :
set "DOCSIGN_KEYSTORE_PATH=%CD%\dev-data\org.p12"
call mvnw.cmd spring-boot:run
endlocal
