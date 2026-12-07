@echo off
rem Cree la cle de signature de l'organisation (UNE SEULE FOIS). keytool demande le mot de passe lui-meme :
rem il n'apparait ni dans cette commande ni dans l'historique.
rem Usage : creer-cle-organisation.bat "Nom de l'organisation" 5
setlocal
set "ORG=%~1"
if "%ORG%"=="" set "ORG=Mon organisation"
set "YEARS=%~2"
if "%YEARS%"=="" set "YEARS=5"
set /a DAYS=%YEARS%*365
if not exist dev-data mkdir dev-data
if exist dev-data\org.p12 (
  echo dev-data\org.p12 existe deja : rien n'a ete modifie.
  exit /b 1
)
keytool -genkeypair -alias org -keyalg EC -groupname secp384r1 -sigalg SHA384withECDSA ^
  -validity %DAYS% -keystore dev-data\org.p12 -storetype PKCS12 ^
  -dname "CN=%ORG%" -ext KeyUsage=digitalSignature -ext bc=ca:false
if errorlevel 1 exit /b 1
keytool -exportcert -rfc -alias org -keystore dev-data\org.p12 -file dev-data\organisation.pem
echo.
echo Cle creee : dev-data\org.p12  (PRIVEE, a sauvegarder hors ligne, ne jamais partager)
echo Certificat public : dev-data\organisation.pem
endlocal
