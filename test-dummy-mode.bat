@echo off
setlocal
echo Starting Local Signing Service in DUMMY mode (no USB token required)...
java -Dsigning.mode=dummy -Dsigning.allowedOrigin=http://localhost:8080 -cp "dist\LocalSigningService.jar;lib\*" com.signing.Main
pause
