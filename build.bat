
@echo off
echo =================================
echo Building Local Signing Service
echo =================================

if not exist build mkdir build
if not exist dist mkdir dist

javac -encoding UTF-8 -source 1.8 -target 1.8 -cp "lib/*" -d build src\com\signing\*.java

if errorlevel 1 (
    echo Compilation FAILED
    pause
    exit /b 1
)

jar cfe dist\LocalSigningService.jar com.signing.Main -C build .

if errorlevel 1 (
    echo JAR creation FAILED
    pause
    exit /b 1
)

echo.
echo BUILD SUCCESSFUL
echo JAR: dist\LocalSigningService.jar
pause
