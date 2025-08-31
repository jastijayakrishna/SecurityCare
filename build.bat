@echo off
REM AI Security Gateway - Build Script for Windows
REM Production-ready Chrome extension build

setlocal enabledelayedexpansion

echo 🛡️  AI Security Gateway - Build Script
echo ======================================

REM Configuration
set BUILD_DIR=dist
set PACKAGE_NAME=ai-security-gateway

REM Get version from manifest.json
for /f "tokens=2 delims=:, " %%a in ('findstr "version" manifest.json') do (
    set VERSION=%%a
    set VERSION=!VERSION:"=!
)

echo 📦 Building version: !VERSION!

REM Clean previous build
echo 🧹 Cleaning previous build...
if exist %BUILD_DIR% rmdir /s /q %BUILD_DIR%
if exist *.zip del *.zip

REM Create build directory
mkdir %BUILD_DIR%

REM Copy core files
echo 📋 Copying core files...
copy manifest.json %BUILD_DIR%\ >nul
copy detector.js %BUILD_DIR%\ >nul
copy content.js %BUILD_DIR%\ >nul
copy injected.js %BUILD_DIR%\ >nul
copy background.js %BUILD_DIR%\ >nul
copy popup.html %BUILD_DIR%\ >nul
copy popup.js %BUILD_DIR%\ >nul
copy performance.js %BUILD_DIR%\ >nul

REM Copy icons
echo 🎨 Copying icons...
xcopy icons %BUILD_DIR%\icons\ /e /i /q >nul

REM Create README
echo 📖 Creating README...
(
echo # AI Security Gateway
echo.
echo A production-ready Chrome extension that detects and prevents sensitive data leakage to AI services.
echo.
echo ## Installation
echo.
echo 1. Open Chrome and navigate to `chrome://extensions/`
echo 2. Enable "Developer mode" in the top right
echo 3. Click "Load unpacked" and select the dist folder
echo 4. The extension will appear in your extensions list
echo.
echo ## Features
echo.
echo - Zero False Negatives for critical data types
echo - Real-time protection across all AI platforms
echo - Performance optimized ^(^<50ms detection^)
echo - Comprehensive edge case handling
echo.
echo Version: !VERSION!
) > %BUILD_DIR%\README.md

REM Create package.json
echo 📦 Creating package metadata...
(
echo {
echo   "name": "ai-security-gateway",
echo   "version": "!VERSION!",
echo   "description": "Prevents sensitive data leakage to AI services",
echo   "author": "AI Security Gateway Team"
echo }
) > %BUILD_DIR%\package.json

REM Validate files
echo ✅ Validating files...
set required_files=manifest.json detector.js content.js background.js popup.html popup.js
for %%f in (%required_files%) do (
    if exist "%BUILD_DIR%\%%f" (
        echo ✅ Found: %%f
    ) else (
        echo ❌ Missing required file: %%f
        exit /b 1
    )
)

REM Create ZIP package using PowerShell
echo 📦 Creating ZIP package...
powershell -Command "Compress-Archive -Path '%BUILD_DIR%\*' -DestinationPath '%PACKAGE_NAME%-!VERSION!.zip' -Force"

if exist "%PACKAGE_NAME%-!VERSION!.zip" (
    echo ✅ ZIP package created successfully
) else (
    echo ❌ Failed to create ZIP package
    exit /b 1
)

REM Final report
echo.
echo 🎉 Build Complete!
echo ==================
echo 📁 Build directory: %BUILD_DIR%
echo 📦 Package: %PACKAGE_NAME%-!VERSION!.zip
echo.
echo 📋 Next Steps:
echo 1. Load %BUILD_DIR% as unpacked extension in Chrome
echo 2. Test on AI websites like ChatGPT, Claude.ai
echo 3. Upload ZIP to Chrome Web Store for publication
echo.
echo 🛡️  Your AI Security Gateway extension is ready!

pause