@echo off
setlocal EnableDelayedExpansion

:: ============================================================================
:: CONFIGURATION (Update these 3 lines for future TI SDK versions)
:: ============================================================================
set "SDK_PATH=C:\ti\mspm0_sdk_2_04_00_06"
set "SDK_VERSION=2.04.00.06"
set "OUT_DIR=C:\Users\a0219345\Desktop\Desktop\Delta_Esther\sbom_out"

set "FINAL_JSON=mspm0_sdk_2_04_00_06_final.spdx.json"

echo ============================================================================
echo  TI MSPM0 SDK SPDX SBOM Generator (v%SDK_VERSION%)
echo ============================================================================

:: Step 1: Install/Verify required Python packages
echo.
echo [1/7] Checking and installing required Python tools...
pip install --quiet spdx-tools scancode-toolkit "pluggy<1.5"
if errorlevel 1 (
    echo ERROR: Failed to install Python packages. Check Python/pip installation.
    pause
    exit /b 1
)

:: Step 2: Prepare output directory
echo [2/7] Preparing output folder: %OUT_DIR%
if not exist "%OUT_DIR%" mkdir "%OUT_DIR%"
cd /d "%OUT_DIR%"

:: Step 3: Scan SDK source directory with ScanCode Toolkit
echo [3/7] Scanning SDK source directory (this takes somee minutes, depends on code size scale)...
scancode -lcp -n 4 --spdx-tv mspm0_sdk.spdx "%SDK_PATH%\source"
if errorlevel 1 (
    echo ERROR: ScanCode scan failed. Verify SDK_PATH: %SDK_PATH%\source
    pause
    exit /b 1
)

:: Step 4: Patch Tag-Value .spdx with root package & DESCRIBES relationship
echo [4/7] Patching SPDX Tag-Value header and relationships...
python -c "import re; txt = open('mspm0_sdk.spdx', encoding='utf-8').read(); pkg = '\nPackageName: mspm0_sdk\nSPDXID: SPDXRef-Package-MSPM0-SDK\nPackageVersion: %SDK_VERSION%\nPackageSupplier: Organization: Texas Instruments\nPackageDownloadLocation: NOASSERTION\nFilesAnalyzed: true\nPackageVerificationCode: 0000000000000000000000000000000000000000\nPackageLicenseConcluded: NOASSERTION\nPackageLicenseDeclared: NOASSERTION\nPackageCopyrightText: NOASSERTION\nRelationship: SPDXRef-DOCUMENT DESCRIBES SPDXRef-Package-MSPM0-SDK\n\n'; open('mspm0_sdk_fixed.spdx', 'w', encoding='utf-8').write(re.sub(r'(\r?\n)FileName:', pkg + 'FileName:', txt, count=1))"
if errorlevel 1 goto :err

:: Step 5: Convert Tag-Value .spdx to SPDX 2.2 JSON
echo [5/7] Converting .spdx to SPDX 2.2 JSON...
pyspdxtools -i mspm0_sdk_fixed.spdx -o mspm0_sdk.spdx.json
if errorlevel 1 goto :err

:: Step 6: Deduplicate licenses, merge into single clean package, and compute real SHA1s
::echo [6/7] Cleaning metadata and calculating real file SHA1 checksums...
::python -c "import json, hashlib, os; sdk=r'%SDK_PATH%'; d=json.load(open('mspm0_sdk.spdx.json', encoding='utf-8')); seen=set(); d['hasExtractedLicensingInfos']=[x for x in d.get('hasExtractedLicensingInfos',[]) if not (x['licenseId'] in seen or seen.add(x['licenseId']))]; p0=d['packages'][0]; p0.update({'name':'mspm0_sdk','versionInfo':'%SDK_VERSION%','supplier':'Organization: Texas Instruments','licenseDeclared':'BSD-3-Clause AND Apache-2.0 AND MIT'}); d['packages']=[p0]; d['relationships']=[r for r in d.get('relationships',[]) if 'SPDXRef-Package-MSPM0-SDK' not in str(r)]; d['relationships'].insert(0,{'spdxElementId':'SPDXRef-DOCUMENT','relationshipType':'DESCRIBES','relatedSpdxElement':'SPDXRef-001'}); [f['checksums'][0].__setitem__('checksumValue', hashlib.sha1(open(os.path.join(sdk, f['fileName'].lstrip('./')), 'rb').read()).hexdigest()) for f in d['files'] if os.path.isfile(os.path.join(sdk, f['fileName'].lstrip('./')))]; json.dump(d, open('%FINAL_JSON%', 'w', encoding='utf-8'), indent=2)"
::if errorlevel 1 goto :err

:: Step 6: Build Multi-Package Component Hierarchy & Compute Real SHA1s
:: Step 6: Build Multi-Package Component Hierarchy & Compute Real SHA1s
echo [6/7] Grouping third-party components (CMSIS, DriverLib, etc.) and calculating SHA1s...
if exist "%~dp0enrich_sbom.py" (
    python "%~dp0enrich_sbom.py" "%SDK_PATH%" "%SDK_VERSION%" "mspm0_sdk.spdx.json" "%FINAL_JSON%"
) else if exist "%OUT_DIR%\enrich_sbom.py" (
    python "%OUT_DIR%\enrich_sbom.py" "%SDK_PATH%" "%SDK_VERSION%" "mspm0_sdk.spdx.json" "%FINAL_JSON%"
) else (
    echo ERROR: enrich_sbom.py not found in %~dp0 or %OUT_DIR%
    goto :err
)
if errorlevel 1 goto :err
if not exist "%FINAL_JSON%" (
    echo ERROR: %FINAL_JSON% was not created by enrich_sbom.py!
    goto :err
)

:: Step 7: Final SPDX compliance validation & cleanup of temporary files
echo [7/7] Validating final SPDX JSON file...
pyspdxtools -i "%FINAL_JSON%"
if errorlevel 1 goto :err

del /q mspm0_sdk.spdx mspm0_sdk_fixed.spdx mspm0_sdk.spdx.json 2>nul


echo.
echo ============================================================================
echo  SUCCESS! Final customer SBOM generated and validated:
echo  %OUT_DIR%\%FINAL_JSON%
echo ============================================================================
pause
exit /b 0

:err
echo.
echo ERROR: A step failed during SBOM processing. Check the error output above.
pause
exit /b 1
