; WALLPHP Windows x64 Per-User Auto-Installer (NSIS 3 Unicode)
; Builds bin\WALLPHP-Setup-Windows-amd64.exe containing:
;   - wallphp.exe     (Wails v2 production GUI: -tags desktop,production -H windowsgui)
;   - wallphp-cli.exe (Headless CLI, Live PHP/Laravel Lab & Environment Bootstrapper)
;   - wallphp-api.exe (Owner API service)
;   - SHA256SUMS.txt, README.md, PRIVACY.md
;
; Installs cleanly into %LOCALAPPDATA%\WALLPHP without Administrator/UAC prompts,
; handles usernames with spaces (e.g. "C:\Users\admin pc\AppData\Local\WALLPHP"),
; registers User PATH + Desktop/Start Menu shortcuts + Add/Remove Programs uninstaller,
; and launches wallphp.exe --auto-bootstrap on completion.

Unicode True

!include "MUI2.nsh"
!include "FileFunc.nsh"

!define APP_NAME "WALLPHP Desktop"
!define APP_PUBLISHER "WALLPHP"
!ifndef APP_VERSION
  !define APP_VERSION "1.0.0"
!endif
!define APP_EXE "wallphp.exe"
!define UNINST_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\WALLPHP"

Name "${APP_NAME} ${APP_VERSION}"
OutFile "..\..\bin\WALLPHP-Setup-Windows-amd64.exe"
InstallDir "$LOCALAPPDATA\WALLPHP"
InstallDirRegKey HKCU "${UNINST_KEY}" "InstallLocation"
RequestExecutionLevel user
SetCompressor /SOLID lzma
ShowInstDetails show
ShowUninstDetails show

; Modern UI configuration
!define MUI_ABORTWARNING
!define MUI_WELCOMEPAGE_TITLE "Welcome to ${APP_NAME} Auto-Installer"
!define MUI_WELCOMEPAGE_TEXT "This installer installs WALLPHP Desktop (GUI), WALLPHP CLI, and WALLPHP Owner API into your local user folder (no administrator password required).$\r$\n$\r$\nOn first launch, WALLPHP can automatically download and SHA-256-verify missing portable runtimes and compilers (PHP 8.4 NTS, Composer, Go, Node.js LTS) into your isolated .wallphp\toolchains directory."

!define MUI_FINISHPAGE_RUN "$INSTDIR\${APP_EXE}"
!define MUI_FINISHPAGE_RUN_PARAMETERS "--auto-bootstrap"
!define MUI_FINISHPAGE_RUN_TEXT "Launch WALLPHP Desktop now (auto-download missing verified runtimes)"
!define MUI_FINISHPAGE_LINK "WALLPHP GitHub Repository"
!define MUI_FINISHPAGE_LINK_LOCATION "https://github.com/fastunlocker2016/whalephp"

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "English"

Section "WALLPHP Core (GUI, CLI & Owner API)" SecCore
  SectionIn RO
  SetOutPath "$INSTDIR"

  ; Install verified production binaries & docs
  File "..\..\bin\wallphp.exe"
  File "..\..\bin\wallphp-cli.exe"
  File "..\..\bin\wallphp-api.exe"
  File "..\..\bin\SHA256SUMS.txt"
  File "..\..\README.md"
  File "..\..\PRIVACY.md"

  ; Install first-party Rust WPHP01 native encoder (when present in bin\native\)
  SetOutPath "$INSTDIR\native"
  File /nonfatal "..\..\bin\native\wallphp-encoder.exe"
  File /nonfatal "..\..\bin\native\libcrypto-*.dll"
  SetOutPath "$INSTDIR"

  ; Write uninstaller
  WriteUninstaller "$INSTDIR\Uninstall.exe"

  ; Start Menu shortcuts
  CreateDirectory "$SMPROGRAMS\WALLPHP"
  CreateShortcut "$SMPROGRAMS\WALLPHP\WALLPHP Desktop.lnk" "$INSTDIR\${APP_EXE}" "" "$INSTDIR\${APP_EXE}" 0
  CreateShortcut "$SMPROGRAMS\WALLPHP\WALLPHP Desktop (Auto-Bootstrap Runtimes).lnk" "$INSTDIR\${APP_EXE}" "--auto-bootstrap" "$INSTDIR\${APP_EXE}" 0
  CreateShortcut "$SMPROGRAMS\WALLPHP\Uninstall WALLPHP.lnk" "$INSTDIR\Uninstall.exe"

  ; Desktop shortcut
  CreateShortcut "$DESKTOP\WALLPHP Desktop.lnk" "$INSTDIR\${APP_EXE}" "" "$INSTDIR\${APP_EXE}" 0

  ; Add $INSTDIR cleanly to current user PATH (safe with spaces, quotes & long PATH via .NET + env var)
  DetailPrint "Adding $INSTDIR to User PATH..."
  System::Call 'Kernel32::SetEnvironmentVariable(t "WALLPHP_INSTDIR", t "$INSTDIR")'
  nsExec::ExecToLog `powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "$$d = $$env:WALLPHP_INSTDIR; $$cur = [Environment]::GetEnvironmentVariable('Path', 'User'); $$parts = @(); if ($$cur) { $$parts = $$cur -split ';' | Where-Object { $$_ -and ($$_.TrimEnd('\') -ine $$d.TrimEnd('\')) } }; $$next = ($$parts + $$d) -join ';'; [Environment]::SetEnvironmentVariable('Path', $$next, 'User')"`
  Pop $0

  ; Register Add/Remove Programs metadata
  ${GetSize} "$INSTDIR" "/S=0K" $0 $1 $2
  IntFmt $0 "0x%08X" $0
  WriteRegStr HKCU "${UNINST_KEY}" "DisplayName" "${APP_NAME}"
  WriteRegStr HKCU "${UNINST_KEY}" "DisplayVersion" "${APP_VERSION}"
  WriteRegStr HKCU "${UNINST_KEY}" "Publisher" "${APP_PUBLISHER}"
  WriteRegStr HKCU "${UNINST_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${UNINST_KEY}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegStr HKCU "${UNINST_KEY}" "DisplayIcon" "$INSTDIR\${APP_EXE},0"
  WriteRegDWORD HKCU "${UNINST_KEY}" "NoModify" 1
  WriteRegDWORD HKCU "${UNINST_KEY}" "NoRepair" 1
  WriteRegDWORD HKCU "${UNINST_KEY}" "EstimatedSize" $0
SectionEnd

Section "Uninstall"
  ; Remove shortcuts
  Delete "$DESKTOP\WALLPHP Desktop.lnk"
  RMDir /r "$SMPROGRAMS\WALLPHP"

  ; Remove $INSTDIR cleanly from User PATH (via env var, zero string interpolation)
  System::Call 'Kernel32::SetEnvironmentVariable(t "WALLPHP_INSTDIR", t "$INSTDIR")'
  nsExec::ExecToLog `powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "$$d = $$env:WALLPHP_INSTDIR; $$cur = [Environment]::GetEnvironmentVariable('Path', 'User'); if ($$cur) { $$parts = $$cur -split ';' | Where-Object { $$_ -and ($$_.TrimEnd('\') -ine $$d.TrimEnd('\')) }; [Environment]::SetEnvironmentVariable('Path', ($$parts -join ';'), 'User') }"`
  Pop $0

  ; Remove installed files (preserves user data in %USERPROFILE%\.wallphp)
  RMDir /r "$INSTDIR\native"
  Delete "$INSTDIR\wallphp.exe"
  Delete "$INSTDIR\wallphp-cli.exe"
  Delete "$INSTDIR\wallphp-api.exe"
  Delete "$INSTDIR\SHA256SUMS.txt"
  Delete "$INSTDIR\README.md"
  Delete "$INSTDIR\PRIVACY.md"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"

  DeleteRegKey HKCU "${UNINST_KEY}"
SectionEnd
