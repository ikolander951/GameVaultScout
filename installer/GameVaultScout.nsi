Target amd64-unicode
SetCompressor /SOLID lzma
SetCompressorDictSize 64

!ifndef STAGE_DIR
  !define STAGE_DIR "../dist/GameVaultScout-win64"
!endif
!ifndef ASSETS_DIR
  !define ASSETS_DIR "../assets"
!endif
!ifndef CERT_CER
  !define CERT_CER "../signing/GameVaultScout-CodeSign.cer"
!endif
!ifndef APP_VERSION
  !define APP_VERSION "2.3.0"
!endif
!ifndef APP_VERSION_QUAD
  !define APP_VERSION_QUAD "${APP_VERSION}.0"
!endif
!ifndef OUT_FILE
  !define OUT_FILE "../dist/GameVaultScout-${APP_VERSION}-Setup.exe"
!endif

!define APP_NAME "GameVault Scout"
!define APP_EXE "GameVaultScout.exe"
!define UNINST_REG "Software\Microsoft\Windows\CurrentVersion\Uninstall\GameVaultScout"

Name "${APP_NAME} ${APP_VERSION}"
OutFile "${OUT_FILE}"
!ifdef SIGN_CMD
  !uninstfinalize '${SIGN_CMD} "%1"'
!endif
InstallDir "$PROGRAMFILES64\GameVault Scout"
InstallDirRegKey HKLM "Software\GameVaultScout" "InstallDir"
RequestExecutionLevel admin
ShowInstDetails show
ShowUninstDetails show

VIProductVersion "${APP_VERSION_QUAD}"
VIAddVersionKey "ProductName" "${APP_NAME}"
VIAddVersionKey "FileDescription" "${APP_NAME} Windows Installer"
VIAddVersionKey "CompanyName" "GameVault Scout"
VIAddVersionKey "FileVersion" "${APP_VERSION}"
VIAddVersionKey "ProductVersion" "${APP_VERSION}"
VIAddVersionKey "LegalCopyright" "MIT License"

!include "MUI2.nsh"
!include "FileFunc.nsh"
!include "LogicLib.nsh"

!define MUI_ICON "${ASSETS_DIR}/GameVaultScout.ico"
!define MUI_UNICON "${ASSETS_DIR}/GameVaultScout.ico"
!define MUI_HEADERIMAGE
!define MUI_HEADERIMAGE_BITMAP "${ASSETS_DIR}/installer_header.bmp"
!define MUI_HEADERIMAGE_RIGHT
!define MUI_WELCOMEFINISHPAGE_BITMAP "${ASSETS_DIR}/installer_sidebar.bmp"
!define MUI_UNWELCOMEFINISHPAGE_BITMAP "${ASSETS_DIR}/installer_sidebar.bmp"
!define MUI_ABORTWARNING

!define MUI_WELCOMEPAGE_TITLE "Welcome to ${APP_NAME} ${APP_VERSION} Setup"
!define MUI_WELCOMEPAGE_TEXT "Setup will install ${APP_NAME} on your computer.$\r$\n$\r$\n${APP_NAME} is a standalone Windows desktop app featuring a site-agnostic game scraper, resumable quarantine downloader, and multi-layer security & folder structure auditor.$\r$\n$\r$\nSetup also registers the local code-signing certificate automatically so Windows verifies the installed app."

!define MUI_FINISHPAGE_RUN "$INSTDIR\${APP_EXE}"
!define MUI_FINISHPAGE_RUN_TEXT "Launch ${APP_NAME}"

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "English"

Function .onInit
  SetShellVarContext all
FunctionEnd

Function un.onInit
  SetShellVarContext all
FunctionEnd

Section "${APP_NAME} Application" SecCore
  SectionIn RO
  SetShellVarContext all
  SetOutPath "$INSTDIR"
  File /r "${STAGE_DIR}/*"

  WriteUninstaller "$INSTDIR\Uninstall.exe"

  WriteRegStr HKLM "Software\GameVaultScout" "InstallDir" "$INSTDIR"

  ${GetSize} "$INSTDIR" "/S=0K" $0 $1 $2
  IntFmt $0 "0x%08X" $0

  WriteRegStr HKLM "${UNINST_REG}" "DisplayName" "${APP_NAME}"
  WriteRegStr HKLM "${UNINST_REG}" "DisplayVersion" "${APP_VERSION}"
  WriteRegStr HKLM "${UNINST_REG}" "Publisher" "GameVault Scout"
  WriteRegStr HKLM "${UNINST_REG}" "DisplayIcon" "$INSTDIR\${APP_EXE},0"
  WriteRegStr HKLM "${UNINST_REG}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "${UNINST_REG}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegStr HKLM "${UNINST_REG}" "QuietUninstallString" '"$INSTDIR\Uninstall.exe" /S'
  WriteRegDWORD HKLM "${UNINST_REG}" "NoModify" 1
  WriteRegDWORD HKLM "${UNINST_REG}" "NoRepair" 1
  WriteRegDWORD HKLM "${UNINST_REG}" "EstimatedSize" $0
SectionEnd

Section "Trust Local Code-Signing Certificate" SecLocalCert
  SetOutPath "$INSTDIR"
  File "${CERT_CER}"
  ${If} ${FileExists} "$SYSDIR\certutil.exe"
    nsExec::ExecToLog '"$SYSDIR\certutil.exe" -addstore -f "Root" "$INSTDIR\GameVaultScout-CodeSign.cer"'
    Pop $0
    nsExec::ExecToLog '"$SYSDIR\certutil.exe" -addstore -f "TrustedPublisher" "$INSTDIR\GameVaultScout-CodeSign.cer"'
    Pop $0
  ${EndIf}
SectionEnd

Section "Start Menu Shortcuts" SecStartMenu
  CreateDirectory "$SMPROGRAMS\${APP_NAME}"
  SetOutPath "$INSTDIR"
  CreateShortcut "$SMPROGRAMS\${APP_NAME}\${APP_NAME}.lnk" "$INSTDIR\${APP_EXE}" "" "$INSTDIR\${APP_EXE}" 0
  CreateShortcut "$SMPROGRAMS\${APP_NAME}\Uninstall ${APP_NAME}.lnk" "$INSTDIR\Uninstall.exe" "" "$INSTDIR\Uninstall.exe" 0
SectionEnd

Section "Desktop Shortcut" SecDesktop
  SetOutPath "$INSTDIR"
  CreateShortcut "$DESKTOP\${APP_NAME}.lnk" "$INSTDIR\${APP_EXE}" "" "$INSTDIR\${APP_EXE}" 0
SectionEnd

Section "Explorer Context Menu (Audit Folder)" SecContextMenu
  WriteRegStr HKLM "Software\Classes\Directory\shell\GameVaultScoutAudit" "" "Audit with GameVault Scout"
  WriteRegStr HKLM "Software\Classes\Directory\shell\GameVaultScoutAudit" "Icon" "$INSTDIR\${APP_EXE},0"
  WriteRegStr HKLM "Software\Classes\Directory\shell\GameVaultScoutAudit\command" "" '"$INSTDIR\${APP_EXE}" --audit "%1"'
SectionEnd

!insertmacro MUI_FUNCTION_DESCRIPTION_BEGIN
  !insertmacro MUI_DESCRIPTION_TEXT ${SecCore} "Installs ${APP_NAME}, the embedded Python 3.12 runtime, and all Qt UI components (required)."
  !insertmacro MUI_DESCRIPTION_TEXT ${SecLocalCert} "Registers the local GameVault Scout public certificate in Windows Root and TrustedPublisher stores so Windows trusts the signed app."
  !insertmacro MUI_DESCRIPTION_TEXT ${SecStartMenu} "Adds ${APP_NAME} and Uninstaller shortcuts to the Windows Start Menu."
  !insertmacro MUI_DESCRIPTION_TEXT ${SecDesktop} "Adds a ${APP_NAME} shortcut to your Desktop."
  !insertmacro MUI_DESCRIPTION_TEXT ${SecContextMenu} "Adds Audit with GameVault Scout when right-clicking folders in Windows Explorer."
!insertmacro MUI_FUNCTION_DESCRIPTION_END

Section "Uninstall"
  SetShellVarContext all

  !ifdef CERT_THUMBPRINT
    ${If} ${FileExists} "$SYSDIR\certutil.exe"
      nsExec::ExecToLog '"$SYSDIR\certutil.exe" -delstore "Root" "${CERT_THUMBPRINT}"'
      Pop $0
      nsExec::ExecToLog '"$SYSDIR\certutil.exe" -delstore "TrustedPublisher" "${CERT_THUMBPRINT}"'
      Pop $0
    ${EndIf}
  !endif

  RMDir /r "$INSTDIR\app"
  RMDir /r "$INSTDIR\assets"
  RMDir /r "$INSTDIR\runtime"
  Delete "$INSTDIR\${APP_EXE}"
  Delete "$INSTDIR\GameVaultScout-CodeSign.cer"
  Delete "$INSTDIR\qt.conf"
  Delete "$INSTDIR\changelog.html"
  Delete "$INSTDIR\LICENSE.txt"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"

  Delete "$SMPROGRAMS\${APP_NAME}\${APP_NAME}.lnk"
  Delete "$SMPROGRAMS\${APP_NAME}\Uninstall ${APP_NAME}.lnk"
  RMDir "$SMPROGRAMS\${APP_NAME}"
  Delete "$DESKTOP\${APP_NAME}.lnk"

  DeleteRegKey HKLM "Software\Classes\Directory\shell\GameVaultScoutAudit"
  DeleteRegKey HKLM "${UNINST_REG}"
  DeleteRegKey HKLM "Software\GameVaultScout"
SectionEnd
