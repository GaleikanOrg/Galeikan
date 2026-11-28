Unicode true
!include "MUI2.nsh"

!ifndef PROJECT_ROOT
  !error "Pass -DPROJECT_ROOT=<absolute path> to makensis"
!endif
!ifndef OUTPUT_EXE
  !error "Pass -DOUTPUT_EXE=<absolute path> to makensis"
!endif
!ifndef VSIX_FILE
  !error "Pass -DVSIX_FILE=<absolute path> to makensis"
!endif
!ifndef THEME_VSIX_FILE
  !error "Pass -DTHEME_VSIX_FILE=<absolute path> to makensis"
!endif
!ifndef PRODUCT_NAME
  !error "Pass -DPRODUCT_NAME=<display name> to makensis"
!endif

Name "${PRODUCT_NAME}"
OutFile "${OUTPUT_EXE}"
InstallDir "$LOCALAPPDATA\Programs\Galeikan"
RequestExecutionLevel user
SetCompressor /SOLID lzma

!define MUI_ICON "assets/galeikan.ico"
!define MUI_UNICON "assets/galeikan.ico"
!define MUI_HEADERIMAGE
!define MUI_HEADERIMAGE_BITMAP "assets/header.bmp"
!define MUI_WELCOMEFINISHPAGE_BITMAP "assets/welcome.bmp"
!define MUI_FINISHPAGE_TEXT "Galeikan is ready. Open a new terminal and run galeikan --help. Terminals already open before installation may need to be restarted."
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"

Section "Galeikan CLI" SEC_CLI
  SetOutPath "$INSTDIR"
  File /oname=galeikan.exe "${PROJECT_ROOT}/target/release/galeikan.exe"
  File /oname=galeikan_asm.dll "${PROJECT_ROOT}/target/release/galeikan_asm.dll"
  File /oname=README.md "${PROJECT_ROOT}/packaging/README.md"
  SetOutPath "$INSTDIR\docs"
  File "${PROJECT_ROOT}/docs/quickstart.md"
  File "${PROJECT_ROOT}/docs/technical.md"
  File "${PROJECT_ROOT}/docs/native-coverage.md"
  File "${PROJECT_ROOT}/docs/faq.md"
  File "${PROJECT_ROOT}/docs/release-notes-preview4.md"
  File "${PROJECT_ROOT}/docs/technical-review-preview3.md"
  File "${PROJECT_ROOT}/packaging/docs/technical-preview4.md"
  SetOutPath "$INSTDIR\examples"
  File /r /x "__pycache__" /x "*.pyc" "${PROJECT_ROOT}/examples/*"
  SetOutPath "$INSTDIR\python"
  File "${PROJECT_ROOT}/python/pyproject.toml"
  SetOutPath "$INSTDIR\python\galeikan_bridge"
  File "${PROJECT_ROOT}/python/galeikan_bridge/__init__.py"
  File "${PROJECT_ROOT}/python/galeikan_bridge/_runner.py"
  SetOutPath "$INSTDIR\icons"
  File /oname=galeikan.ico "${PROJECT_ROOT}/packaging/windows/assets/galeikan.ico"
  SetOutPath "$INSTDIR\brand"
  File "${PROJECT_ROOT}/logo_GaleikanEcosystem.jpg"
  SetOutPath "$INSTDIR\editor\vscode\galeikan-language"
  File "${PROJECT_ROOT}/editors/vscode/galeikan/package.json"
  File "${PROJECT_ROOT}/editors/vscode/galeikan/README.md"
  File "${PROJECT_ROOT}/editors/vscode/galeikan/icon.png"
  File "${PROJECT_ROOT}/editors/vscode/galeikan/language-configuration.json"
  SetOutPath "$INSTDIR\editor\vscode\galeikan-language\syntaxes"
  File "${PROJECT_ROOT}/editors/vscode/galeikan/syntaxes/galeikan.tmLanguage.json"
  SetOutPath "$INSTDIR\editor\vscode\galeikan-eclipse"
  File "${PROJECT_ROOT}/editors/vscode/galeikan-eclipse/package.json"
  File "${PROJECT_ROOT}/editors/vscode/galeikan-eclipse/README.md"
  File "${PROJECT_ROOT}/editors/vscode/galeikan-eclipse/icon.png"
  SetOutPath "$INSTDIR\editor\vscode\galeikan-eclipse\themes"
  File "${PROJECT_ROOT}/editors/vscode/galeikan-eclipse/themes/galeikan-noir-color-theme.json"
  SetOutPath "$INSTDIR\editor"
  File "${VSIX_FILE}"
  File "${THEME_VSIX_FILE}"

  SetOutPath "$INSTDIR\tools"
  File /oname=galeikan-path.exe "${PROJECT_ROOT}/dist/galeikan-path.exe"
  ExecWait '"$INSTDIR\tools\galeikan-path.exe" add "$INSTDIR"' $0
  StrCmp $0 0 path_ready
    MessageBox MB_ICONSTOP|MB_OK "Galeikan could not update your user PATH (error $0). Installation cannot complete."
    Abort
  path_ready:
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\App Paths\galeikan.exe" "" "$INSTDIR\galeikan.exe"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\App Paths\galeikan.exe" "Path" "$INSTDIR"
  CreateDirectory "$SMPROGRAMS\Galeikan"
  CreateShortCut "$SMPROGRAMS\Galeikan\Galeikan CLI.lnk" "$SYSDIR\cmd.exe" '/k ""$INSTDIR\galeikan.exe" --help"' "$INSTDIR\icons\galeikan.ico"

  WriteRegStr HKCU "Software\Classes\Galeikan.Lang" "" "Galeikan source (.gak)"
  WriteRegStr HKCU "Software\Classes\Galeikan.Lang\DefaultIcon" "" "$INSTDIR\icons\galeikan.ico"
  WriteRegStr HKCU "Software\Classes\Galeikan.Lang\shell\open\command" "" 'notepad.exe "%1"'
  WriteRegStr HKCU "Software\Classes\Galeikan.Lang\shell\run" "" "Run with Galeikan"
  WriteRegStr HKCU "Software\Classes\Galeikan.Lang\shell\run\command" "" '"$INSTDIR\galeikan.exe" run "%1"'
  WriteRegStr HKCU "Software\Classes\Galeikan.Lang\shell\compile" "" "Compile with Galeikan"
  WriteRegStr HKCU "Software\Classes\Galeikan.Lang\shell\compile\command" "" '"$INSTDIR\galeikan.exe" compile "%1"'
  WriteRegStr HKCU "Software\Classes\.gak\OpenWithProgids" "Galeikan.Lang" ""
  StrCpy $0 ""
  ReadRegStr $0 HKCU "Software\Classes\.gak" ""
  StrCmp $0 "" 0 gak_association_done
    WriteRegStr HKCU "Software\Classes\.gak" "" "Galeikan.Lang"
    WriteRegDWORD HKCU "Software\Galeikan\Associations" ".gak" 1
  gak_association_done:

  WriteRegStr HKCU "Software\Classes\Galeikan.Script" "" "Galeikan source (.gaks)"
  WriteRegStr HKCU "Software\Classes\Galeikan.Script\DefaultIcon" "" "$INSTDIR\icons\galeikan.ico"
  WriteRegStr HKCU "Software\Classes\Galeikan.Script\shell\open\command" "" 'notepad.exe "%1"'
  WriteRegStr HKCU "Software\Classes\Galeikan.Script\shell\run" "" "Run with Galeikan"
  WriteRegStr HKCU "Software\Classes\Galeikan.Script\shell\run\command" "" '"$INSTDIR\galeikan.exe" run "%1"'
  WriteRegStr HKCU "Software\Classes\Galeikan.Script\shell\compile" "" "Compile with Galeikan"
  WriteRegStr HKCU "Software\Classes\Galeikan.Script\shell\compile\command" "" '"$INSTDIR\galeikan.exe" compile "%1"'
  WriteRegStr HKCU "Software\Classes\.gaks\OpenWithProgids" "Galeikan.Script" ""
  StrCpy $0 ""
  ReadRegStr $0 HKCU "Software\Classes\.gaks" ""
  StrCmp $0 "" 0 gaks_association_done
    WriteRegStr HKCU "Software\Classes\.gaks" "" "Galeikan.Script"
    WriteRegDWORD HKCU "Software\Galeikan\Associations" ".gaks" 1
  gaks_association_done:

  WriteRegStr HKCU "Software\Classes\Galeikan.Bundle" "" "Galeikan bytecode bundle (.gakb)"
  WriteRegStr HKCU "Software\Classes\Galeikan.Bundle\DefaultIcon" "" "$INSTDIR\icons\galeikan.ico"
  WriteRegStr HKCU "Software\Classes\Galeikan.Bundle\shell\open" "" "Inspect with Galeikan"
  WriteRegStr HKCU "Software\Classes\Galeikan.Bundle\shell\open\command" "" '"$INSTDIR\galeikan.exe" inspect "%1"'
  WriteRegStr HKCU "Software\Classes\Galeikan.Bundle\shell\run" "" "Run with Galeikan"
  WriteRegStr HKCU "Software\Classes\Galeikan.Bundle\shell\run\command" "" '"$INSTDIR\galeikan.exe" exec "%1"'
  WriteRegStr HKCU "Software\Classes\.gakb\OpenWithProgids" "Galeikan.Bundle" ""
  StrCpy $0 ""
  ReadRegStr $0 HKCU "Software\Classes\.gakb" ""
  StrCmp $0 "" 0 gakb_association_done
    WriteRegStr HKCU "Software\Classes\.gakb" "" "Galeikan.Bundle"
    WriteRegDWORD HKCU "Software\Galeikan\Associations" ".gakb" 1
  gakb_association_done:
  System::Call 'shell32::SHChangeNotify(i 0x08000000, i 0, p 0, p 0)'

  WriteUninstaller "$INSTDIR\Uninstall.exe"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Galeikan" "DisplayName" "${PRODUCT_NAME}"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Galeikan" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Galeikan" "DisplayIcon" "$INSTDIR\icons\galeikan.ico"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Galeikan" "InstallLocation" "$INSTDIR"
  WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Galeikan" "NoModify" 1
  WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Galeikan" "NoRepair" 1
SectionEnd

Section "Uninstall"
  ExecWait '"$INSTDIR\tools\galeikan-path.exe" remove "$INSTDIR"' $0
  StrCmp $0 0 path_removed
    MessageBox MB_ICONSTOP|MB_OK "Galeikan could not remove its user PATH entry (error $0). Please retry the uninstaller."
    Abort
  path_removed:
  StrCpy $0 ""
  ReadRegStr $0 HKCU "Software\Microsoft\Windows\CurrentVersion\App Paths\galeikan.exe" ""
  StrCmp $0 "$INSTDIR\galeikan.exe" 0 app_path_done
    DeleteRegKey HKCU "Software\Microsoft\Windows\CurrentVersion\App Paths\galeikan.exe"
  app_path_done:
  Delete "$SMPROGRAMS\Galeikan\Galeikan CLI.lnk"
  RMDir "$SMPROGRAMS\Galeikan"
  SetOutPath "$TEMP"
  Delete "$INSTDIR\galeikan.exe"
  Delete "$INSTDIR\galeikan_asm.dll"
  Delete "$INSTDIR\README.md"
  RMDir /r "$INSTDIR\docs"
  RMDir /r "$INSTDIR\examples"
  RMDir /r "$INSTDIR\python"
  RMDir /r "$INSTDIR\icons"
  RMDir /r "$INSTDIR\brand"
  RMDir /r "$INSTDIR\editor"
  RMDir /r "$INSTDIR\tools"
  ClearErrors
  Delete "$INSTDIR\Uninstall.exe"
  IfErrors retry_self_delete self_delete_done
  retry_self_delete:
    Sleep 300
    Delete "$INSTDIR\Uninstall.exe"
  self_delete_done:
  RMDir "$INSTDIR"
  StrCpy $1 0
  ReadRegDWORD $1 HKCU "Software\Galeikan\Associations" ".gak"
  StrCmp $1 1 0 gak_cleanup_done
    StrCpy $0 ""
    ReadRegStr $0 HKCU "Software\Classes\.gak" ""
    StrCmp $0 "Galeikan.Lang" 0 +2
      DeleteRegValue HKCU "Software\Classes\.gak" ""
    DeleteRegValue HKCU "Software\Galeikan\Associations" ".gak"
  gak_cleanup_done:
  StrCpy $1 0
  ReadRegDWORD $1 HKCU "Software\Galeikan\Associations" ".gaks"
  StrCmp $1 1 0 gaks_cleanup_done
    StrCpy $0 ""
    ReadRegStr $0 HKCU "Software\Classes\.gaks" ""
    StrCmp $0 "Galeikan.Script" 0 +2
      DeleteRegValue HKCU "Software\Classes\.gaks" ""
    DeleteRegValue HKCU "Software\Galeikan\Associations" ".gaks"
  gaks_cleanup_done:
  StrCpy $1 0
  ReadRegDWORD $1 HKCU "Software\Galeikan\Associations" ".gakb"
  StrCmp $1 1 0 gakb_cleanup_done
    StrCpy $0 ""
    ReadRegStr $0 HKCU "Software\Classes\.gakb" ""
    StrCmp $0 "Galeikan.Bundle" 0 +2
      DeleteRegValue HKCU "Software\Classes\.gakb" ""
    DeleteRegValue HKCU "Software\Galeikan\Associations" ".gakb"
  gakb_cleanup_done:
  DeleteRegValue HKCU "Software\Classes\.gak\OpenWithProgids" "Galeikan.Lang"
  DeleteRegValue HKCU "Software\Classes\.gaks\OpenWithProgids" "Galeikan.Script"
  DeleteRegValue HKCU "Software\Classes\.gakb\OpenWithProgids" "Galeikan.Bundle"
  DeleteRegKey /ifempty HKCU "Software\Classes\.gak\OpenWithProgids"
  DeleteRegKey /ifempty HKCU "Software\Classes\.gaks\OpenWithProgids"
  DeleteRegKey /ifempty HKCU "Software\Classes\.gakb\OpenWithProgids"
  DeleteRegKey /ifempty HKCU "Software\Classes\.gak"
  DeleteRegKey /ifempty HKCU "Software\Classes\.gaks"
  DeleteRegKey /ifempty HKCU "Software\Classes\.gakb"
  DeleteRegKey HKCU "Software\Classes\Galeikan.Lang"
  DeleteRegKey HKCU "Software\Classes\Galeikan.Script"
  DeleteRegKey HKCU "Software\Classes\Galeikan.Bundle"
  DeleteRegKey /ifempty HKCU "Software\Galeikan\Associations"
  DeleteRegKey /ifempty HKCU "Software\Galeikan"
  System::Call 'shell32::SHChangeNotify(i 0x08000000, i 0, p 0, p 0)'
  DeleteRegKey HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Galeikan"
SectionEnd
