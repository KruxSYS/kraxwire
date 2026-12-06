; Kraxwire installer (NSIS 3, built on Linux by scripts/release.sh, Krunk's recipe):
;   makensis -DVERSION=1.1.0 -DSRC=<stage folder> -DOUT=dist/Kraxwire-1.1.0-setup.exe scripts/installer/kraxwire.nsi
;
; One exe for a first install and for every upgrade (also of a 1.0.x install made by install.ps1):
; it closes the GUI, stops the service, replaces the files, re-points and starts the service and
; keeps %ProgramData%\Kraxwire (rules, history, settings) and the logon task. Per machine, needs
; administrator rights. No PowerShell: the product's own CLI (kraxwire-service.exe,
; kraxwire-update.exe --configure) and schtasks/taskkill/sc do the work.
;
; Switches: /S silent · /D=<folder> (first install only; must be last) · /SITE=<url> the updater's
; release server · /NOAUTOSTART · /NOUPDATETASK (first install / 1.0.x upgrade) · /UPDATE (set by
; kraxwire-update.exe; only noted in the log).
;
; Exit codes: 0 ok · 1 cancelled · 2 precondition failed (not admin, not 64-bit, older than
; Windows 10, another setup running) · 3 a file is in use and could not be replaced, nothing
; changed · 4 the new service did not start; the previous version was restored (an upgrade) or
; nothing was left installed (a first install).
;
; Uninstaller: uninstall.exe [/S] [/PURGE]; /PURGE (or the "Also delete my data" box) removes
; %ProgramData%\Kraxwire. Exit 1 if the service is still registered afterwards.

!ifndef VERSION
  !error "VERSION is required"
!endif
!ifndef SRC
  !error "SRC (the folder with the exes and README.md) is required"
!endif
!ifndef OUT
  !define OUT "Kraxwire-${VERSION}-setup.exe"
!endif
!ifndef ICON
  !define ICON "..\..\crates\kraxwire\assets\kraxwire.ico"
!endif
!ifndef SIDE_IMAGE
  !define SIDE_IMAGE "wizard.bmp"
!endif
!ifndef HOMEPAGE
  !define HOMEPAGE "https://kraxwire.kruxsys.com"
!endif

Unicode true
Target amd64-unicode
SetCompressor /SOLID lzma
RequestExecutionLevel admin
ManifestDPIAware true
; A file that cannot be written stops the installation (and .onInstFailed restores the old files)
; instead of leaving a mix of versions.
AllowSkipFiles off

!define APP "Kraxwire"
!define UNINST_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\Kraxwire"
!define SVC "KraxwireSvc"
!define SVC_KEY "SYSTEM\CurrentControlSet\Services\KraxwireSvc"
!define SETUP_MUTEX "Global\KraxwireSetup"
!define GUI_TASK "Kraxwire GUI"
!define UPDATE_TASK "Kraxwire update"

Name "${APP}"
OutFile "${OUT}"
InstallDir "$PROGRAMFILES64\Kraxwire"
BrandingText "${APP} ${VERSION} · KruxSYS"
Caption "${APP} ${VERSION} setup"
UninstallCaption "${APP} uninstall"
Icon "${ICON}"
UninstallIcon "${ICON}"
ShowInstDetails show
ShowUninstDetails show

VIProductVersion "${VERSION}.0"
VIAddVersionKey "ProductName" "${APP}"
VIAddVersionKey "CompanyName" "KruxSYS"
VIAddVersionKey "FileDescription" "${APP} setup"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "ProductVersion" "${VERSION}"
VIAddVersionKey "LegalCopyright" "${U+00A9} 2026 KruxSYS. Kraxwire is MIT licensed"

!include "MUI2.nsh"
!include "FileFunc.nsh"
!include "LogicLib.nsh"
!include "x64.nsh"
!include "WinVer.nsh"
!include "WordFunc.nsh"
!include "StrFunc.nsh"
${StrLoc}

!define MUI_ICON "${ICON}"
!define MUI_UNICON "${ICON}"
!define MUI_ABORTWARNING
!define MUI_WELCOMEFINISHPAGE_BITMAP "${SIDE_IMAGE}"
!define MUI_UNWELCOMEFINISHPAGE_BITMAP "${SIDE_IMAGE}"
!define MUI_COMPONENTSPAGE_NODESC
!define MUI_WELCOMEPAGE_TEXT "This installs Kraxwire ${VERSION}, the network monitor and per-app firewall for Windows by KruxSYS: the service, the app, a Start-menu entry and, if you like, automatic updates.$\r$\n$\r$\nIf Kraxwire is already installed it is upgraded in place: your rules, history and settings are kept.$\r$\n$\r$\nClick Next to continue."
!define MUI_FINISHPAGE_RUN
!define MUI_FINISHPAGE_RUN_TEXT "Start Kraxwire"
!define MUI_FINISHPAGE_RUN_FUNCTION LaunchGui
!define MUI_FINISHPAGE_LINK "kraxwire.kruxsys.com"
!define MUI_FINISHPAGE_LINK_LOCATION "${HOMEPAGE}"

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_COMPONENTS
!define MUI_PAGE_CUSTOMFUNCTION_PRE SkipDirOnUpgrade
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_COMPONENTS
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "English"

Var Upgrade         ; "1" when an existing installation was found
Var FromLegacy      ; "1" for a 1.0.x install (no Apps & features entry)
Var GuiWasRunning
Var IsSystem        ; "1" when running as LocalSystem (the updater's scheduled task)
Var SiteArg
Var LogFile
Var Backup          ; "1" once the old exes are in $PLUGINSDIR\rollback
Var Secured         ; "1" once kraxwire-update --configure secured the data folders
Var DataDir

; ------------------------------------------------------------------------------------- logging

; Every step goes to the details view and to $PLUGINSDIR\setup.log, which ends up in
; %ProgramData%\Kraxwire\logs\setup.log (or %TEMP%\kraxwire-setup.log, see SaveLog).
!macro LOG MSG
  DetailPrint "${MSG}"
  FileWrite $LogFile "${MSG}$\r$\n"
!macroend
!define LOG "!insertmacro LOG"

Function SaveLog
  FileClose $LogFile
  ${If} $Secured == 1
    Delete "$DataDir\logs\setup.log"
    CopyFiles /SILENT "$PLUGINSDIR\setup.log" "$DataDir\logs\setup.log"
  ${Else}
    ; The data folders were not secured in this run: never write into them as administrator.
    Delete "$TEMP\kraxwire-setup.log"
    CopyFiles /SILENT "$PLUGINSDIR\setup.log" "$TEMP\kraxwire-setup.log"
  ${EndIf}
FunctionEnd

; Runs a command line, logs its output, leaves the exit code in $0.
!macro RUN CMD
  nsExec::ExecToStack `${CMD}`
  Pop $0
  Pop $1
  FileWrite $LogFile `> ${CMD}$\r$\n$1`
  FileWrite $LogFile "  (exit $0)$\r$\n"
!macroend
!define RUN "!insertmacro RUN"

; ------------------------------------------------------------------------------------- files

; Every file the package writes into $INSTDIR. An existing one must open for writing; one that is
; in use (a running image) is renamed to <name>.old-kraxwire, which Windows allows. $R8 counts the
; files that could be neither written nor moved aside, $R7 names the first.
!macro CheckFile NAME
  ${If} ${FileExists} "$INSTDIR\${NAME}"
    ClearErrors
    FileOpen $2 "$INSTDIR\${NAME}" a
    ${If} ${Errors}
      Delete "$INSTDIR\${NAME}.old-kraxwire"
      ClearErrors
      Rename "$INSTDIR\${NAME}" "$INSTDIR\${NAME}.old-kraxwire"
      ${If} ${Errors}
        IntOp $R8 $R8 + 1
        ${If} $R7 == ""
          StrCpy $R7 "${NAME}"
        ${EndIf}
      ${Else}
        ${LOG} "${NAME} is in use; moved aside to ${NAME}.old-kraxwire"
      ${EndIf}
    ${Else}
      FileClose $2
    ${EndIf}
  ${EndIf}
!macroend

Function CheckAllFiles
  StrCpy $R8 0
  StrCpy $R7 ""
  !insertmacro CheckFile "kraxwire.exe"
  !insertmacro CheckFile "kraxwire-service.exe"
  !insertmacro CheckFile "kraxctl.exe"
  !insertmacro CheckFile "kraxwire-update.exe"
  !insertmacro CheckFile "uninstall.exe"
  !insertmacro CheckFile "README.md"
FunctionEnd

; Put the moved-aside files back (nothing was copied yet).
!macro UnmoveFile NAME
  ${If} ${FileExists} "$INSTDIR\${NAME}.old-kraxwire"
  ${AndIfNot} ${FileExists} "$INSTDIR\${NAME}"
    Rename "$INSTDIR\${NAME}.old-kraxwire" "$INSTDIR\${NAME}"
  ${EndIf}
!macroend

!macro BackupFile NAME
  ${If} ${FileExists} "$INSTDIR\${NAME}"
    CopyFiles /SILENT "$INSTDIR\${NAME}" "$PLUGINSDIR\rollback"
  ${EndIf}
!macroend

; Put the previous version's files back: a moved-aside original is renamed back over the new
; file, anything else comes from $PLUGINSDIR\rollback.
!macro RestoreFile NAME
  ${If} ${FileExists} "$INSTDIR\${NAME}.old-kraxwire"
    Delete "$INSTDIR\${NAME}"
    Rename "$INSTDIR\${NAME}.old-kraxwire" "$INSTDIR\${NAME}"
  ${ElseIf} ${FileExists} "$PLUGINSDIR\rollback\${NAME}"
    CopyFiles /SILENT "$PLUGINSDIR\rollback\${NAME}" "$INSTDIR"
  ${EndIf}
!macroend

Function RestoreAll
  !insertmacro RestoreFile "kraxwire.exe"
  !insertmacro RestoreFile "kraxwire-service.exe"
  !insertmacro RestoreFile "kraxctl.exe"
  !insertmacro RestoreFile "kraxwire-update.exe"
FunctionEnd

Function UnmoveAll
  !insertmacro UnmoveFile "kraxwire.exe"
  !insertmacro UnmoveFile "kraxwire-service.exe"
  !insertmacro UnmoveFile "kraxctl.exe"
  !insertmacro UnmoveFile "kraxwire-update.exe"
  !insertmacro UnmoveFile "uninstall.exe"
  !insertmacro UnmoveFile "README.md"
FunctionEnd

; $R6 = 1 once the service is STOPPED (or not installed); polls sc query for up to 90 s.
Function WaitServiceStopped
  StrCpy $R6 0
  StrCpy $R9 0
  ${Do}
    nsExec::ExecToStack `"$SYSDIR\sc.exe" query ${SVC}`
    Pop $0
    Pop $1
    ${If} $0 == 1060
      StrCpy $R6 1
      ${Break}
    ${EndIf}
    ${StrLoc} $2 $1 "STOPPED" ">"
    ${If} $2 != ""
      StrCpy $R6 1
      ${Break}
    ${EndIf}
    IntOp $R9 $R9 + 1
    ${If} $R9 > 90
      ${Break}
    ${EndIf}
    Sleep 1000
  ${Loop}
  ${LOG} "Service state after stop: stopped=$R6 (waited $R9 s)."
FunctionEnd

; Start the old service and GUI again after a refusal (the old files are untouched).
Function RestartOld
  ${If} ${FileExists} "$INSTDIR\kraxwire-service.exe"
    ${RUN} `"$INSTDIR\kraxwire-service.exe" start`
  ${EndIf}
  Call RelaunchGui
FunctionEnd

Function RelaunchGui
  ${If} $GuiWasRunning == 1
    ${RUN} `"$SYSDIR\schtasks.exe" /Run /TN "${GUI_TASK}"`
    ${If} $0 != 0
      ${LOG} "The app was running before; it starts again at the next logon (no '${GUI_TASK}' task to start it now)."
    ${Else}
      ${LOG} "Started the app again in the user's session ('${GUI_TASK}')."
    ${EndIf}
  ${EndIf}
FunctionEnd

; The service failed with the new files: put the previous version back (upgrade) or remove what was
; installed (first install). Exit code 4.
Function RollBack
  ${LOG} "The new service did not start; rolling back."
  ${RUN} `"$INSTDIR\kraxwire-service.exe" stop`
  ${If} $Backup == 1
    Call RestoreAll
    ${RUN} `"$INSTDIR\kraxwire-service.exe" install`
    ${RUN} `"$INSTDIR\kraxwire-service.exe" start`
    ${LOG} "Restored the previous version (service start exit $0)."
    Call RelaunchGui
  ${Else}
    ${RUN} `"$INSTDIR\kraxwire-service.exe" uninstall`
    Delete "$INSTDIR\kraxwire.exe"
    Delete "$INSTDIR\kraxwire-service.exe"
    Delete "$INSTDIR\kraxctl.exe"
    Delete "$INSTDIR\kraxwire-update.exe"
    Delete "$INSTDIR\README.md"
    Delete "$INSTDIR\uninstall.exe"
    RMDir "$INSTDIR"
    ${LOG} "Removed the new installation; nothing is left installed."
  ${EndIf}
  Call SaveLog
  ${IfNot} ${Silent}
    MessageBox MB_ICONSTOP "The Kraxwire service did not start, so Kraxwire ${VERSION} was not installed. See %ProgramData%\Kraxwire\logs\setup.log."
  ${EndIf}
  SetErrorLevel 4
  Quit
FunctionEnd

; ------------------------------------------------------------------------------------- install

Section "Kraxwire (service and app)" SecMain
  SectionIn RO
  ${GetParameters} $R0
  ClearErrors
  ${GetOptions} $R0 "/UPDATE" $0
  ${IfNot} ${Errors}
    ${LOG} "Run by kraxwire-update.exe."
  ${EndIf}
  ${If} $Upgrade == 1
    ${LOG} "Upgrading the Kraxwire installation in $INSTDIR to ${VERSION}."
  ${Else}
    ${LOG} "Installing Kraxwire ${VERSION} to $INSTDIR."
  ${EndIf}

  ; --- stop the app and the service
  StrCpy $GuiWasRunning 0
  ${RUN} `"$SYSDIR\taskkill.exe" /F /IM kraxwire.exe`
  ${If} $0 == 0
    StrCpy $GuiWasRunning 1
    ${LOG} "Closed the running app."
  ${EndIf}
  ${RUN} `"$SYSDIR\taskkill.exe" /F /IM kraxctl.exe`
  ${If} ${FileExists} "$INSTDIR\kraxwire-service.exe"
    ${RUN} `"$INSTDIR\kraxwire-service.exe" stop`
  ${Else}
    ${RUN} `"$SYSDIR\sc.exe" stop ${SVC}`
  ${EndIf}
  ; kraxwire-service stop gives up after 20 s, but a busy service can take longer (seen: ~40 s on
  ; the 1.0.1 -> 1.1.0 VM upgrade): wait for STOPPED before touching any file.
  Call WaitServiceStopped
  ${If} $R6 != 1
    ${LOG} "The service ${SVC} did not stop within 90 s; nothing was changed."
    Call RestartOld
    Call SaveLog
    ${IfNot} ${Silent}
      MessageBox MB_ICONSTOP "The Kraxwire service did not stop, so Kraxwire ${VERSION} could not be installed. Nothing was changed. Restart Windows and run the setup again."
    ${EndIf}
    SetErrorLevel 3
    Quit
  ${EndIf}
  ; The service process ends a moment after it reports Stopped.
  Sleep 1500

  ; --- every file must be replaceable before anything is written
  Call CheckAllFiles
  ${If} $R8 > 0
    Sleep 3000
    Call CheckAllFiles
  ${EndIf}
  ${If} $R8 > 0
    ${LOG} "$R7 is in use by another program and cannot be replaced; nothing was changed."
    Call UnmoveAll
    Call RestartOld
    Call SaveLog
    ${IfNot} ${Silent}
      MessageBox MB_ICONSTOP "$R7 is in use by another program, so Kraxwire ${VERSION} could not be installed. Nothing was changed. Close the program (or restart Windows) and run the setup again."
    ${EndIf}
    SetErrorLevel 3
    Quit
  ${EndIf}

  ; --- keep the old exes for a rollback (a moved-aside original is its own backup)
  StrCpy $Backup 0
  ${If} $Upgrade == 1
    CreateDirectory "$PLUGINSDIR\rollback"
    !insertmacro BackupFile "kraxwire.exe"
    !insertmacro BackupFile "kraxwire-service.exe"
    !insertmacro BackupFile "kraxctl.exe"
    !insertmacro BackupFile "kraxwire-update.exe"
    StrCpy $Backup 1
  ${EndIf}

  ; --- copy
  SetOutPath "$INSTDIR"
  SetOverwrite on
  File "${SRC}\kraxwire.exe"
  File "${SRC}\kraxwire-service.exe"
  File "${SRC}\kraxctl.exe"
  File "${SRC}\kraxwire-update.exe"
  File "${SRC}\README.md"
  WriteUninstaller "$INSTDIR\uninstall.exe"
  ${LOG} "Copied the files."

  ; --- service: create or re-point it at this folder, start it, check its version
  ${RUN} `"$INSTDIR\kraxwire-service.exe" install`
  ${If} $0 != 0
    Call RollBack
  ${EndIf}
  ${RUN} `"$INSTDIR\kraxwire-service.exe" start`
  ${If} $0 != 0
    Call RollBack
  ${EndIf}
  ${RUN} `"$INSTDIR\kraxwire-service.exe" status`
  ${StrLoc} $2 $1 "service ${VERSION} " ">"
  ${If} $2 == ""
    ${LOG} "The running service does not report version ${VERSION}."
    Call RollBack
  ${EndIf}
  ${LOG} "The service ${SVC} is running version ${VERSION}."
  ; The 1.0.x package's scripts and extras (install.ps1 and friends) are gone in 1.1.0 (removed only now, so a rollback leaves them).
  Delete "$INSTDIR\install.ps1"
  Delete "$INSTDIR\install.cmd"
  Delete "$INSTDIR\uninstall.ps1"
  Delete "$INSTDIR\uninstall.cmd"
  Delete "$INSTDIR\kraxwire-update.ps1"
  Delete "$INSTDIR\SHA256SUMS.txt"
  Delete "$INSTDIR\TESTING.md"

  ; --- updater configuration: secures %ProgramData%\Kraxwire\updates and \logs, writes updater.json
  ${If} $SiteArg != ""
    ${RUN} `"$INSTDIR\kraxwire-update.exe" --configure --site "$SiteArg"`
  ${Else}
    ${RUN} `"$INSTDIR\kraxwire-update.exe" --configure`
  ${EndIf}
  ${If} $0 == 0
    StrCpy $Secured 1
    ${LOG} "Updater configured: $1"
  ${Else}
    ${LOG} "Warning: the updater could not be configured (exit $0); updates use the built-in site."
  ${EndIf}

  ; --- Start menu and Apps & features
  SetShellVarContext all
  CreateShortCut "$SMPROGRAMS\Kraxwire.lnk" "$INSTDIR\kraxwire.exe" "" "$INSTDIR\kraxwire.exe" 0 SW_SHOWNORMAL "" "Kraxwire network monitor and firewall"
  WriteRegStr HKLM "${UNINST_KEY}" "DisplayName" "${APP}"
  WriteRegStr HKLM "${UNINST_KEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKLM "${UNINST_KEY}" "Publisher" "KruxSYS"
  WriteRegStr HKLM "${UNINST_KEY}" "DisplayIcon" "$INSTDIR\kraxwire.exe,0"
  WriteRegStr HKLM "${UNINST_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "${UNINST_KEY}" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegStr HKLM "${UNINST_KEY}" "QuietUninstallString" '"$INSTDIR\uninstall.exe" /S'
  WriteRegStr HKLM "${UNINST_KEY}" "URLInfoAbout" "${HOMEPAGE}"
  WriteRegStr HKLM "${UNINST_KEY}" "HelpLink" "${HOMEPAGE}/docs"
  WriteRegDWORD HKLM "${UNINST_KEY}" "NoModify" 1
  WriteRegDWORD HKLM "${UNINST_KEY}" "NoRepair" 1
  ${GetSize} "$INSTDIR" "/S=0K" $0 $1 $2
  IntFmt $0 "0x%08X" $0
  WriteRegDWORD HKLM "${UNINST_KEY}" "EstimatedSize" "$0"
  ${LOG} "Registered Kraxwire ${VERSION} in Apps & features and the Start menu."
SectionEnd

Section "Start Kraxwire at logon (minimised to the tray)" SecAutostart
  ; An existing task already runs "$INSTDIR\kraxwire.exe" (the folder of an installation never
  ; changes): it is left as it is.
  nsExec::ExecToStack `"$SYSDIR\schtasks.exe" /Query /TN "${GUI_TASK}"`
  Pop $0
  Pop $1
  ${If} $0 == 0
    ${LOG} "Kept the logon task '${GUI_TASK}'."
  ${ElseIf} $IsSystem == 1
    ; As SYSTEM (the updater) a logon task would run in session 0, never on the desktop.
    ${LOG} "Not creating '${GUI_TASK}' as SYSTEM; the Settings page can switch it on."
  ${Else}
    ${RUN} `"$SYSDIR\schtasks.exe" /Create /F /TN "${GUI_TASK}" /SC ONLOGON /RL HIGHEST /TR "\"$INSTDIR\kraxwire.exe\" --minimized"`
    ${If} $0 == 0
      ${LOG} "Registered the logon task '${GUI_TASK}'."
    ${Else}
      ${LOG} "Warning: could not register '${GUI_TASK}' (exit $0)."
    ${EndIf}
  ${EndIf}
SectionEnd

Section "Check for updates daily" SecUpdate
  ; Left alone when it exists: it may be the very task running this setup.
  nsExec::ExecToStack `"$SYSDIR\schtasks.exe" /Query /TN "${UPDATE_TASK}"`
  Pop $0
  Pop $1
  ${If} $0 == 0
    ${LOG} "Kept the scheduled task '${UPDATE_TASK}'."
  ${Else}
    ${RUN} `"$SYSDIR\schtasks.exe" /Create /F /TN "${UPDATE_TASK}" /RU SYSTEM /RL HIGHEST /SC DAILY /ST 10:00 /TR "\"$INSTDIR\kraxwire-update.exe\" --scheduled"`
    ${If} $0 == 0
      ${LOG} "Registered the daily task '${UPDATE_TASK}' (SYSTEM, 10:00)."
    ${Else}
      ${LOG} "Warning: could not register '${UPDATE_TASK}' (exit $0)."
    ${EndIf}
  ${EndIf}
SectionEnd

Section "-Finish"
  ; Leftovers of in-use files (deleted now if nothing holds them any more; the updater deletes
  ; the rest at its next run).
  Delete "$INSTDIR\*.old-kraxwire"
  ${If} ${Silent}
    Call RelaunchGui
  ${EndIf}
  ${If} $SiteArg != ""
    ${LOG} "Kraxwire ${VERSION} is installed in $INSTDIR. Updates from $SiteArg."
  ${Else}
    ${LOG} "Kraxwire ${VERSION} is installed in $INSTDIR. Website: ${HOMEPAGE}"
  ${EndIf}
  Call SaveLog
SectionEnd

; ------------------------------------------------------------------------------------- init

Function .onInit
  SetRegView 64
  ReadEnvStr $DataDir "ProgramData"
  ${If} $DataDir == ""
    StrCpy $DataDir "C:\ProgramData"
  ${EndIf}
  StrCpy $DataDir "$DataDir\Kraxwire"
  InitPluginsDir
  FileOpen $LogFile "$PLUGINSDIR\setup.log" w
  ${GetTime} "" "L" $0 $1 $2 $3 $4 $5 $6
  FileWrite $LogFile "Kraxwire ${VERSION} setup, $2-$1-$0 $4:$5:$6$\r$\n"

  ${IfNot} ${RunningX64}
    MessageBox MB_ICONSTOP "Kraxwire needs 64-bit Windows 10 or 11." /SD IDOK
    SetErrorLevel 2
    Quit
  ${EndIf}
  ${IfNot} ${AtLeastWin10}
    MessageBox MB_ICONSTOP "Kraxwire needs Windows 10 or 11 (64-bit)." /SD IDOK
    SetErrorLevel 2
    Quit
  ${EndIf}
  UserInfo::GetAccountType
  Pop $0
  ${If} $0 != "Admin"
    MessageBox MB_ICONSTOP "Installing Kraxwire needs administrator rights." /SD IDOK
    SetErrorLevel 2
    Quit
  ${EndIf}
  ; One setup at a time (kraxwire-update.exe also checks this mutex before it starts one).
  System::Call 'kernel32::CreateMutexW(p 0, i 1, w "${SETUP_MUTEX}") p .r0 ?e'
  Pop $1
  ${If} $1 == 183
    MessageBox MB_ICONSTOP "Another Kraxwire setup is running." /SD IDOK
    SetErrorLevel 2
    Quit
  ${EndIf}
  UserInfo::GetName
  Pop $0
  StrCpy $IsSystem 0
  ${If} $0 == "SYSTEM"
    StrCpy $IsSystem 1
  ${EndIf}

  ${GetParameters} $R0
  ; /SITE=<url>: GetOptions splits at "/", so the URL's "//" would end the value; take everything
  ; up to the next space by hand (quotes allowed).
  StrCpy $SiteArg ""
  ${StrLoc} $0 $R0 "/SITE=" ">"
  ${If} $0 != ""
    IntOp $0 $0 + 6
    StrCpy $1 $R0 "" $0
    StrCpy $2 $1 1
    ${If} $2 == '"'
      StrCpy $1 $1 "" 1
      ${WordFind} $1 '"' "+1" $SiteArg
    ${Else}
      ${WordFind} $1 " " "+1" $SiteArg
    ${EndIf}
  ${EndIf}

  ; --- an existing installation: Apps & features entry, else the service's ImagePath (1.0.x,
  ; installed by install.ps1), else the default folder.
  StrCpy $Upgrade 0
  StrCpy $FromLegacy 0
  ReadRegStr $0 HKLM "${UNINST_KEY}" "InstallLocation"
  ${If} $0 != ""
  ${AndIf} ${FileExists} "$0\kraxwire-service.exe"
    StrCpy $INSTDIR $0
    StrCpy $Upgrade 1
  ${Else}
    ReadRegStr $0 HKLM "${SVC_KEY}" "ImagePath"
    ${If} $0 != ""
      StrCpy $1 $0 1
      ${If} $1 == '"'
        StrCpy $0 $0 "" 1
        ${WordFind} $0 '"' "+1" $0
      ${Else}
        ${WordFind} $0 " --service" "+1" $0
      ${EndIf}
      ${GetParent} $0 $2
      ${If} ${FileExists} "$2\kraxwire-service.exe"
        StrCpy $INSTDIR $2
        StrCpy $Upgrade 1
        StrCpy $FromLegacy 1
      ${EndIf}
    ${EndIf}
    ${If} $Upgrade == 0
    ${AndIf} ${FileExists} "$PROGRAMFILES64\Kraxwire\kraxwire-service.exe"
      StrCpy $INSTDIR "$PROGRAMFILES64\Kraxwire"
      StrCpy $Upgrade 1
      StrCpy $FromLegacy 1
    ${EndIf}
  ${EndIf}

  ; --- the two options. An upgrade keeps what is there (a task the user deleted stays deleted);
  ; a 1.0.x upgrade gets the update task it never had.
  ${If} $Upgrade == 1
    nsExec::ExecToStack `"$SYSDIR\schtasks.exe" /Query /TN "${GUI_TASK}"`
    Pop $0
    Pop $1
    ${If} $0 != 0
      SectionSetFlags ${SecAutostart} 0
    ${EndIf}
    ${If} $FromLegacy == 0
      nsExec::ExecToStack `"$SYSDIR\schtasks.exe" /Query /TN "${UPDATE_TASK}"`
      Pop $0
      Pop $1
      ${If} $0 != 0
        SectionSetFlags ${SecUpdate} 0
      ${EndIf}
    ${EndIf}
  ${EndIf}
  ClearErrors
  ${GetOptions} $R0 "/NOAUTOSTART" $0
  ${IfNot} ${Errors}
    SectionSetFlags ${SecAutostart} 0
  ${EndIf}
  ClearErrors
  ${GetOptions} $R0 "/NOUPDATETASK" $0
  ${IfNot} ${Errors}
    SectionSetFlags ${SecUpdate} 0
  ${EndIf}

  FileWrite $LogFile "parameters: $R0$\r$\nfolder: $INSTDIR (upgrade $Upgrade, from 1.0.x $FromLegacy, as SYSTEM $IsSystem)$\r$\n"
FunctionEnd

Function SkipDirOnUpgrade
  ${If} $Upgrade == 1
    Abort
  ${EndIf}
FunctionEnd

; A file could not be written after all (AllowSkipFiles off stops the installation).
Function .onInstFailed
  ${LOG} "A file could not be written; restoring the previous files."
  ${If} $Backup == 1
    Call RestoreAll
    Call RestartOld
  ${EndIf}
  Call SaveLog
  SetErrorLevel 3
FunctionEnd

; Finish page "Start Kraxwire": open the window (the logon task would start it minimised to the
; tray, which looks like nothing happened). The setup is elevated, and so is the app it starts, as
; the logon task would start it.
Function LaunchGui
  Exec '"$INSTDIR\kraxwire.exe"'
FunctionEnd

; ------------------------------------------------------------------------------------- uninstall

Section "un.Kraxwire (service, app, tasks)" UnSecMain
  SectionIn RO
  nsExec::ExecToLog `"$SYSDIR\taskkill.exe" /F /IM kraxwire.exe`
  nsExec::ExecToLog `"$SYSDIR\taskkill.exe" /F /IM kraxctl.exe`
  ; Stops the service, deletes every Kraxwire WFP filter, the sublayer and the provider, and the service.
  ${If} ${FileExists} "$INSTDIR\kraxwire-service.exe"
    nsExec::ExecToLog `"$INSTDIR\kraxwire-service.exe" uninstall`
    nsExec::ExecToLog `"$INSTDIR\kraxwire-service.exe" wfp-cleanup`
  ${Else}
    nsExec::ExecToLog `"$SYSDIR\sc.exe" stop ${SVC}`
    nsExec::ExecToLog `"$SYSDIR\sc.exe" delete ${SVC}`
  ${EndIf}
  nsExec::ExecToLog `"$SYSDIR\schtasks.exe" /Delete /F /TN "${GUI_TASK}"`
  nsExec::ExecToLog `"$SYSDIR\schtasks.exe" /Delete /F /TN "${UPDATE_TASK}"`
  SetShellVarContext all
  Delete "$SMPROGRAMS\Kraxwire.lnk"
  DeleteRegKey HKLM "${UNINST_KEY}"
  Delete "$INSTDIR\kraxwire.exe"
  Delete "$INSTDIR\kraxwire-service.exe"
  Delete "$INSTDIR\kraxctl.exe"
  Delete "$INSTDIR\kraxwire-update.exe"
  Delete "$INSTDIR\README.md"
  Delete "$INSTDIR\*.old-kraxwire"
  Delete "$INSTDIR\uninstall.exe"
  RMDir "$INSTDIR"
  ; Downloads of the updater (never user data).
  RMDir /r "$DataDir\updates"
  nsExec::ExecToStack `"$SYSDIR\sc.exe" query ${SVC}`
  Pop $0
  Pop $1
  ${If} $0 == 1060
    DetailPrint "Kraxwire is uninstalled: no service, no WFP filters left."
  ${Else}
    DetailPrint "The service ${SVC} is still registered (sc query exit $0)."
    SetErrorLevel 1
  ${EndIf}
SectionEnd

Section /o "un.Also delete my Kraxwire data (rules, history, settings, logs)" UnSecData
  ${If} ${FileExists} "$DataDir\*.*"
    RMDir /r "$DataDir"
    DetailPrint "Deleted $DataDir."
  ${EndIf}
SectionEnd

Section "-un.Report"
  ${IfNot} ${SectionIsSelected} ${UnSecData}
  ${AndIf} ${FileExists} "$DataDir\*.*"
    DetailPrint "Kept your data in $DataDir."
  ${EndIf}
SectionEnd

Function un.onInit
  SetRegView 64
  UserInfo::GetAccountType
  Pop $0
  ${If} $0 != "Admin"
    MessageBox MB_ICONSTOP "Removing Kraxwire needs administrator rights." /SD IDOK
    SetErrorLevel 2
    Quit
  ${EndIf}
  ReadEnvStr $DataDir "ProgramData"
  ${If} $DataDir == ""
    StrCpy $DataDir "C:\ProgramData"
  ${EndIf}
  StrCpy $DataDir "$DataDir\Kraxwire"
  ${GetParameters} $R0
  ClearErrors
  ${GetOptions} $R0 "/PURGE" $0
  ${IfNot} ${Errors}
    SectionSetFlags ${UnSecData} ${SF_SELECTED}
  ${EndIf}
FunctionEnd
