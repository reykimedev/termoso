; NSIS installer hooks for Labterm (bundle > windows > nsis > installerHooks).
;
; Tauri starts the app after installing with nsis_tauri_utils::RunAsUser:
; from the finish page ("Run Labterm") and, for in-app updates, from
; .onInstSuccess (the updater passes /P /UPDATE /R). For a per-user
; (non-elevated) install that is a plain ShellExecuteW on the installer's UI
; thread, and starting a freshly written, unsigned exe makes Windows scan it
; before the call returns, so the installer freezes ("Not responding") on its
; last page until that is done. Handing the start to explorer.exe returns at
; once; explorer starts the app as the signed-in user, which is also what
; RunAsUser does when elevated.
;
; This file is included before the template's defines, so anything that needs
; ${MAINBINARYNAME} lives inside the macros below, which the template inserts
; after them.

!macro NSIS_HOOK_PREFINISHPAGE
  !undef MUI_FINISHPAGE_RUN_FUNCTION
  !define MUI_FINISHPAGE_RUN_FUNCTION LabtermRunMainBinary

  Function LabtermRunMainBinary
    Exec '"$WINDIR\explorer.exe" "$INSTDIR\${MAINBINARYNAME}.exe"'
  FunctionEnd
!macroend

; Passive and silent installs (the updater) skip the finish page; with /R the
; template restarts the app in .onInstSuccess. Restart it here instead and drop
; /R from $CMDLINE, so .onInstSuccess finds none and does not block. explorer.exe
; cannot pass arguments, so when the updater forwards some (/ARGS ...) the stock
; restart stays. This is the last step of the install section.
!macro NSIS_HOOK_POSTINSTALL
  ${If} $PassiveMode = 1
  ${OrIf} ${Silent}
    Push $0
    ClearErrors
    ${GetOptions} $CMDLINE "/R" $0
    ${IfNot} ${Errors}
      ClearErrors
      ${GetOptions} $CMDLINE "/ARGS" $0
      ${If} ${Errors}
      ${OrIf} $0 == ""
        Exec '"$WINDIR\explorer.exe" "$INSTDIR\${MAINBINARYNAME}.exe"'
        StrCpy $CMDLINE '"$EXEPATH"'
      ${EndIf}
    ${EndIf}
    Pop $0
  ${EndIf}
!macroend
