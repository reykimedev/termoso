; NSIS installer hooks for Labterm (bundle > windows > nsis > installerHooks).
;
; The stock "Run Labterm" action on the finish page calls
; nsis_tauri_utils::RunAsUser, which for a per-user (non-elevated) install is a
; plain ShellExecuteW on the installer's UI thread. Starting a freshly
; written, unsigned exe makes Windows scan it before the call returns, so the
; Finish click freezes the installer ("Not responding") until that is done.
; Handing the start to explorer.exe returns at once; explorer starts the app
; as the signed-in user, which is also what RunAsUser does when elevated.
;
; This file is included before the template's defines, so anything that needs
; ${MAINBINARYNAME} lives inside the macro below, which the template inserts
; after them.
!macro NSIS_HOOK_PREFINISHPAGE
  !undef MUI_FINISHPAGE_RUN_FUNCTION
  !define MUI_FINISHPAGE_RUN_FUNCTION LabtermRunMainBinary

  Function LabtermRunMainBinary
    Exec '"$WINDIR\explorer.exe" "$INSTDIR\${MAINBINARYNAME}.exe"'
  FunctionEnd
!macroend
