Unicode true
ManifestDPIAware true
RequestExecutionLevel admin
SetCompressor /SOLID lzma
SetCompressorDictSize 16
CRCCheck force
!include MUI2.nsh
!include x64.nsh

!define APP "NetBridge"
!define ARP "Software\Microsoft\Windows\CurrentVersion\Uninstall\LyNetbridge"
!define HOME "https://github.com/lybluers/LyNetbridge"
Name "${APP}"
Caption "安装 NetBridge Windows 客户端"
UninstallCaption "卸载 NetBridge Windows 客户端"
BrandingText "NetBridge  v${VERSION}  ·  x64"
OutFile "${SETUP_FILE}"
InstallDir "$PROGRAMFILES64\NetBridge"
VIProductVersion "${FILE_VERSION}"
VIAddVersionKey "ProductName" "NetBridge"
VIAddVersionKey "FileDescription" "NetBridge Windows 客户端安装程序"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "ProductVersion" "${VERSION}"
VIAddVersionKey "LegalCopyright" "NetBridge contributors"

!define MUI_ICON "NetBridge.ico"
!define MUI_UNICON "NetBridge.ico"
!define MUI_WELCOMEFINISHPAGE_BITMAP "wizard.bmp"
!define MUI_UNWELCOMEFINISHPAGE_BITMAP "wizard.bmp"
!define MUI_ABORTWARNING
!define MUI_WELCOMEPAGE_TITLE "安装 NetBridge 客户端"
!define MUI_WELCOMEPAGE_TEXT "连接两台电脑，访问彼此共享的局域网设备。$\r$\n$\r$\n将安装客户端和所需的网络驱动文件，并在桌面和开始菜单中创建快捷方式。已保存的网络配置将保留。$\r$\n$\r$\n安装位置$\r$\n$INSTDIR"
!define MUI_PAGE_CUSTOMFUNCTION_SHOW ShowInstallButton
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_INSTFILES
!define MUI_FINISHPAGE_TITLE "NetBridge 已安装"
!define MUI_FINISHPAGE_TEXT "从桌面或开始菜单打开 NetBridge。$\r$\n$\r$\n首次加入时，请在两台电脑上填写相同的服务器地址和网络口令，并核对服务器指纹。$\r$\n$\r$\n如果正在使用免安装版，请先退出旧客户端。"
!define MUI_FINISHPAGE_RUN "$INSTDIR\netbridge.exe"
!define MUI_FINISHPAGE_RUN_TEXT "启动 NetBridge"
!define MUI_FINISHPAGE_RUN_NOTCHECKED
!insertmacro MUI_PAGE_FINISH
!define MUI_UNCONFIRMPAGE_TEXT_TOP "将移除 NetBridge 客户端和快捷方式，保留已加入的网络和本机身份。请先退出已安装的客户端。"
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_UNPAGE_FINISH
!insertmacro MUI_LANGUAGE "SimpChinese"

Function ShowInstallButton
    GetDlgItem $0 $HWNDPARENT 1
    SendMessage $0 ${WM_SETTEXT} 0 "STR:安装(&I)"
FunctionEnd

; Fixed machine-wide location: never act on an arbitrary /D or registry path.
!macro InitSetup
    ${IfNot} ${IsNativeAMD64}
        MessageBox MB_ICONSTOP|MB_OK "此安装程序需要 Windows x64（Intel 或 AMD）。" /SD IDOK
        SetErrorLevel 2
        Abort
    ${EndIf}
    SetShellVarContext all
    SetRegView 64
    StrCpy $INSTDIR "$PROGRAMFILES64\NetBridge"
    System::Call 'kernel32::CreateMutexW(p0, i0, w "Global\LyNetbridge.Client.Setup") p.r0 ?e'
    Pop $1
    ${If} $0 == 0
    ${OrIf} $1 == 183
        MessageBox MB_ICONSTOP|MB_OK "另一个安装或卸载程序正在运行，请稍后重试。" /SD IDOK
        SetErrorLevel 1618
        Abort
    ${EndIf}
!macroend

; Only check the installed copy. Do not terminate portable clients or other apps.
!macro RequireClosed
    IfFileExists "$INSTDIR\netbridge.exe" 0 closed
    ; Give Windows time to release an executable that has just exited.
    StrCpy $2 12
    retry:
    System::Call 'kernel32::CreateFileW(w "$INSTDIR\netbridge.exe", i 0x40000000, i 7, p 0, i 3, i 0x80, p 0) p.r1'
    ${If} $1 != -1
        System::Call 'kernel32::CloseHandle(p r1)'
        Goto closed
    ${EndIf}
    Sleep 150
    IntOp $2 $2 - 1
    IntCmp $2 0 blocked blocked retry
    blocked:
    MessageBox MB_OK|MB_ICONEXCLAMATION "无法更新客户端文件。请退出已安装的 NetBridge，再重新运行。" /SD IDOK
    SetErrorLevel 32
    Abort
    closed:
!macroend

Function .onInit
    !insertmacro InitSetup
    ReadRegStr $0 HKLM "${ARP}" "InstallLocation"
    ${If} $0 != "$INSTDIR"
        IfFileExists "$INSTDIR\*.*" occupied
        IfFileExists "$DESKTOP\NetBridge.lnk" occupied
        IfFileExists "$SMPROGRAMS\NetBridge.lnk" occupied
        Goto done
        occupied:
        MessageBox MB_OK|MB_ICONEXCLAMATION "安装目录或快捷方式已被占用。请先将原有的 NetBridge 文件移到其他位置。" /SD IDOK
        SetErrorLevel 183
        Abort
    ${EndIf}
    done:
FunctionEnd

Function un.onInit
    !insertmacro InitSetup
    ReadRegStr $0 HKLM "${ARP}" "InstallLocation"
    ${If} $0 != "$INSTDIR"
        MessageBox MB_ICONSTOP|MB_OK "没有找到匹配的 NetBridge 安装记录。未移除任何文件。" /SD IDOK
        SetErrorLevel 2
        Abort
    ${EndIf}
FunctionEnd

Section "NetBridge"
    !insertmacro RequireClosed
    SetOutPath "$INSTDIR"
    SetOverwrite on
    File "${PAYLOAD}\netbridge.exe"
    File "${PAYLOAD}\wintun.dll"
    File "..\wintun-LICENSE.txt"
    File "NetBridge.ico"
    SetOutPath "$INSTDIR\windivert"
    File "${PAYLOAD}\windivert\WinDivert.dll"
    ; An identical loaded driver may remain locked until reboot.
    SetOverwrite ifdiff
    File "${PAYLOAD}\windivert\WinDivert64.sys"
    SetOverwrite on
    File "${PAYLOAD}\windivert\LICENSE"
    File "${PAYLOAD}\windivert\README"
    File "${PAYLOAD}\windivert\CHANGELOG"
    File "${PAYLOAD}\windivert\ORIGIN.md"

    SetOutPath "$INSTDIR"
    ClearErrors
    WriteUninstaller "$INSTDIR\Uninstall.exe"
    WriteRegStr HKLM "${ARP}" "DisplayName" "NetBridge"
    WriteRegStr HKLM "${ARP}" "DisplayVersion" "${VERSION}"
    WriteRegStr HKLM "${ARP}" "Publisher" "NetBridge"
    WriteRegStr HKLM "${ARP}" "URLInfoAbout" "${HOME}"
    WriteRegStr HKLM "${ARP}" "DisplayIcon" "$INSTDIR\NetBridge.ico"
    WriteRegStr HKLM "${ARP}" "InstallLocation" "$INSTDIR"
    WriteRegStr HKLM "${ARP}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
    WriteRegStr HKLM "${ARP}" "QuietUninstallString" '"$INSTDIR\Uninstall.exe" /S'
    WriteRegDWORD HKLM "${ARP}" "NoModify" 1
    WriteRegDWORD HKLM "${ARP}" "NoRepair" 1
    CreateShortcut "$SMPROGRAMS\NetBridge.lnk" "$INSTDIR\netbridge.exe" "" "$INSTDIR\NetBridge.ico" 0
    CreateShortcut "$DESKTOP\NetBridge.lnk" "$INSTDIR\netbridge.exe" "" "$INSTDIR\NetBridge.ico" 0
    ${If} ${Errors}
        MessageBox MB_ICONSTOP|MB_OK "无法写入卸载记录或快捷方式，请检查权限后重新安装。" /SD IDOK
        SetErrorLevel 1
        Abort
    ${EndIf}
SectionEnd

Section "Uninstall"
    !insertmacro RequireClosed
    Delete "$DESKTOP\NetBridge.lnk"
    Delete "$SMPROGRAMS\NetBridge.lnk"
    Delete /REBOOTOK "$INSTDIR\netbridge.exe"
    Delete /REBOOTOK "$INSTDIR\wintun.dll"
    Delete "$INSTDIR\wintun-LICENSE.txt"
    Delete "$INSTDIR\NetBridge.ico"
    Delete /REBOOTOK "$INSTDIR\windivert\WinDivert.dll"
    Delete /REBOOTOK "$INSTDIR\windivert\WinDivert64.sys"
    Delete "$INSTDIR\windivert\LICENSE"
    Delete "$INSTDIR\windivert\README"
    Delete "$INSTDIR\windivert\CHANGELOG"
    Delete "$INSTDIR\windivert\ORIGIN.md"
    Delete "$INSTDIR\Uninstall.exe"
    DeleteRegKey HKLM "${ARP}"
    RMDir "$INSTDIR\windivert"
    RMDir "$INSTDIR"
SectionEnd
