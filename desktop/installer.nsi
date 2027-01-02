; ============================================================================
; Xianyu Hub Windows Desktop Local Edition — NSIS Unicode Installer Script
; ============================================================================
Unicode True
SetCompressor /SOLID lzma

!include "MUI2.nsh"
!include "FileFunc.nsh"

!ifndef APP_VERSION
  !define APP_VERSION "0.1.4"
!endif

!ifndef DIST_BIN_DIR
  !define DIST_BIN_DIR "."
!endif

!ifndef OUT_FILE
  !define OUT_FILE "XianyuHub-Setup-v${APP_VERSION}.exe"
!endif

!define APP_NAME "Xianyu Hub"
!define APP_PUBLISHER "Xianyu Hub"
!define APP_EXE "xianyu-hub-desktop.exe"
!define APP_CORE_EXE "xianyu-hub.exe"
!define UNINSTALL_REG_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\XianyuHub"

Name "${APP_NAME} v${APP_VERSION}（本地安装版）"
OutFile "${OUT_FILE}"
InstallDir "$LOCALAPPDATA\XianyuHub"
InstallDirRegKey HKCU "${UNINSTALL_REG_KEY}" "InstallLocation"
RequestExecutionLevel user
BrandingText "${APP_NAME} yu ·v${APP_VERSION}"

; ----------------------------------------------------------------------------
; Modern UI 2 Settings
; ----------------------------------------------------------------------------
!define MUI_ICON "app.ico"
!define MUI_UNICON "app.ico"
!define MUI_ABORTWARNING
!define MUI_WELCOMEPAGE_TITLE "欢迎安装 ${APP_NAME} 本地版"
!define MUI_WELCOMEPAGE_TEXT "本程序将把 ${APP_NAME} v${APP_VERSION} 安装到您的电脑。$\r$\n$\r$\n- 独立原生 Windows 桌面窗口运行，不弹出浏览器标签页；$\r$\n- 所有业务数据（账号、商品、卡密、订单）均加密保存在本机电脑；$\r$\n- 仅注册与登录认证连接中心服务器（需管理员邀请码），支持缺失工具一键安装。$\r$\n$\r$\n点击「下一步」继续安装。"
!define MUI_FINISHPAGE_RUN "$INSTDIR\${APP_EXE}"
!define MUI_FINISHPAGE_RUN_TEXT "立即启动 ${APP_NAME}"
!define MUI_FINISHPAGE_SHOWREADME "$INSTDIR\使用说明.txt"
!define MUI_FINISHPAGE_SHOWREADME_TEXT "查看使用说明"
!define MUI_FINISHPAGE_SHOWREADME_NOTCHECKED

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "SimpChinese"

; ----------------------------------------------------------------------------
; Install Section
; ----------------------------------------------------------------------------
Section "主程序与本地运行组件（必选）" SecCore
  SectionIn RO

  ; 升级/覆盖安装前先平滑终止正在运行的旧实例及其子进程（/T 级联结束本地 Sidecar）
  nsExec::ExecToStack 'taskkill /F /T /IM ${APP_EXE}'
  Pop $0
  Pop $1
  nsExec::ExecToStack 'taskkill /F /T /IM ${APP_CORE_EXE}'
  Pop $0
  Pop $1
  Sleep 500

  ; 彻底清理旧版本遗留的开始菜单目录与废弃的独立浏览器配置目录
  RMDir /r "$SMPROGRAMS\${APP_NAME}"
  Delete "$SMPROGRAMS\${APP_NAME}.lnk"
  Delete "$DESKTOP\${APP_NAME}.lnk"
  RMDir /r "$LOCALAPPDATA\XianyuHub\browser-profile"

  SetOutPath "$INSTDIR"
  File "${DIST_BIN_DIR}\${APP_CORE_EXE}"
  File "${DIST_BIN_DIR}\${APP_EXE}"
  !ifdef BUNDLE_WEBVIEW2_LOADER_DLL
    File "${DIST_BIN_DIR}\WebView2Loader.dll"
  !endif
  File "app.ico"
  File /oname=使用说明.txt "README-Windows.txt"

  SetOutPath "$INSTDIR\sidecar"
  File "..\sidecar\qr_sidecar.py"
  File "..\sidecar\requirements.txt"

  ; 重置工作目录到安装根目录，确保桌面与开始菜单快捷方式的「起始位置」正确
  SetOutPath "$INSTDIR"

  ; 仅创建单一干净的开始菜单快捷方式与桌面快捷方式，避免开始菜单出现多个重复图标
  CreateShortCut "$SMPROGRAMS\${APP_NAME}.lnk" "$INSTDIR\${APP_EXE}" "" "$INSTDIR\app.ico" 0
  CreateShortCut "$DESKTOP\${APP_NAME}.lnk" "$INSTDIR\${APP_EXE}" "" "$INSTDIR\app.ico" 0

  ; 生成卸载程序并写入 Windows「应用和功能」注册表
  WriteUninstaller "$INSTDIR\Uninstall.exe"

  ${GetSize} "$INSTDIR" "/S=0K" $0 $1 $2
  IntFmt $0 "0x%08X" $0

  WriteRegStr HKCU "${UNINSTALL_REG_KEY}" "DisplayName" "${APP_NAME}（本地安装版）"
  WriteRegStr HKCU "${UNINSTALL_REG_KEY}" "DisplayVersion" "${APP_VERSION}"
  WriteRegStr HKCU "${UNINSTALL_REG_KEY}" "Publisher" "${APP_PUBLISHER}"
  WriteRegStr HKCU "${UNINSTALL_REG_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${UNINSTALL_REG_KEY}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegStr HKCU "${UNINSTALL_REG_KEY}" "DisplayIcon" "$INSTDIR\app.ico,0"
  WriteRegDWORD HKCU "${UNINSTALL_REG_KEY}" "NoModify" 1
  WriteRegDWORD HKCU "${UNINSTALL_REG_KEY}" "NoRepair" 1
  WriteRegDWORD HKCU "${UNINSTALL_REG_KEY}" "EstimatedSize" "$0"

  ; 通知 Windows 资源管理器与开始菜单立即刷新图标缓存，显示最新蓝色小鱼图标
  System::Call 'shell32.dll::SHChangeNotify(i 0x08000000, i 0, p 0, p 0)'
SectionEnd

; ----------------------------------------------------------------------------
; Uninstall Section
; ----------------------------------------------------------------------------
Section "Uninstall"
  nsExec::ExecToStack 'taskkill /F /T /IM ${APP_EXE}'
  Pop $0
  Pop $1
  nsExec::ExecToStack 'taskkill /F /T /IM ${APP_CORE_EXE}'
  Pop $0
  Pop $1
  Sleep 500

  Delete "$DESKTOP\${APP_NAME}.lnk"
  Delete "$SMPROGRAMS\${APP_NAME}.lnk"
  RMDir /r "$SMPROGRAMS\${APP_NAME}"

  Delete "$INSTDIR\${APP_EXE}"
  Delete "$INSTDIR\${APP_CORE_EXE}"
  Delete "$INSTDIR\WebView2Loader.dll"
  Delete "$INSTDIR\app.ico"
  Delete "$INSTDIR\使用说明.txt"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir /r "$INSTDIR\sidecar"

  MessageBox MB_YESNO|MB_ICONQUESTION|MB_DEFBUTTON2 \
    "是否同时删除本机业务数据与运行环境（包含本地数据库、加密密钥与已下载的 Python 扫码组件）？$\r$\n$\r$\n选择「否」将保留您的本地数据以便日后重装恢复。" \
    IDYES remove_data IDNO keep_data

  remove_data:
    RMDir /r "$LOCALAPPDATA\XianyuHub\data"
    RMDir /r "$LOCALAPPDATA\XianyuHub\runtime"
    RMDir /r "$LOCALAPPDATA\XianyuHub\sidecar-venv"
    RMDir /r "$LOCALAPPDATA\XianyuHub\browser-profile"
    RMDir /r "$LOCALAPPDATA\XianyuHub\webview2-data"
    RMDir "$LOCALAPPDATA\XianyuHub"
    RMDir "$INSTDIR"
    Goto done_cleanup

  keep_data:
    RMDir "$INSTDIR"

  done_cleanup:
  DeleteRegKey HKCU "${UNINSTALL_REG_KEY}"
  System::Call 'shell32.dll::SHChangeNotify(i 0x08000000, i 0, p 0, p 0)'
SectionEnd
