@echo off
setlocal EnableExtensions EnableDelayedExpansion
chcp 65001 >nul
cd /d "%~dp0"

rem ======================================================================
rem  Chay thu nghiem Levelled ABE (KP-ABE va CP-ABE)
rem    Le, Le, Trinh, Susilo, Trinh - Levelled ABE, Comput. Stand. Interfaces 2025
rem  Cach 1 - menu:   nhap dup file nay
rem  Cach 2 - tham so: chay_LABE.bat [so_lan]      vi du: chay_LABE.bat 50
rem  Ket qua: %~dp0ket_qua\<ngay_gio>\
rem ======================================================================

set "INTERACTIVE=1"
if not "%~1"=="" (
    set "INTERACTIVE=0"
    set "RUNS=%~1"
    shift
    :collect_args
    if "%~1"=="" goto :run
    set "SETTINGS=!SETTINGS! %~1"
    shift
    goto :collect_args
)

:menu
set "RUNS="
set "STAMP="
set "SETTINGS="
cls
echo ==============================================================
echo   LEVELLED ABE - KP-ABE va CP-ABE (pairing BLS12-381)
echo ==============================================================
echo   Cai dat day du theo bai bao; kiem chung Decrypt khoi phuc dung
echo   khoa K = e(g,g~)^s, va do thoi gian Setup/MaHoa/SinhKhoa/GiaiMa.
echo.
echo   1. Chay thu nghiem
echo   0. Thoat
echo.
set "C="
set /p "C=Chon (1, 0): "
if "%C%"=="0" exit /b 0
if not "%C%"=="1" goto :menu

echo.
set /p "RUNS=So lan chay moi cau hinh [Enter = 20]: "
if "%RUNS%"=="" set "RUNS=20"

echo.
echo   Cau hinh tham so:
echo   1. Mac dinh 5 cau hinh: (2,2) (4,2) (6,3) (8,3) (10,4)
echo   2. Tu nhap (chon so thuoc tinh va cap do)
set "M="
set /p "M=Chon [Enter = 1]: "
if not "%M%"=="2" goto :run

echo.
echo   Nhap tung cau hinh dang:  So-TT Cap     (Enter de ket thuc)
echo     So-TT = so thuoc tinh (lop)
echo     Cap   = cap do (level) moi thuoc tinh
echo   Vi du: 10 4
:input_loop
set "LINE="
set /p "LINE=  So-TT Cap: "
if "!LINE!"=="" goto :input_done
set "CNT=0"
for %%x in (!LINE!) do set /a CNT+=1
if not "!CNT!"=="2" (
    echo     Can dung 2 so, vi du: 10 4
    goto :input_loop
)
set "SETTINGS=!SETTINGS! !LINE!"
goto :input_loop
:input_done
if "!SETTINGS!"=="" echo   Khong nhap cau hinh nao - dung mac dinh.

:run
if "%RUNS%"=="" set "RUNS=20"
for /f %%t in ('powershell -NoProfile -Command "Get-Date -Format yyyyMMdd_HHmmss" 2^>nul') do set "STAMP=%%t"
if not defined STAMP set "STAMP=run_%RANDOM%"
set "OUT=%~dp0ket_qua\%STAMP%"
mkdir "%OUT%" >nul 2>&1

echo.
echo Thu muc ket qua: %OUT%
echo Dang ghi cau hinh may...
call :system_info "%OUT%\cau_hinh_may.txt"
> "%OUT%\tham_so.txt" echo Levelled ABE (KP va CP)   So lan chay moi cau hinh: %RUNS%
if "!SETTINGS!"=="" (
    >> "%OUT%\tham_so.txt" echo Cau hinh: mac dinh 5 cau hinh
) else (
    >> "%OUT%\tham_so.txt" echo Cau hinh So-TT Cap:!SETTINGS!
)

echo.
set "ERR=0"
"%~dp0bin\labe.exe" %RUNS% "%OUT%\labe_results.csv" !SETTINGS!
if errorlevel 1 set "ERR=1"

echo.
echo ==============================================================
if "%ERR%"=="0" echo  XONG. Ket qua nam trong:
if not "%ERR%"=="0" echo  CO LOI - xem thong bao o tren. Ket qua neu co nam trong:
echo  %OUT%
echo    labe_results.xlsx         FILE EXCEL tieng Viet (mo bang Excel)
echo    labe_results.csv          so lieu dang CSV + cau hinh may
echo    labe_results_report.txt   bao cao
echo    cau_hinh_may.txt          cau hinh chi tiet (Windows)
echo ==============================================================
if "%INTERACTIVE%"=="1" (
    pause
    goto :menu
)
exit /b %ERR%

:system_info
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
 "$ErrorActionPreference='SilentlyContinue';" ^
 "$c=Get-CimInstance Win32_Processor; $s=Get-CimInstance Win32_ComputerSystem; $o=Get-CimInstance Win32_OperatingSystem; $m=Get-CimInstance Win32_PhysicalMemory; $b=Get-CimInstance Win32_BaseBoard;" ^
 "'Thoi gian       : ' + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss');" ^
 "'Ten may         : ' + $env:COMPUTERNAME;" ^
 "'Hang / Model    : ' + $s.Manufacturer + ' ' + $s.Model;" ^
 "'Mainboard       : ' + $b.Manufacturer + ' ' + $b.Product;" ^
 "'CPU             : ' + (($c | ForEach-Object { $_.Name.Trim() }) -join '; ');" ^
 "'So nhan / luong : ' + (($c | Measure-Object NumberOfCores -Sum).Sum) + ' nhan, ' + (($c | Measure-Object NumberOfLogicalProcessors -Sum).Sum) + ' luong';" ^
 "'Xung nhip       : ' + (($c | Select-Object -First 1).MaxClockSpeed) + ' MHz (max), hien tai ' + (($c | Select-Object -First 1).CurrentClockSpeed) + ' MHz';" ^
 "'L2 / L3 cache   : ' + (($c | Select-Object -First 1).L2CacheSize) + ' KB / ' + (($c | Select-Object -First 1).L3CacheSize) + ' KB';" ^
 "'RAM             : ' + [math]::Round($s.TotalPhysicalMemory/1GB,1) + ' GB (' + (($m | ForEach-Object { [string][math]::Round($_.Capacity/1GB) + 'GB@' + $_.ConfiguredClockSpeed + 'MHz' }) -join ', ') + ')';" ^
 "'He dieu hanh    : ' + $o.Caption + ' ' + $o.OSArchitecture + ' (version ' + $o.Version + ', build ' + $o.BuildNumber + ')';" ^
 "'Power plan      : ' + ((powercfg /getactivescheme) -replace '^.*\((.*)\).*$','$1');" ^
 "'Nguon dien      : ' + $(if ((Get-CimInstance Win32_Battery) -eq $null) { 'khong co pin (may ban)' } elseif ((Get-CimInstance Win32_Battery).BatteryStatus -eq 2) { 'dang cam sac' } else { 'dang dung pin' })" ^
 > "%~1" 2>nul
if not exist "%~1" echo (Khong lay duoc cau hinh bang PowerShell - xem phan cau hinh trong *_report.txt) > "%~1"
type "%~1"
exit /b 0
