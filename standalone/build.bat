@echo off
setlocal
set CSC=C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe
if not exist "%CSC%" (
    echo ERROR: Built-in Windows C# compiler not found at %CSC%
    exit /b 1
)
set OUT=%~dp0..\ASC_Studio.exe
echo Compiling standalone native Windows executable: %OUT%
"%CSC%" /nologo /target:winexe /optimize+ /platform:anycpu /out:"%OUT%" ^
  /r:System.dll ^
  /r:System.Core.dll ^
  /r:System.Drawing.dll ^
  /r:System.Windows.Forms.dll ^
  /r:System.Management.dll ^
  /r:System.Web.Extensions.dll ^
  "%~dp0src\Program.cs" ^
  "%~dp0src\NativeWin32.cs" ^
  "%~dp0src\PortableStore.cs" ^
  "%~dp0src\Engines.cs" ^
  "%~dp0src\ThemeControls.cs" ^
  "%~dp0src\MainForm.cs"
if errorlevel 1 (
    echo BUILD FAILED!
    exit /b 1
)
echo BUILD SUCCESS: %OUT%
dir "%OUT%"
