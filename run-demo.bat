@REM Copyright (c) Thanh Duy-Steve Author (@thanhduykx) - original contributions. https://github.com/thanhduykx
@echo off
cd /d "%~dp0"
set DOTNET_NOLOGO=1
dotnet run --project "src\TimeMachineNG.CLI\TimeMachineNG.CLI.csproj" -c Release -- demo
pause
