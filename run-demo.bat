@echo off
cd /d "%~dp0"
set DOTNET_NOLOGO=1
dotnet run --project "src\TimeMachineNG.CLI\TimeMachineNG.CLI.csproj" -c Release -- demo
pause
