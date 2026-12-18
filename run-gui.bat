@echo off
cd /d "%~dp0"
set DOTNET_NOLOGO=1
start "" dotnet run --project "src\TimeMachineNG.App\TimeMachineNG.App.csproj" -c Release
