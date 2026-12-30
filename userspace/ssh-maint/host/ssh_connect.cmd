@echo off
setlocal
ssh.exe -F "%~dp0config.example" pdx234 %*
exit /b %errorlevel%
