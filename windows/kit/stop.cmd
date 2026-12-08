@echo off
rem Stop FocusGuard, the plain way: no password, no code. Standard user.
rem   stop.cmd          -> asks to stop. 24 h later the service undoes everything by itself
rem                        (your account is administrator again, filter and policies gone) and
rem                        switches itself off. The files stay; setup.cmd -Days N re-arms.
rem   stop.cmd cancel   -> takes the request back, any time before the 24 h are over.
rem   stop.cmd status   -> the countdown.
set "FG=%ProgramFiles%\FocusGuard\FocusGuardDns.exe"
if not exist "%FG%" (echo FocusGuard is not installed. & pause & exit /b 1)
"%FG%" stop %*
if "%~1"=="" pause
