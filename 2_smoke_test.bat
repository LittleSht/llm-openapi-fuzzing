@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo === Шаг 2. Короткая проверка всего конвейера (~3 мин) ===
docker compose run --rm runner python fuzz/run_study.py --smoke || goto :err
echo.
echo Если выше написано "ПРОВЕРКА ПРОЙДЕНА" - запускайте 3_full_run.bat
pause
exit /b 0
:err
echo.
echo ОШИБКА. Убедитесь, что Docker Desktop запущен (значок кита в трее),
echo и пришлите Claude текст ошибки из этого окна.
pause
exit /b 1
