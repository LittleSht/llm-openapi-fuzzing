@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo === Шаг 3. Полный эксперимент (~5-6 часов) ===
echo Не выключайте компьютер и отключите спящий режим (см. README).
echo Если прогон прервётся - просто запустите этот файл снова, он продолжит с места остановки.
echo.
docker compose stop ollama
docker compose run --rm runner python fuzz/run_study.py || goto :err
echo.
echo Готово. Следующий шаг: 4_analyze.bat
pause
exit /b 0
:err
echo.
echo ОШИБКА. Убедитесь, что Docker Desktop запущен (значок кита в трее),
echo и пришлите Claude текст ошибки из этого окна.
pause
exit /b 1
