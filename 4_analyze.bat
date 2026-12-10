@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo === Шаг 4. Статистический анализ, таблицы и рисунки (~1 мин) ===
docker compose run --rm runner python fuzz/run_all.py || goto :err
echo.
echo Готово. Следующий шаг: 5_pack_results.bat
pause
exit /b 0
:err
echo.
echo ОШИБКА. Убедитесь, что Docker Desktop запущен (значок кита в трее),
echo и пришлите Claude текст ошибки из этого окна.
pause
exit /b 1
