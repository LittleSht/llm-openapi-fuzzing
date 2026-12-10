@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo === Шаг 5. Упаковка результатов для отправки Claude ===
if exist results_for_claude.zip del results_for_claude.zip
powershell -NoProfile -Command "Compress-Archive -Path 'results\main\results.csv','results\main\analysis','values','config.json' -DestinationPath 'results_for_claude.zip'" || goto :err
echo.
echo Готово: файл results_for_claude.zip в этой папке. Отправьте его Claude.
pause
exit /b 0
:err
echo.
echo ОШИБКА. Убедитесь, что Docker Desktop запущен (значок кита в трее),
echo и пришлите Claude текст ошибки из этого окна.
pause
exit /b 1
