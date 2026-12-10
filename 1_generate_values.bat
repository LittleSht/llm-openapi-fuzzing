@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo === Шаг 1. LLM генерирует корректные значения по спецификациям (10-40 мин) ===
docker compose up -d ollama || goto :err
echo Ожидание запуска Ollama...
set tries=0
:wait_ollama
docker compose exec -T ollama ollama list >nul 2>&1 && goto :ollama_ready
set /a tries+=1
if %tries% geq 60 goto :err
timeout /t 2 /nobreak >nul
goto :wait_ollama
:ollama_ready
echo Ollama запущен.
docker compose run --rm runner python fuzz/generate_values.py || goto :err
echo.
echo Готово. Следующий шаг: 2_smoke_test.bat
pause
exit /b 0
:err
echo.
echo ОШИБКА. Убедитесь, что Docker Desktop запущен (значок кита в трее),
echo и пришлите Claude текст ошибки из этого окна.
pause
exit /b 1
