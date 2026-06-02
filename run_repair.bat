@echo off
chcp 65001 >nul
title Запуск исправления сети Windows / Windows Network Repair

:: Проверка прав Администратора
net session >nul 2>&1
if %errorLevel% == 0 goto :ADMIN_FLOW
goto :ELEVATE_FLOW

:ADMIN_FLOW
echo [OK] Запущено с правами Администратора. Применение настроек...
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0repair_network.ps1"
echo.
echo Настройки успешно применены!
pause
exit /b

:ELEVATE_FLOW
:: Если прав нет, проверяем, не пытались ли мы уже их повысить
if "%1" == "elevated" goto :ELEVATE_ERROR

echo [..] Запрос прав Администратора...
powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%~dp0%~nx0' -ArgumentList 'elevated' -Verb RunAs"
exit

:ELEVATE_ERROR
echo [!!] Ошибка: Не удалось получить права Администратора!
echo Пожалуйста, запустите этот файл правой кнопкой мыши -> "Запуск от имени администратора".
pause
exit /b
