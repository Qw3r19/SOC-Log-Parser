# SOC-Log-Parser

Парсер SSH-логов для обнаружения брутфорс-атак.  
Использует **Python + Pandas** для анализа `auth.log` через скользящие временные окна.

Проект создан в рамках практики по кибербезопасности и автоматизации SOC-задач.

---

## Возможности

- Парсинг SSH-логов (`auth.log`) с помощью регулярных выражений
- Обнаружение брутфорс-атак через скользящее окно (по умолчанию 2 минуты)
- Фильтрация по количеству неудачных попыток
- Экспорт результатов в `incidents.json`
- Генератор синтетических логов для тестирования
- Базовые unit-тесты регулярного выражения

---

## Структура проекта
SOC-Log-Parser/
├── detector.py          # Основной скрипт парсинга и анализа
├── generate_logs.py     # Генератор тестовых логов
├── test_parser.py       # Тесты регулярного выражения
├── whitelist.txt        # Список доверенных IP (пока не интегрирован)
├── .gitignore
└── README.md

---

## Установка

```bash
git clone https://github.com/Qw3r19/SOC-Log-Parser.git
cd SOC-Log-Parser

# Виртуальное окружение
python -m venv venv
source venv/bin/activate   # Linux/macOS
# или
venv\Scripts\activate      # Windows

pip install pandas
