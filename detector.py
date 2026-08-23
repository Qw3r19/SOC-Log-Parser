#!/usr/bin/env python3
"""
SOC-Log-Parser
Детектор брутфорс-атак по SSH-логам с поддержкой whitelist.
"""

import re
import json
import argparse
import pandas as pd
from datetime import datetime
from pathlib import Path


# Регулярное выражение для разбора строк auth.log
LOG_REGEX = re.compile(
    r"(?P<date>\b[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+\S+\s+"
    r"sshd(?:\[\d+\])?:\s+"
    r"(?P<status>Accepted password|Failed password|Invalid user)\s+for\s+"
    r"(?:invalid user\s+)?(?P<user>\S+)\s+from\s+"
    r"(?P<ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})"
)


def load_whitelist(path: str = "whitelist.txt") -> set[str]:
    """Загружаем список доверенных IP из файла."""
    whitelist_path = Path(path)

    if not whitelist_path.exists():
        print(f"[!] Файл whitelist не найден ({path}). Продолжаем без него.")
        return set()

    with open(whitelist_path, encoding="utf-8") as f:
        ips = {line.strip() for line in f if line.strip() and not line.startswith("#")}

    print(f"[+] Загружено {len(ips)} IP из whitelist")
    return ips


def parse_logs(filename: str = "auth.log") -> pd.DataFrame:
    """Парсим auth.log и возвращаем DataFrame."""
    parsed_lines = []
    current_year = datetime.now().year

    try:
        with open(filename, "r", encoding="utf-8") as f:
            for line in f:
                match = LOG_REGEX.search(line)
                if not match:
                    continue

                data = match.groupdict()
                try:
                    full_date = f"{data['date']} {current_year}"
                    data["datetime"] = datetime.strptime(full_date, "%b %d %H:%M:%S %Y")
                    parsed_lines.append(data)
                except ValueError:
                    continue  # пропускаем строки с некорректной датой
    except FileNotFoundError:
        print(f"[!] Ошибка: файл {filename} не найден!")
        return pd.DataFrame()

    return pd.DataFrame(parsed_lines)


def analyze_security(
    df: pd.DataFrame,
    max_attempts: int = 30,
    window: str = "2min",
    whitelist: set[str] | None = None
) -> list[dict]:
    """Ищем брутфорс-атаки с помощью скользящего окна."""
    if whitelist is None:
        whitelist = set()

    if df.empty:
        return []

    # Сортируем по времени
    df = df.set_index("datetime").sort_index()

    # Берём только неудачные попытки
    failed = df[df["status"].str.contains("Failed|Invalid", na=False)]

    incidents = []

    for ip, group in failed.groupby("ip"):
        if ip in whitelist:
            continue

        # Скользящее окно
        rolling_count = group["status"].rolling(window).count()
        peak_attempts = rolling_count.max() if not rolling_count.empty else 0

        if peak_attempts >= max_attempts:
            incidents.append({
                "attacker_ip": ip,
                "failed_attempts": int(peak_attempts),
                "verdict": "CRITICAL_BRUTEFORCE_DETECTED",
                "detected_at": str(datetime.now())
            })

    return incidents


def main():
    parser = argparse.ArgumentParser(description="Детектор SSH-брутфорса")
    parser.add_argument("-f", "--file", default="auth.log", help="Путь к лог-файлу")
    parser.add_argument("-w", "--whitelist", default="whitelist.txt", help="Файл whitelist")
    parser.add_argument("-t", "--threshold", type=int, default=30, help="Порог попыток")
    parser.add_argument("--window", default="2min", help="Размер окна (например 2min, 5min)")
    parser.add_argument("-o", "--output", default="incidents.json", help="Файл отчёта")
    args = parser.parse_args()

    print("[*] Загрузка whitelist...")
    whitelist = load_whitelist(args.whitelist)

    print(f"[*] Парсинг файла {args.file}...")
    df = parse_logs(args.file)
    print(f"[+] Распарсено строк: {len(df)}")

    print("[*] Поиск брутфорс-атак...")
    incidents = analyze_security(
        df,
        max_attempts=args.threshold,
        window=args.window,
        whitelist=whitelist
    )

    with open(args.output, "w", encoding="utf-8") as f:
        json.dump(incidents, f, indent=4, ensure_ascii=False)

    print(f"[+] Анализ завершён. Найдено угроз: {len(incidents)}")
    print(f"[+] Отчёт сохранён в: {args.output}")


if __name__ == "__main__":
    main()