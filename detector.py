import re
import json
import pandas as pd
from datetime import datetime

# Регулярный трафарет (можно поменять)
LOG_REGEX = r"(?P<date>\b[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+\S+\s+sshd(?:\[\d+\])?:\s+(?P<status>Accepted password|Failed password|Invalid user)\s+for\s+(?:invalid user\s+)?(?P<user>\S+)\s+from\s+(?P<ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})"

def parse_logs(filename="auth.log"):
    parsed_lines = []
    current_year = datetime.now().year
    
    with open(filename, "r", encoding="utf-8") as f:
        for line in f:
            match = re.search(LOG_REGEX, line)
            if match:
                data = match.groupdict()
                full_date = f"{data['date']} {current_year}"
                data['datetime'] = datetime.strptime(full_date, "%b %d %H:%M:%S %Y")
                parsed_lines.append(data)
                
    return pd.DataFrame(parsed_lines)

# max_attempts - порог количества попыток авторизации, чтобы считаться брутфорсером
def analyze_security(df, max_attempts=12):
    if df.empty:
        return []
    
    df = df.set_index('datetime').sort_index()
    failed = df[df['status'].str.contains("Failed|Invalid")]
    incidents = []
    
    for ip, group in failed.groupby('ip'):
        # Катим 2-х минутное скользящее окно
        rolling_count = group['status'].rolling('2min').count()
        peak_attempts = rolling_count.max() # Фиксируем точечный пик
  
        if peak_attempts > max_attempts:
            incidents.append({
                "attacker_ip": ip,
                "failed_attempts": int(peak_attempts), # Записываем строго пиковое значение
                "verdict": "CRITICAL_BRUTEFORCE_DETECTED",
                "detected_at": str(datetime.now())
            })
            
    return incidents

def main():
    print("[*] Чтение и парсинг auth.log...")
    df = parse_logs("auth.log")
    
    print("[*] Поиск брутфорс-атак через скользящие окна Pandas...")
    incidents = analyze_security(df, max_attempts=30) 
    
    # Экспортируем результат в файл для отчета SOC
    with open("incidents.json", "w", encoding="utf-8") as f:
        json.dump(incidents, f, indent=4, ensure_ascii=False)
        
    print(f"[+] Анализ завершен! Выявлено угроз: {len(incidents)}")
    if incidents:
        print("[О] IP-адреса атакующих сохранены в 'incidents.json'")

if __name__ == "__main__":
    main()
