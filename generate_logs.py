import datetime
import random

def generate_auth_logs(filename="auth.log", num_lines=500):
    actions = ["Accepted password", "Failed password", "Invalid user"]
    users = ["admin", "root", "user", "guest", "test_user", "alena"]
    ips = ["192.168.1.5", "10.0.0.12", "172.16.0.4", "192.168.1.100"]
    attacker_ip = "185.220.101.5"
    
    # Стартуем логирование за 30 минут до текущего момента
    start_time = datetime.datetime.now() - datetime.timedelta(minutes=30)
    
    with open(filename, "w", encoding="utf-8") as f:
        for i in range(num_lines):
            
            # АТАКА ХАКЕРА (строки с 200 по 260 — всего 61 строка)
            if 200 <= i <= 260:
                # Шаг строго в 1 секунду. 61 запрос уложится ровно в 1 минуту!
                start_time += datetime.timedelta(seconds=1)
                timestamp = start_time.strftime("%b %d %H:%M:%S")
                f.write(f"{timestamp} server1 sshd: Failed password for invalid user {random.choice(users)} from {attacker_ip}\n")
            
            # НОРМАЛЬНЫЙ ТРАФИК ДЛЯ ВСЕХ ОСТАЛЬНЫХ СТРОК
            else:
                # Обычные пользователи заходят редко — шаг от 10 до 30 секунд
                start_time += datetime.timedelta(seconds=random.randint(10, 30))
                timestamp = start_time.strftime("%b %d %H:%M:%S")
                
                action = random.choice(actions)
                user = random.choice(users)
                ip = random.choice(ips)
                f.write(f"{timestamp} server1 sshd: {action} for {user} from {ip}\n")
            
    print(f"--- Лог-файл '{filename}' успешно перегенерирован (500 строк)! ---")

if __name__ == "__main__":
    generate_auth_logs()
