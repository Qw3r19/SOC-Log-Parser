import re

# Тестируемое регулярное выражение для разбора строки лога
LOG_REGEX = r"(?P<date>\b[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+\S+\s+sshd\[\d+\]:\s+(?P<status>Accepted password|Failed password|Invalid user)\s+for\s+(?:invalid user\s+)?(?P<user>\S+)\s+from\s+(?P<ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})"

def test_successful_log_parsing():
    # Тестовая строка лога
    sample_log = "Jul 30 14:15:22 server1 sshd[1234]: Failed password for root from 185.220.101.5 port 43210 ssh2"
    
    match = re.search(LOG_REGEX, sample_log)
    
    # Проверяем, что регулярка вообще сработала
    assert match is not None
    
    # Проверяем точность вытащенных именованных групп
    data = match.groupdict()
    assert data["status"] == "Failed password"
    assert data["user"] == "root"
    assert data["ip"] == "185.220.101.5"
