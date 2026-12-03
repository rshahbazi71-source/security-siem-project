import time
import random
import json
from datetime import datetime, timezone

# لیست آی‌پی‌های کاربران عادی و مهاجمان
NORMAL_IPS = [f"192.168.1.{i}" for i in range(10, 50)]
ATTACKER_IPS = [
    "185.220.101.42", "45.33.32.156", "103.21.244.0", 
    "198.51.100.23", "91.189.91.38", "203.0.113.88"
]

ENDPOINTS = ["/home", "/products", "/about", "/api/v1/items", "/login"]
USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:109.0) Firefox/121.0"
]

# الگوهای حمله SQL Injection
SQLI_PAYLOADS = [
    "/products?id=1 OR 1=1",
    "/items?search=' UNION SELECT username, password FROM users--",
    "/login?user=admin'--",
    "/api/v1/items?cat=1; DROP TABLE logs--"
]

# مسیرهای حساس برای شبیه‌سازی اسکن پورت و دایرکتوری
SCAN_PATHS = [
    "/admin", "/.env", "/backup.zip", "/config.php", "/wp-admin",
    "/phpmyadmin", "/.git/config", "/server-status", "/api/debug",
    "/db_backup.sql", "/secret", "/v2/admin", "/test.php"
]

def create_log_entry(ip, method, endpoint, status_code, user_agent, label="normal"):
    return json.dumps({
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "client_ip": ip,
        "method": method,
        "endpoint": endpoint,
        "status_code": status_code,
        "user_agent": user_agent,
        "ground_truth": label
    })

def generate_normal_traffic():
    ip = random.choice(NORMAL_IPS)
    endpoint = random.choice(ENDPOINTS)
    if endpoint == "/login":
        method = "POST"
        status = random.choices([200, 401], weights=[90, 10])[0]
    else:
        method = "GET"
        status = random.choices([200, 404], weights=[95, 5])[0]
    return create_log_entry(ip, method, endpoint, status, random.choice(USER_AGENTS), "normal")

def simulate_brute_force_attack(burst_count=18):
    attacker = random.choice(ATTACKER_IPS)
    print(f"\n[!] تزریق حمله Brute-Force از آی‌پی {attacker} ...")
    for _ in range(burst_count):
        log = create_log_entry(attacker, "POST", "/login", 401, "python-requests/2.31.0", "brute_force")
        write_log(log)
        time.sleep(random.uniform(0.02, 0.06))

def simulate_sqli_attack():
    attacker = random.choice(ATTACKER_IPS)
    payload = random.choice(SQLI_PAYLOADS)
    print(f"\n[!] تزریق حمله SQL Injection از آی‌پی {attacker} ...")
    log = create_log_entry(attacker, "GET", payload, 403, "sqlmap/1.7.11", "sql_injection")
    write_log(log)

def simulate_directory_scan(scan_count=15):
    attacker = random.choice(ATTACKER_IPS)
    print(f"\n[!] تزریق حمله Directory/Port Scan از آی‌پی {attacker} ...")
    paths = random.sample(SCAN_PATHS, min(scan_count, len(SCAN_PATHS)))
    for path in paths:
        log = create_log_entry(attacker, "GET", path, 404, "DirBuster-1.0", "directory_scan")
        write_log(log)
        time.sleep(random.uniform(0.02, 0.05))

def write_log(log_line, file_path="webserver_access.log"):
    print(log_line)
    with open(file_path, "a", encoding="utf-8") as f:
        f.write(log_line + "\n")

if __name__ == "__main__":
    print("در حال اجرای شبیه‌ساز چندمنظوره وب‌سرور... (برای توقف Ctrl+C را بزنید)")
    try:
        while True:
            chance = random.random()
            if chance < 0.04:
                simulate_brute_force_attack(random.randint(12, 22))
            elif chance < 0.08:
                simulate_sqli_attack()
            elif chance < 0.12:
                simulate_directory_scan(random.randint(11, 13))
            else:
                write_log(generate_normal_traffic())
                time.sleep(random.uniform(0.15, 0.5))
    except KeyboardInterrupt:
        print("\nشبیه‌ساز متوقف شد.")