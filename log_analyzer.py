import time
import json
import re
from datetime import datetime
from collections import defaultdict, deque

LOG_FILE = "webserver_access.log"
ALERT_FILE = "security_alerts.json"

# آستانه‌های تشخیص حملات آماری
TIME_WINDOW_SECONDS = 10
BRUTE_FORCE_THRESHOLD = 8
SCAN_THRESHOLD = 10

# الگوهای تشخیص SQL Injection (Regex)
SQLI_REGEX = re.compile(r"(\bOR\b\s+\d+=\d+|\bUNION\b\s+\bSELECT\b|\bDROP\b\s+\bTABLE\b|'--)", re.IGNORECASE)

# حافظه پنجره زمانی برای هر IP
failed_logins = defaultdict(deque)
not_found_requests = defaultdict(deque)
blocked_ips = set()

stats = {
    "total_processed": 0,
    "brute_force_detected": 0,
    "sqli_detected": 0,
    "scan_detected": 0,
    "false_positives": 0
}

def trigger_alert(ip, attack_type, details, timestamp, ground_truth):
    if ip in blocked_ips:
        return
    blocked_ips.add(ip)
    
    is_accurate = (ground_truth != "normal")
    if not is_accurate:
        stats["false_positives"] += 1

    alert = {
        "alert_time": datetime.now().isoformat(),
        "event_time": timestamp,
        "attacker_ip": ip,
        "attack_type": attack_type,
        "details": details,
        "action_taken": "IP_BLOCKED",
        "accurate_detection": is_accurate
    }
    
    with open(ALERT_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(alert) + "\n")

    print(f"\n🚨 [هشدار امنیتی - {attack_type}]")
    print(f"   ├── آی‌پی مهاجم: {ip}")
    print(f"   ├── جزئیات: {details}")
    print(f"   ├── وضعیت واقعی: {ground_truth}")
    print(f"   └── اقدام خودکار: مسدودسازی IP و ثبت در {ALERT_FILE}\n")

def analyze_log(line):
    try:
        data = json.loads(line.strip())
    except json.JSONDecodeError:
        return

    stats["total_processed"] += 1
    ip = data.get("client_ip")
    status = data.get("status_code")
    endpoint = data.get("endpoint", "")
    ground_truth = data.get("ground_truth", "unknown")
    event_time = datetime.fromisoformat(data["timestamp"]).timestamp()

    # ۱. بررسی حمله SQL Injection (مبتنی بر امضا - Signature Based)
    if SQLI_REGEX.search(endpoint):
        stats["sqli_detected"] += 1
        trigger_alert(ip, "SQL Injection", f"الگوی مخرب در آدرس: {endpoint}", data["timestamp"], ground_truth)
        return

    # ۲. بررسی حمله Brute-Force (پنجره زمانی خطای 401)
    if endpoint == "/login" and status == 401:
        failed_logins[ip].append(event_time)
        while failed_logins[ip] and (event_time - failed_logins[ip][0] > TIME_WINDOW_SECONDS):
            failed_logins[ip].popleft()
        
        if len(failed_logins[ip]) >= BRUTE_FORCE_THRESHOLD:
            stats["brute_force_detected"] += 1
            trigger_alert(ip, "Brute-Force Attack", f"{len(failed_logins[ip])} تلاش ناموفق ورود در {TIME_WINDOW_SECONDS} ثانیه", data["timestamp"], ground_truth)
            return

    # ۳. بررسی حمله Directory/Port Scan (پنجره زمانی خطای 404)
    if status == 404:
        not_found_requests[ip].append(event_time)
        while not_found_requests[ip] and (event_time - not_found_requests[ip][0] > TIME_WINDOW_SECONDS):
            not_found_requests[ip].popleft()
            
        if len(not_found_requests[ip]) >= SCAN_THRESHOLD:
            stats["scan_detected"] += 1
            trigger_alert(ip, "Directory / Port Scan", f"{len(not_found_requests[ip])} درخواست نامعتبر (404) در {TIME_WINDOW_SECONDS} ثانیه", data["timestamp"], ground_truth)

def tail_file(filepath):
    print(f"🛡️ سامانه تشخیص نفوذ چندمنظوره فعال شد. پایش زنده: {filepath} ...")
    while True:
        try:
            with open(filepath, "r", encoding="utf-8") as f:
                f.seek(0, 0)
                while True:
                    line = f.readline()
                    if not line:
                        time.sleep(0.1)
                        continue
                    analyze_log(line)
        except FileNotFoundError:
            time.sleep(1)

if __name__ == "__main__":
    try:
        tail_file(LOG_FILE)
    except KeyboardInterrupt:
        print("\n========== گزارش نهایی ارزیابی سیستم ==========")
        print(f"کل لاگ‌های پردازش‌شده: {stats['total_processed']}")
        print(f"حملات Brute-Force شناسایی‌شده: {stats['brute_force_detected']}")
        print(f"حملات SQL Injection شناسایی‌شده: {stats['sqli_detected']}")
        print(f"حملات Directory Scan شناسایی‌شده: {stats['scan_detected']}")
        print(f"هشدارهای کاذب (False Positives): {stats['false_positives']}")
        print(f"آی‌پی‌های مسدودشده ({len(blocked_ips)} مورد): {list(blocked_ips)}")