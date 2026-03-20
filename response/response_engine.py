from datetime import datetime

BLOCKED_IPS = set()

def log_event(message):
    with open("logs/events.log", "a") as f:
        f.write(f"[{datetime.now()}] {message}\n")

def block_ip(ip):
    BLOCKED_IPS.add(ip)
    log_event(f"Blocked IP: {ip}")
    return f"IP {ip} blocked successfully"

def get_blocked_ips():
    return list(BLOCKED_IPS)