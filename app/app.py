from flask import Flask, render_template, request, redirect, url_for
from simulator.attack_simulator import simulate_port_scan, simulate_syn_flood
from detector.detection_engine import detect_port_scan, detect_syn_flood, traffic_data
from response.response_engine import block_ip, get_blocked_ips, log_event, BLOCKED_IPS
from datetime import datetime

app = Flask(__name__)

alerts = []

def read_logs():
    try:
        with open("logs/events.log", "r") as f:
            return f.readlines()[-10:]
    except FileNotFoundError:
        return []

def get_counts():
    port_scan_count = sum(1 for alert in alerts if alert["type"] == "Port Scan")
    syn_flood_count = sum(1 for alert in alerts if alert["type"] == "SYN Flood")
    total_alerts = len(alerts)
    blocked_count = len(get_blocked_ips())
    return total_alerts, port_scan_count, syn_flood_count, blocked_count

@app.route("/")
def dashboard():
    logs = read_logs()
    total_alerts, port_scan_count, syn_flood_count, blocked_count = get_counts()
    return render_template(
        "dashboard.html",
        alerts=alerts,
        blocked_ips=get_blocked_ips(),
        logs=logs,
        total_alerts=total_alerts,
        port_scan_count=port_scan_count,
        syn_flood_count=syn_flood_count,
        blocked_count=blocked_count
    )

@app.route("/simulate_port_scan", methods=["POST"])
def simulate_port():
    target = request.form.get("target", "127.0.0.1")
    result = simulate_port_scan(target)

    test_ip = "192.168.1.100"
    detected = False
    message = ""

    for _ in range(12):
        detected, message = detect_port_scan(test_ip)

    if detected:
        alert_data = {
            "type": "Port Scan",
            "severity": "Medium",
            "message": message,
            "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        }
        alerts.append(alert_data)
        log_event(f"[Medium] {message}")
        block_ip(test_ip)

    logs = read_logs()
    total_alerts, port_scan_count, syn_flood_count, blocked_count = get_counts()
    return render_template(
        "dashboard.html",
        alerts=alerts,
        blocked_ips=get_blocked_ips(),
        logs=logs,
        result=result,
        total_alerts=total_alerts,
        port_scan_count=port_scan_count,
        syn_flood_count=syn_flood_count,
        blocked_count=blocked_count
    )

@app.route("/simulate_syn_flood", methods=["POST"])
def simulate_syn():
    target = request.form.get("target", "127.0.0.1")
    result = simulate_syn_flood(target)

    test_ip = "192.168.1.200"
    detected = False
    message = ""

    for _ in range(18):
        detected, message = detect_syn_flood(test_ip)

    if detected:
        alert_data = {
            "type": "SYN Flood",
            "severity": "High",
            "message": message,
            "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        }
        alerts.append(alert_data)
        log_event(f"[High] {message}")
        block_ip(test_ip)

    logs = read_logs()
    total_alerts, port_scan_count, syn_flood_count, blocked_count = get_counts()
    return render_template(
        "dashboard.html",
        alerts=alerts,
        blocked_ips=get_blocked_ips(),
        logs=logs,
        result=result,
        total_alerts=total_alerts,
        port_scan_count=port_scan_count,
        syn_flood_count=syn_flood_count,
        blocked_count=blocked_count
    )

@app.route("/reset", methods=["POST"])
def reset():
    alerts.clear()
    BLOCKED_IPS.clear()
    traffic_data.clear()

    with open("logs/events.log", "w") as f:
        f.write("")

    return redirect(url_for("dashboard"))

if __name__ == "__main__":
    app.run(debug=True)