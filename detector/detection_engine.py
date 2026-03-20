from collections import defaultdict
import time

traffic_data = defaultdict(list)

def detect_port_scan(source_ip, current_time=None):
    if current_time is None:
        current_time = time.time()

    traffic_data[source_ip].append(current_time)

    recent_requests = [
        t for t in traffic_data[source_ip]
        if current_time - t <= 5
    ]

    traffic_data[source_ip] = recent_requests

    if len(recent_requests) > 10:
        return True, f"Possible port scan detected from {source_ip}"
    return False, "Normal traffic"

def detect_syn_flood(source_ip, current_time=None):
    if current_time is None:
        current_time = time.time()

    traffic_data[source_ip].append(current_time)

    recent_requests = [
        t for t in traffic_data[source_ip]
        if current_time - t <= 3
    ]

    traffic_data[source_ip] = recent_requests

    if len(recent_requests) > 15:
        return True, f"Possible SYN flood detected from {source_ip}"
    return False, "Normal traffic"