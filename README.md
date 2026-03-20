# Cybersecurity Incident Response Simulation Tool

A Flask-based cybersecurity project that simulates common network attacks, detects suspicious activity, triggers alerts, logs security events, and performs automated response actions such as IP blocking.

## Features

- Simulates:
  - Port Scan
  - SYN Flood
- Detects suspicious activity using rule-based logic
- Generates alerts with:
  - Attack type
  - Severity
  - Timestamp
- Maintains recent security logs
- Automatically blocks suspicious IP addresses
- Dashboard shows:
  - Total alerts
  - Port scan alerts
  - SYN flood alerts
  - Blocked IP count

## Tech Stack

- Python
- Flask
- Scapy
- HTML
- CSS

## Project Structure

incident-response-tool/
│── app.py
│── detector/
│   └── detection_engine.py
│── simulator/
│   └── attack_simulator.py
│── response/
│   └── response_engine.py
│── templates/
│   └── dashboard.html
│── logs/
│   └── events.log
│── README.md

## How to Run

1. Clone or download the project
2. Create and activate virtual environment
3. Install dependencies
4. Run the Flask app

```bash
pip install flask scapy
python app.py