from scapy.all import IP, TCP, send

def simulate_port_scan(target):
    for port in range(20, 26):
        pkt = IP(dst=target) / TCP(dport=port, flags="S")
        send(pkt, verbose=0)
    return f"Port scan simulation sent to {target}"

def simulate_syn_flood(target):
    for _ in range(20):
        pkt = IP(dst=target) / TCP(dport=80, flags="S")
        send(pkt, verbose=0)
    return f"SYN flood simulation sent to {target}"