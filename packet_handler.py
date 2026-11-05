from collections import *
from scapy.all import *
import time
print("sniffing...")
port_log = defaultdict(set)
threshold = 20
last_alert_times = {}
def process_packet(pkt):
    if IP in pkt and TCP in pkt:
        port_log[pkt[IP].src].add(pkt[TCP].dport)
        if len(port_log[pkt[IP].src]) > threshold:
            if pkt[IP].src not in last_alert_times or (time.time() - last_alert_times[pkt[IP].src]) >= 3:
                last_alert_times[pkt[IP].src] = time.time()
                print(f'{pkt[IP].src} warning')
sniff(prn=process_packet, store=False)
    