from collections import *
from scapy.all import *
import time, configparser, sys
from functions import valid_address, valid_port, info_checker, valid_mode
cfg = configparser.ConfigParser()
cfg.read('transport_config.ini', encoding='utf-8')
host = cfg.get("main", "HOST_ADDRESS", fallback="")
self = cfg.get("main", "SELF_ADDRESS", fallback="")
mode = cfg.get("main", "MODE", fallback="")
port = cfg.get("main", "PORT", fallback="")
if not host or not valid_address(host): host = info_checker(cfg, "HOST_ADDRESS", valid_address, "Адрес хоста")
if not self or not valid_address(self): self = info_checker(cfg, "SELF_ADDRESS", valid_address, "Сообственный адрес")
if not port or not valid_port(port): port = info_checker(cfg, "PORT", valid_port, "Порт")
if not mode or not valid_mode(mode): mode = info_checker(cfg, "MODE", valid_mode, "Режим устройства [host]/[unit]")
if self == host:
    print("Сообственный и адрес хоста совпадают! Измените их в конфиге")
    sys.exit(0)
print("Sniffing...")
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