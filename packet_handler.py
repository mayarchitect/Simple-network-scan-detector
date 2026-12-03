import asyncio
from collections import defaultdict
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
port_log = defaultdict(dict)
threshold = 20
window = 10
last_alert_times = {}

async def process_packet(queue):
    while True:
        pkt = await queue.get()
        try:
            if IP in pkt and pkt[IP].src == self:
                continue
            if IP in pkt and TCP in pkt and pkt[TCP].flags == "S":
                port_log[pkt[IP].src][pkt[TCP].dport] = time.time()
                expired = []
                now = time.time()
                for i in port_log[pkt[IP].src]:
                    if now - port_log[pkt[IP].src][i] > window:
                        expired.append(i)
                for b in expired:
                    del port_log[pkt[IP].src][b]
                if len(port_log[pkt[IP].src]) > threshold:
                    if pkt[IP].src not in last_alert_times or (now - last_alert_times[pkt[IP].src]) >= 3:
                        last_alert_times[pkt[IP].src] = now
                        print(f'{pkt[IP].src} warning at {time.time()}')
        finally:
            queue.task_done()
async def process_cleaner():
    while True:
        expired_ips = []
        await asyncio.sleep(60)
        now = time.time()
        for source_addr in port_log:
            expired_ports = []
            for source_port in port_log[source_addr]:
                if now - port_log[source_addr][source_port] > window:
                    expired_ports.append(source_port)
            for prt in expired_ports:
                del port_log[source_addr][prt]
        for source_addr in port_log:
            if port_log[source_addr] == {}:
                expired_ips.append(source_addr)
        for sa in expired_ips:
            del port_log[sa]

async def main():
    loop = asyncio.get_running_loop()
    packet_queue = asyncio.Queue(maxsize=200)
    def packet_conveyor(queue, packet, loop):
        try:
            queue.put_nowait(packet)
        except asyncio.QueueFull:
            pass
    def packet_catcher(pkt):
        loop.call_soon_threadsafe(packet_conveyor, packet_queue, pkt, loop)
    packet_worker = asyncio.create_task(process_packet(packet_queue))
    clean_worker = asyncio.create_task(process_cleaner())
    sniffer = AsyncSniffer(prn=packet_catcher, store=False)
    sniffer.start()
    try:
        await asyncio.gather(packet_worker, clean_worker)
    except Exception as e:
        print(e)
    finally:
        sniffer.stop()
        cancelled_tasks = []
        for task in (packet_worker, clean_worker):
            if not task.done():
                task.cancel()
                cancelled_tasks.append(task)
        if cancelled_tasks:
            await asyncio.gather(*cancelled_tasks, return_exceptions=True)
asyncio.run(main())
