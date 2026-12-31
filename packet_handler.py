import asyncio
from collections import defaultdict
from scapy.all import *
import time, configparser, sys
from datetime import datetime
from functions import valid_address, valid_port, info_checker, valid_mode
prog_mode = 0
cfg = configparser.ConfigParser()
cfg.read('transport_config.ini', encoding='utf-8')
host = cfg.get("main", "HOST_ADDRESS", fallback="")
self = cfg.get("main", "SELF_ADDRESS", fallback="")
mode = cfg.get("main", "MODE", fallback="")
port = cfg.get("main", "PORT", fallback="")
if not host or not valid_address(host):
    print("Введите данные устройств, при выборе одного и того же адреса хосту и себе, вы перейдете в режим хоста.")
    host = info_checker(cfg, "HOST_ADDRESS", valid_address, "Адрес хоста")
if not self or not valid_address(self): self = info_checker(cfg, "SELF_ADDRESS", valid_address, "Сообственный адрес")
if not port or not valid_port(port): port = info_checker(cfg, "PORT", valid_port, "Порт")
if not mode or not valid_mode(mode): mode = info_checker(cfg, "MODE", valid_mode, "Режим устройства [host]/[unit]")
print('Отредактировать данные можно в конифге.')
if mode == "host":
    prog_mode = 1
    print("Хост устройство.")


port_log = defaultdict(dict)
threshold = 20
window = 10
last_alert_times = {}

async def communicator(queue, selfip, hostip, port):
    while True:
        alert = await queue.get()
        alert_message = f'Сканируется {selfip} c {alert}!'.encode('utf-8')
        try:
            _, writer = await asyncio.wait_for(asyncio.open_connection(hostip, int(port)), timeout=3)
            try:
                writer.write(alert_message + b"\n")
                await asyncio.wait_for(writer.drain(), timeout=3)
            finally:
                writer.close()
                await writer.wait_closed()
        except asyncio.CancelledError:
            raise
        except OSError as e:
            print(f"Не удалось отправить алерт: {e}")
        finally:
            queue.task_done()

async def alert_reader(reader, writer, log_path="alerts.log"):
    try:
        while True:
            line = await reader.readline()
            if not line:
                break
            msg = line.decode("utf-8", errors="replace").rstrip("\r\n")
            if msg:
                append_alert_log("С устройства:", f"{msg} Время: {datetime.now()}", log_path=log_path)
                print("С устройства", f"{msg} Время: {datetime.now()}")
    finally:
        writer.close()
        await writer.wait_closed()

async def process_packet(queue, alerts):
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
                        if prog_mode == 1:
                            append_alert_log("Локально", f"Сканируется {self} с {pkt[IP].src}! Время: {datetime.now()}")
                            print("Локально:", f"Сканируется {self} с {pkt[IP].src}! Время: {datetime.now()}")
                        else:
                            alerts.put_nowait(pkt[IP].src)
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

def append_alert_log(source, message, log_path = "alerts.log"):
    line = f"{source}: {message}\n"
    with open(log_path, "a", encoding="utf-8") as f:
        f.write(line)
        f.flush()

async def main0():
    print("Поиск сканирований...")
    alert_queue = asyncio.Queue()
    loop = asyncio.get_running_loop()
    packet_queue = asyncio.Queue(maxsize=200)
    def packet_conveyor(queue, packet, loop):
        try:
            queue.put_nowait(packet)
        except asyncio.QueueFull:
            pass
    def packet_catcher(pkt):
        loop.call_soon_threadsafe(packet_conveyor, packet_queue, pkt, loop)
    tasks = [asyncio.create_task(process_packet(packet_queue, alert_queue)), asyncio.create_task(process_cleaner())]
    server = None
    if prog_mode == 0:
        tasks.append(asyncio.create_task(communicator(alert_queue, self, host, int(port))))
    else:
        server = await asyncio.start_server(alert_reader, host, int(port))
        tasks.append(asyncio.create_task(server.serve_forever()))
    sniffer = AsyncSniffer(prn=packet_catcher, store=False)
    sniffer.start()
    try:
        await asyncio.gather(*tasks)
    except Exception as e:
        print(e)
    finally:
        sniffer.stop()
        cancelled_tasks = []
        for task in tasks:
            if not task.done():
                task.cancel()
                cancelled_tasks.append(task)
        if cancelled_tasks:
            await asyncio.gather(*cancelled_tasks, return_exceptions=True)
        if server is not None:
            server.close()
            await server.wait_closed()

#async def main1():

asyncio.run(main0())
