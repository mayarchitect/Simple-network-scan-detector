def valid_address(address: str):
    parts = address.split(".")
    if len(parts) != 4:
        return False
    for part in parts:
        if len(part) > 3:
            return False
        if not part.isdecimal():
            return False
        if len(part) > 1 and part[0] == "0":
            return False
        if not (0 <= int(part) <= 255):
            return False
    return True
def valid_port(port: str):
    if not port.isdecimal():
        return False
    if not(0 <= int(port) <= 65535):
        return False
    return True
def valid_mode(mode: str):
    if mode.lower() == "host":
        return True
    elif mode.lower() == "unit":
        return True
    else:
        return False
def info_checker(cfg, info, validator, msg):
    print(f"Неопределенный или неправильный {msg.lower()}")
    while True:
        print(f"Введите {msg.lower()}")
        info_work = input("> ").strip()
        if validator(info_work):
            if not cfg.has_section("main"):
                cfg.add_section("main")
            cfg["main"][info] = info_work
            with open("transport_config.ini", "w", encoding="utf-8") as f:
                cfg.write(f)
            return info_work
        else:
            print(f"{msg.capitalize()} имеет неправильный формат")