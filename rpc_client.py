import getpass
import time
from typing import Optional

import psutil
import requests

GAMES = {
    "cs2.exe": "Counter-Strike 2",
    "robloxplayerbeta.exe": "Roblox",
    "valorant-win64-shipping.exe": "VALORANT",
    "fortniteclient-win64-shipping.exe": "Fortnite",
    "gta5.exe": "Grand Theft Auto V",
    "eldenring.exe": "ELDEN RING",
    "overwatch.exe": "Overwatch 2",
    "rocketleague.exe": "Rocket League",
    "r5apex.exe": "Apex Legends",
    "dota2.exe": "Dota 2",
    "minecraft.windows.exe": "Minecraft",
    "javaw.exe": "Minecraft Java",
}

def detect_game() -> Optional[str]:
    for proc in psutil.process_iter(["name", "cmdline"]):
        try:
            name = (proc.info.get("name") or "").lower()
            if name not in GAMES:
                continue
            if name == "javaw.exe":
                command = " ".join(proc.info.get("cmdline") or []).lower()
                if "minecraft" not in command and "net.minecraft.client.main.main" not in command:
                    continue
            return GAMES[name]
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
    return None

def main():
    print("BazCord RPC beta — видимый локальный клиент.")
    print("Клиент проверяет только известные игровые процессы из встроенного списка.")
    base_url = input("BazCord URL [https://bazcord.onrender.com]: ").strip() or "https://bazcord.onrender.com"
    base_url = base_url.rstrip("/")
    token = getpass.getpass("RPC token (из настроек BazCord): ").strip()
    if not token:
        print("Токен не указан.")
        return

    session = requests.Session()
    session.headers.update({"Authorization": "Bearer " + token, "Content-Type": "application/json"})
    last_activity = object()
    print("RPC запущен. Остановка: Ctrl+C.")
    try:
        while True:
            activity = detect_game()
            if activity != last_activity:
                try:
                    response = session.patch(base_url + "/rpc/activity", json={"activity": activity}, timeout=8)
                    if response.status_code == 401:
                        print("Токен недействителен или отозван. Создай новый в настройках.")
                        break
                    response.raise_for_status()
                    print("Активность:", activity or "не показывается")
                    last_activity = activity
                except requests.RequestException as exc:
                    print("Не удалось обновить RPC:", exc)
            time.sleep(12)
    except KeyboardInterrupt:
        print("\nОстанавливаю RPC...")
    finally:
        try:
            session.patch(base_url + "/rpc/activity", json={"activity": None}, timeout=5)
        except requests.RequestException:
            pass
        session.close()
        print("RPC выключен.")

if __name__ == "__main__":
    main()
