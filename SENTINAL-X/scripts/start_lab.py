"""
scripts/start_lab.py — Cross-platform Sentinel-X Live Lab launcher.

Starts Defense Center on 0.0.0.0:8000 and REDLAB on 0.0.0.0:9000.
Detects LAN IP and prints access URLs for both local and mobile devices.
"""
from __future__ import annotations

import argparse
import os
import signal
import sys
import time
from pathlib import Path

# Add project root to sys.path
BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

import uvicorn
from services.ip_utils import detect_lan_ip
from config.settings import settings


def print_banner(lan_ip: str):
    print("=" * 68)
    print("  SENTINEL-X LIVE LAB — DEFENSE & ADVERSARY SIMULATION SUITE")
    print("=" * 68)
    print()
    print("  [+] Defense Center (SOC Console):")
    print(f"      Local:  http://127.0.0.1:8000")
    print(f"      LAN:    http://{lan_ip}:8000")
    print(f"      API:    http://127.0.0.1:8000/docs")
    print()
    print("  [+] REDLAB (Adversary Simulator):")
    print(f"      Local:  http://127.0.0.1:9000")
    print(f"      LAN:    http://{lan_ip}:9000  <-- (Open this on your mobile phone)")
    print()
    print("=" * 68)
    print("  Both servers binding to 0.0.0.0. Press Ctrl+C to terminate.")
    print("=" * 68)
    print()


def main():
    parser = argparse.ArgumentParser(description="Start Sentinel-X Live Lab")
    parser.add_argument(
        "--service",
        choices=["all", "defense", "redlab"],
        default="all",
        help="Which service to launch (default: all)",
    )
    args = parser.parse_args()

    lan_ip = detect_lan_ip(settings.lan_ip_override)

    if args.service == "defense":
        print(f"Starting Defense Center on 0.0.0.0:8000 (LAN: http://{lan_ip}:8000)...")
        uvicorn.run("backend.main:app", host="0.0.0.0", port=8000, reload=False)
    elif args.service == "redlab":
        print(f"Starting REDLAB on 0.0.0.0:9000 (LAN: http://{lan_ip}:9000)...")
        uvicorn.run("backend.redlab_server:app", host="0.0.0.0", port=9000, reload=False)
    else:
        import multiprocessing
        print_banner(lan_ip)

        p_defense = multiprocessing.Process(
            target=uvicorn.run,
            args=("backend.main:app",),
            kwargs={"host": "0.0.0.0", "port": 8000, "log_level": "info"},
        )
        p_redlab = multiprocessing.Process(
            target=uvicorn.run,
            args=("backend.redlab_server:app",),
            kwargs={"host": "0.0.0.0", "port": 9000, "log_level": "info"},
        )

        p_defense.start()
        p_redlab.start()

        def shutdown(sig, frame):
            print("\nStopping Sentinel-X Live Lab...")
            p_defense.terminate()
            p_redlab.terminate()
            p_defense.join()
            p_redlab.join()
            print("Services stopped.")
            sys.exit(0)

        signal.signal(signal.SIGINT, shutdown)
        signal.signal(signal.SIGTERM, shutdown)

        try:
            while p_defense.is_alive() and p_redlab.is_alive():
                time.sleep(0.5)
        except KeyboardInterrupt:
            shutdown(None, None)


if __name__ == "__main__":
    main()
