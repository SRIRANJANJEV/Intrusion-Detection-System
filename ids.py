"""
Raspberry Pi Intrusion Detection System (IDS)
Author: Science Exhibition Ready Version
Run using: sudo python3 ids.py
"""

import subprocess
import time
import os
from gpiozero import LED

# ==============================
# CONFIGURATION
# ==============================

NETWORK_INTERFACE = "wlan0"
SCAN_INTERVAL = 10  # seconds
AUTHORIZED_FILE = "authorized_devices.txt"
LOG_DIR = "logs"
LOG_FILE = os.path.join(LOG_DIR, "intrusions.txt")

# GPIO Pins
GREEN_LED_PIN = 17
RED_LED_PIN = 27

# ==============================
# INITIALIZE LEDS
# ==============================

green_led = LED(GREEN_LED_PIN)
red_led = LED(RED_LED_PIN)


# ==============================
# HELPER FUNCTIONS
# ==============================

def create_log_directory():
    """Create logs directory if it doesn't exist."""
    if not os.path.exists(LOG_DIR):
        os.makedirs(LOG_DIR)
        print("[INFO] Logs directory created.")


def load_authorized_devices():
    """Load authorized MAC addresses from file."""
    try:
        with open(AUTHORIZED_FILE, "r") as file:
            authorized = {line.strip().lower() for line in file if line.strip()}
        print(f"[INFO] Loaded {len(authorized)} authorized devices.")
        return authorized
    except FileNotFoundError:
        print("[ERROR] authorized_devices.txt not found!")
        return set()


def run_arp_scan():
    """Run arp-scan command and return detected MAC addresses."""
    try:
        result = subprocess.run(
            ["sudo", "arp-scan", "--interface=" + NETWORK_INTERFACE, "--localnet"],
            capture_output=True,
            text=True,
            check=True
        )
        return result.stdout
    except subprocess.CalledProcessError:
        print("[ERROR] arp-scan failed. Retrying...")
        return None


def extract_mac_addresses(scan_output):
    """Extract MAC addresses from arp-scan output."""
    mac_addresses = set()

    for line in scan_output.split("\n"):
        if ":" in line:
            parts = line.split()
            if len(parts) >= 2:
                mac = parts[1].lower()
                if len(mac) == 17:  # Valid MAC length
                    mac_addresses.add(mac)

    return mac_addresses


def log_intrusion(mac_address):
    """Log intrusion details to file."""
    timestamp = time.strftime("%Y-%m-%d %H:%M:%S")
    log_entry = f"{timestamp} - Unauthorized device detected: {mac_address}\n"

    with open(LOG_FILE, "a") as log_file:
        log_file.write(log_entry)

    print("[ALERT] Intrusion logged.")


# ==============================
# MAIN IDS LOOP
# ==============================

def main():
    print("\n========== SYSTEM BOOTING ==========")
    create_log_directory()

    authorized_devices = load_authorized_devices()

    if not authorized_devices:
        print("[WARNING] No authorized devices loaded!")

    print("========== IDS STARTED ==========\n")

    green_led.on()  # System running indicator

    while True:
        print("[STATUS] Scanning network...")
        red_led.off()

        scan_output = run_arp_scan()

        if scan_output is None:
            time.sleep(SCAN_INTERVAL)
            continue

        detected_devices = extract_mac_addresses(scan_output)

        print(f"[INFO] Devices detected: {len(detected_devices)}")
        for mac in detected_devices:
            print(f"   → {mac}")

        # Check for intrusions
        for mac in detected_devices:
            if mac not in authorized_devices:
                print(f"[WARNING] Intrusion detected: {mac}")
                red_led.on()
                log_intrusion(mac)

        time.sleep(SCAN_INTERVAL)


# ==============================
# ENTRY POINT
# ==============================

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[INFO] IDS stopped by user.")
        green_led.off()
        red_led.off()
