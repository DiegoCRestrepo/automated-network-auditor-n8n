import os
import json
from datetime import datetime, timezone
import nmap
import requests
from dotenv import load_dotenv

load_dotenv()

TARGET_HOST = os.getenv("TARGET_HOST", "127.0.0.1")
N8N_WEBHOOK_URL = os.getenv("N8N_WEBHOOK_URL", "")
BASELINE_FILE = "baseline_scan.json"


def run_nmap_scan(target: str) -> dict:
    nm = nmap.PortScanner()
    print(f"[*] Scanning target: {target} ...")
    # -sV: service version detection | -T4: faster execution | --top-ports 100
    nm.scan(hosts=target, arguments="-sT -sV --version-light -T4 -F")

    scan_results = {}
    for host in nm.all_hosts():
        host_data = {
            "state": nm[host].state(),
            "protocols": {}
        }
        for proto in nm[host].all_protocols():
            ports = sorted(nm[host][proto].keys())
            host_data["protocols"][proto] = {}
            for port in ports:
                port_info = nm[host][proto][port]
                if port_info["state"] == "open":
                    host_data["protocols"][proto][str(port)] = {
                        "state": port_info["state"],
                        "service": port_info.get("name", "unknown"),
                        "product": port_info.get("product", ""),
                        "version": port_info.get("version", "")
                    }
        scan_results[host] = host_data

    return scan_results


def load_baseline(filepath: str) -> dict:
    if not os.path.exists(filepath):
        return {}
    with open(filepath, "r", encoding="utf-8") as f:
        return json.load(f)


def save_baseline(filepath: str, data: dict) -> None:
    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=4)


def detect_changes(old_data: dict, new_data: dict) -> list:
    changes = []
    for host, host_info in new_data.items():
        old_host = old_data.get(host, {})
        old_protos = old_host.get("protocols", {})
        new_protos = host_info.get("protocols", {})

        for proto, ports in new_protos.items():
            old_ports = old_protos.get(proto, {})
            for port, details in ports.items():
                if port not in old_ports:
                    changes.append({
                        "type": "NEW_OPEN_PORT",
                        "host": host,
                        "protocol": proto,
                        "port": port,
                        "details": details
                    })

            for old_port, old_details in old_ports.items():
                if old_port not in ports:
                    changes.append({
                        "type": "PORT_CLOSED",
                        "host": host,
                        "protocol": proto,
                        "port": old_port,
                        "details": old_details
                    })
    return changes


def send_to_n8n(payload: dict) -> None:
    if not N8N_WEBHOOK_URL:
        print("[!] N8N_WEBHOOK_URL not configured. Skipping webhook alert.")
        return

    try:
        response = requests.post(N8N_WEBHOOK_URL, json=payload, timeout=10)
        response.raise_for_status()
        print(f"[+] Alert successfully sent to n8n (Status: {response.status_code})")
    except requests.RequestException as e:
        print(f"[-] Failed to send webhook to n8n: {e}")


def main():
    current_scan = run_nmap_scan(TARGET_HOST)
    previous_scan = load_baseline(BASELINE_FILE)

    if not previous_scan:
        print("[+] First scan completed. Saving initial baseline...")
        save_baseline(BASELINE_FILE, current_scan)
        return

    changes = detect_changes(previous_scan, current_scan)

    if changes:
        print(f"[!] {len(changes)} network change(s) detected!")
        alert_payload = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "target": TARGET_HOST,
            "changes_count": len(changes),
            "changes": changes,
            "full_snapshot": current_scan
        }
        send_to_n8n(alert_payload)
        save_baseline(BASELINE_FILE, current_scan)
    else:
        print("[+] No changes detected against baseline.")


if __name__ == "__main__":
    main()
