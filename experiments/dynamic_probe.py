#!/usr/bin/env python3
"""
İstemci VM (client) Üzerinde Dinamik Kaynak IP ve Çoklu Saldırı/Trafik Yardımcı Aracı.
Belirli bir kaynak IP'den (192.168.50.x) gerçek HTTP isteği, port taraması,
yavaş/gizli (low-and-slow) tarama veya iperf3 arka plan yükü üretir.
"""
import argparse
import json
import socket
import subprocess
import sys
import time
import urllib.request


SERVER_IP = "192.168.60.20"


def ensure_client_ip(src_ip: str):
    """50.0/24 arayüzüne dinamik ikincil IP ekler ve Gateway üzerinden rotayı garanti eder."""
    try:
        out = subprocess.check_output(["ip", "-o", "-4", "addr", "show"], text=True)
        iface = None
        for line in out.splitlines():
            if "192.168.50." in line:
                iface = line.split()[1]
                if src_ip in line:
                    return iface
        if iface:
            subprocess.run(["sudo", "ip", "addr", "add", f"{src_ip}/24", "dev", iface], check=False)
            subprocess.run(["sudo", "ip", "route", "replace", "192.168.60.0/24", "via", "192.168.50.2"], check=False)
        return iface
    except Exception:
        return None


def http_probe(src_ip: str, port: int, path: str = "/status", timeout: float = 0.8) -> dict:
    """Belirli kaynak IP'ye bağlanarak HTTP GET isteği atar (urllib/socket bind)."""
    t0 = time.perf_counter()
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.bind((src_ip, 0))
        s.connect((SERVER_IP, port))
        req = f"GET {path} HTTP/1.1\r\nHost: {SERVER_IP}:{port}\r\nConnection: close\r\n\r\n".encode()
        s.sendall(req)
        chunks = []
        while True:
            data = s.recv(65536)
            if not data:
                break
            chunks.append(data)
        raw = b"".join(chunks)
        lat_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        ok = b"200 OK" in raw[:64]
        body_len = max(0, len(raw) - (raw.find(b"\r\n\r\n") + 4 if b"\r\n\r\n" in raw else 0))
        return {"ok": ok, "latency_ms": lat_ms, "bytes": body_len}
    except Exception as e:
        lat_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return {"ok": False, "latency_ms": lat_ms, "bytes": 0, "error": str(e)}
    finally:
        s.close()


def port_scan(src_ip: str, ports: list, timeout: float = 0.06, delay: float = 0.0) -> dict:
    reached = []
    for p in ports:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            s.bind((src_ip, 0))
            if s.connect_ex((SERVER_IP, p)) == 0:
                reached.append(p)
        except Exception:
            pass
        finally:
            s.close()
        if delay > 0:
            time.sleep(delay)
    return {"attempted": len(ports), "reached": len(reached), "open_ports": reached}


def run_iperf(src_ip: str, duration: int = 8) -> dict:
    try:
        out = subprocess.check_output(
            ["iperf3", "-c", SERVER_IP, "-B", src_ip, "-t", str(duration), "-J"],
            stderr=subprocess.STDOUT,
            text=True,
            timeout=duration + 10,
        )
        data = json.loads(out)
        bps = data.get("end", {}).get("sum_received", {}).get("bits_per_second") or data.get("end", {}).get("sum_sent", {}).get("bits_per_second", 0.0)
        return {"ok": True, "kbps": round(bps / 1000.0, 1)}
    except Exception as e:
        return {"ok": False, "kbps": 0.0, "error": str(e)}


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_add = sub.add_parser("ensure-ip")
    p_add.add_argument("--ip", required=True)

    p_http = sub.add_parser("http")
    p_http.add_argument("--ip", default="192.168.50.10")
    p_http.add_argument("--port", type=int, default=80)
    p_http.add_argument("--path", default="/status")
    p_http.add_argument("--timeout", type=float, default=0.8)

    p_scan = sub.add_parser("scan")
    p_scan.add_argument("--ip", default="192.168.50.10")
    p_scan.add_argument("--ports", default="21,22,23,25,53,80,110,135,139,443,445,1433,3306,3389,5432,8080,8443,9000")
    p_scan.add_argument("--timeout", type=float, default=0.06)
    p_scan.add_argument("--delay", type=float, default=0.0)

    p_ipf = sub.add_parser("iperf")
    p_ipf.add_argument("--ip", default="192.168.50.10")
    p_ipf.add_argument("--duration", type=int, default=6)

    p_l7 = sub.add_parser("l7-attack")
    p_l7.add_argument("--ip", default="192.168.50.10")
    p_l7.add_argument("--port", type=int, default=80)
    p_l7.add_argument("--path", default="/api?id=1%20or%201=1")
    p_l7.add_argument("--timeout", type=float, default=1.0)

    args = parser.parse_args()
    if args.cmd == "ensure-ip":
        iface = ensure_client_ip(args.ip)
        print(json.dumps({"ok": True, "ip": args.ip, "iface": iface}))
    elif args.cmd == "http":
        ensure_client_ip(args.ip)
        print(json.dumps(http_probe(args.ip, args.port, args.path, args.timeout)))
    elif args.cmd == "l7-attack":
        ensure_client_ip(args.ip)
        res = http_probe(args.ip, args.port, args.path, args.timeout)
        res["payload"] = args.path
        print(json.dumps(res))
    elif args.cmd == "scan":
        ensure_client_ip(args.ip)
        ports = [int(x.strip()) for x in args.ports.split(",") if x.strip()]
        print(json.dumps(port_scan(args.ip, ports, args.timeout, args.delay)))
    elif args.cmd == "iperf":
        ensure_client_ip(args.ip)
        print(json.dumps(run_iperf(args.ip, args.duration)))


if __name__ == "__main__":
    main()
