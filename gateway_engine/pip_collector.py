#!/usr/bin/env python3
"""
Politika Bilgi Noktası (PIP - Policy Information Point)
Gateway üzerinden geçen tüm dinamik istemci IP'lerinin gerçek zamanlı bağlantı
ve paket özniteliklerini (kernel conntrack -E NEW olay akışı + conntrack -L +
iptables sayaçları + context_state.json) toplar.
"""
from collections import deque
import json
import math
import os
import subprocess
import threading
import time

CONTEXT_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "context_state.json")
SURICATA_EVE_FILE = "/var/log/suricata/radac-eve.json"
GATEWAY_OWN_IPS = {"192.168.50.1", "192.168.50.2", "192.168.60.1", "192.168.60.2", "127.0.0.1"}


class PIPCollector:
    def __init__(self, client_ip="192.168.50.10", server_ip="192.168.60.20", start_listener=True):
        self.client_ip = client_ip
        self.server_ip = server_ip
        self._ensure_conntrack_hook()
        self.last_total_pkts = self._get_forward_packets()
        self.last_ip_pkts = {}
        self.last_time = time.time()
        self._lock = threading.Lock()
        self._event_window = {}  # src_ip -> deque[(ts, dport, is_syn)]
        self._ids_window = {}  # src_ip -> deque[(ts, severity, sid, sig)]
        self._window_sec = 8.0
        self._listener_proc = None
        if start_listener:
            self._start_conntrack_listener()
            self._start_ids_listener()

    def _ensure_conntrack_hook(self):
        """Ubuntu 22.04 çekirdeğinde FORWARD akışlarının nf_conntrack tarafından izlenmesini garanti eder."""
        try:
            chk = subprocess.run(
                ["iptables", "-t", "mangle", "-C", "FORWARD", "-m", "conntrack", "--ctstate", "INVALID", "-j", "ACCEPT"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False,
            )
            if chk.returncode != 0:
                subprocess.run(
                    ["iptables", "-t", "mangle", "-A", "FORWARD", "-m", "conntrack", "--ctstate", "INVALID", "-j", "ACCEPT"],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False,
                )
        except Exception:
            pass

    def _start_conntrack_listener(self):
        """Kısa ömürlü RST/SYN port taramalarını da kaçırmamak için kernel conntrack -E -e NEW olaylarını dinler."""
        def reader():
            try:
                self._listener_proc = subprocess.Popen(
                    ["conntrack", "-E", "-e", "NEW"],
                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, bufsize=1,
                )
                for line in self._listener_proc.stdout:
                    if f"dst={self.server_ip}" not in line:
                        continue
                    src_ip = None
                    dport = None
                    for tok in line.split():
                        if tok.startswith("src=") and src_ip is None:
                            src_ip = tok.split("=", 1)[1]
                        elif tok.startswith("dport="):
                            try:
                                dport = int(tok.split("=", 1)[1])
                            except ValueError:
                                pass
                            break
                    if not src_ip or src_ip in GATEWAY_OWN_IPS or src_ip == self.server_ip or dport is None:
                        continue
                    now = time.time()
                    is_syn = ("SYN_SENT" in line) or ("UNREPLIED" in line)
                    with self._lock:
                        dq = self._event_window.setdefault(src_ip, deque())
                        dq.append((now, dport, is_syn))
                        cutoff = now - self._window_sec
                        while dq and dq[0][0] < cutoff:
                            dq.popleft()
            except Exception:
                pass

        threading.Thread(target=reader, daemon=True).start()

    def _start_ids_listener(self):
        """Suricata radac-eve.json uyarılarını kontrol döngüsünü bloklamadan asenkron takip eder."""
        def reader():
            last_inode = None
            f = None
            while True:
                try:
                    if not os.path.exists(SURICATA_EVE_FILE):
                        if f is not None:
                            f.close()
                            f = None
                            last_inode = None
                        time.sleep(0.5)
                        continue
                    st = os.stat(SURICATA_EVE_FILE)
                    if f is None or st.st_ino != last_inode or st.st_size < f.tell():
                        if f is not None:
                            f.close()
                        f = open(SURICATA_EVE_FILE, "r", encoding="utf-8", errors="replace")
                        if last_inode is None:
                            f.seek(0, os.SEEK_END)
                        last_inode = st.st_ino

                    line = f.readline()
                    if not line:
                        time.sleep(0.08)
                        continue
                    ev = json.loads(line)
                    if ev.get("event_type") != "alert":
                        continue
                    src_ip = ev.get("src_ip")
                    if not src_ip or src_ip in GATEWAY_OWN_IPS or src_ip == self.server_ip:
                        continue
                    al = ev.get("alert") or {}
                    sev = int(al.get("severity") or 2)
                    sid = int(al.get("signature_id") or 0)
                    sig = str(al.get("signature") or "IDS Alert")
                    now = time.time()
                    with self._lock:
                        dq = self._ids_window.setdefault(src_ip, deque())
                        dq.append((now, sev, sid, sig))
                        cutoff = now - self._window_sec
                        while dq and dq[0][0] < cutoff:
                            dq.popleft()
                except Exception:
                    time.sleep(0.25)

        threading.Thread(target=reader, daemon=True).start()

    def clear_event_window(self, client_ip: str = None):
        with self._lock:
            if client_ip:
                self._event_window.pop(client_ip, None)
                self._ids_window.pop(client_ip, None)
            else:
                self._event_window.clear()
                self._ids_window.clear()

    def _get_forward_packets(self) -> int:
        try:
            out = subprocess.check_output(["iptables", "-L", "FORWARD", "-v", "-n", "-x"], text=True)
            total = 0
            for line in out.splitlines():
                parts = line.split()
                if len(parts) >= 2 and parts[0].isdigit():
                    total += int(parts[0])
            return total
        except Exception:
            return 0

    def _get_pep_ip_packets(self) -> dict:
        """PEP_ENFORCE zincirindeki paket sayaçlarını kaynak IP bazında toplar."""
        counts = {}
        try:
            out = subprocess.check_output(
                ["iptables", "-L", "PEP_ENFORCE", "-v", "-n", "-x"],
                stderr=subprocess.DEVNULL, text=True,
            )
            for line in out.splitlines():
                parts = line.split()
                if len(parts) >= 9 and parts[0].isdigit():
                    pkts = int(parts[0])
                    src = parts[7]
                    dst = parts[8]
                    if src not in ("0.0.0.0/0", "anywhere") and self.server_ip in dst:
                        clean_src = src.split("/")[0]
                        counts[clean_src] = counts.get(clean_src, 0) + pkts
        except Exception:
            pass
        return counts

    def _read_conntrack_lines(self) -> list:
        if os.path.exists("/proc/net/nf_conntrack"):
            try:
                with open("/proc/net/nf_conntrack", "r", encoding="utf-8") as f:
                    lines = f.readlines()
                if lines:
                    return lines
            except Exception:
                pass
        try:
            out = subprocess.check_output(["conntrack", "-L"], stderr=subprocess.DEVNULL, text=True)
            return out.splitlines()
        except Exception:
            return []

    def _inspect_conntrack_all(self, now: float) -> dict:
        """
        Kayan olay penceresini (conntrack -E NEW) + aktif conntrack -L tablosunu birleştirir.
        """
        stats = {}
        cutoff = now - self._window_sec
        rate_cutoff = now - 2.0

        with self._lock:
            for src_ip, dq in self._event_window.items():
                while dq and dq[0][0] < cutoff:
                    dq.popleft()
                if not dq:
                    continue
                ent = stats.setdefault(
                    src_ip,
                    {
                        "ports": set(),
                        "port_counts": {},
                        "ts_list": [],
                        "syn_unanswered": 0,
                        "total_conns": 0,
                        "recent_conns": 0,
                        "sensitive_targeted": False,
                        "iat_cv": None,
                        "port_entropy": 0.0,
                    },
                )
                for ts, p, is_syn in dq:
                    ent["total_conns"] += 1
                    ent["ts_list"].append(ts)
                    ent["port_counts"][p] = ent["port_counts"].get(p, 0) + 1
                    if ts >= rate_cutoff:
                        ent["recent_conns"] += 1
                    if is_syn:
                        ent["syn_unanswered"] += 1
                    ent["ports"].add(p)
                    if p in (8080, 22, 9000):
                        ent["sensitive_targeted"] = True

                # Shannon hedef port entropisi ve gürbüz gelişler-arası değişim katsayısı (Robust IAT CV)
                n_tot = ent["total_conns"]
                if n_tot > 0 and len(ent["port_counts"]) > 1:
                    ent["port_entropy"] = round(
                        -sum((c / n_tot) * math.log2(c / n_tot) for c in ent["port_counts"].values() if c > 0),
                        3,
                    )
                ts_l = ent["ts_list"]
                if len(ts_l) >= 6:
                    # Alt-milisaniye RST/yeniden iletim çiftlerini dışlayarak gerçek istekler-arası aralığı ölç
                    raw_deltas = [ts_l[i] - ts_l[i - 1] for i in range(1, len(ts_l)) if (ts_l[i] - ts_l[i - 1]) >= 0.008]
                    deltas = sorted(raw_deltas)
                    m_d = len(deltas)
                    if m_d >= 5:
                        q25 = deltas[int(0.25 * (m_d - 1))]
                        med = deltas[int(0.50 * (m_d - 1))]
                        q75 = deltas[int(0.75 * (m_d - 1))]
                        ent["iat_cv"] = round((q75 - q25) / (1.349 * max(0.005, med)), 3)

        # Eğer dinleyici yoksa veya mevcut yerleşik akışlar varsa conntrack -L'i de birleştir
        if not self._listener_proc:
            for line in self._read_conntrack_lines():
                if f"dst={self.server_ip}" not in line:
                    continue
                src_ip = None
                dports = []
                for tok in line.split():
                    if tok.startswith("src=") and src_ip is None:
                        src_ip = tok.split("=", 1)[1]
                    elif tok.startswith("dport="):
                        try:
                            dports.append(int(tok.split("=", 1)[1]))
                        except ValueError:
                            pass
                if not src_ip or src_ip in GATEWAY_OWN_IPS or src_ip == self.server_ip:
                    continue
                entry = stats.setdefault(
                    src_ip,
                    {"ports": set(), "syn_unanswered": 0, "total_conns": 0, "recent_conns": 0, "sensitive_targeted": False},
                )
                entry["total_conns"] += 1
                entry["recent_conns"] += 1
                if "SYN_SENT" in line or "TIME_WAIT" in line or "CLOSE" in line:
                    entry["syn_unanswered"] += 1
                for p in dports:
                    entry["ports"].add(p)
                    if p in (8080, 22, 9000):
                        entry["sensitive_targeted"] = True
        return stats

    def _inspect_ids_all(self, now: float) -> dict:
        """Asenkron Suricata radac-eve.json penceresinden IP bazlı IDS alarm özetini O(1) döndürür."""
        stats = {}
        cutoff = now - self._window_sec
        with self._lock:
            for src_ip, dq in self._ids_window.items():
                while dq and dq[0][0] < cutoff:
                    dq.popleft()
                if not dq:
                    continue
                max_sev = min(item[1] for item in dq)  # 1=en kritik, 3=düşük
                stats[src_ip] = {
                    "count": len(dq),
                    "max_severity": max_sev,
                    "last_signature": dq[-1][3],
                }
        return stats

    def _load_context(self) -> dict:
        default_ctx = {
            "device_posture_risk": 10.0,
            "off_hours": False,
            "resource_sensitivity": 30.0,
            "simulated_conn_rate_override": None,
            "simulated_unique_ports_override": None,
            "simulated_syn_override": None,
            "monitored_ips": [self.client_ip],
            "clients": {},
        }
        if os.path.exists(CONTEXT_FILE):
            try:
                with open(CONTEXT_FILE, "r", encoding="utf-8") as f:
                    loaded = json.load(f)
                if isinstance(loaded, dict):
                    default_ctx.update(loaded)
            except Exception:
                pass
        return default_ctx

    def collect_all(self, now: float = None) -> dict:
        """Tüm aktif ve kayıtlı dinamik IP'ler için telemetri + bağlam sözlüğü döndürür."""
        if now is None:
            now = time.time()
        dt = max(0.1, now - self.last_time)

        curr_total = self._get_forward_packets()
        total_pkt_rate = max(0.0, (curr_total - self.last_total_pkts) / dt)
        self.last_total_pkts = curr_total

        curr_ip_pkts = self._get_pep_ip_packets()
        ct_stats = self._inspect_conntrack_all(now)
        ids_stats = self._inspect_ids_all(now)
        ctx = self._load_context()

        all_ips = set(ctx.get("monitored_ips") or [self.client_ip])
        all_ips.add(self.client_ip)
        all_ips.update(ctx.get("clients", {}).keys())
        all_ips.update(ct_stats.keys())
        all_ips.update(ids_stats.keys())

        results = {}
        for ip in sorted(all_ips):
            ip_ctx = {
                "device_posture_risk": ctx.get("device_posture_risk", 10.0),
                "off_hours": ctx.get("off_hours", False),
                "resource_sensitivity": ctx.get("resource_sensitivity", 30.0),
                "simulated_conn_rate_override": ctx.get("simulated_conn_rate_override") if ip == self.client_ip else None,
                "simulated_unique_ports_override": ctx.get("simulated_unique_ports_override") if ip == self.client_ip else None,
                "simulated_syn_override": ctx.get("simulated_syn_override") if ip == self.client_ip else None,
                "simulated_ids_severity_override": ctx.get("simulated_ids_severity_override") if ip == self.client_ip else None,
                "simulated_ids_alerts_override": ctx.get("simulated_ids_alerts_override") if ip == self.client_ip else None,
                "simulated_iat_cv_override": ctx.get("simulated_iat_cv_override") if ip == self.client_ip else None,
            }
            per_client = ctx.get("clients", {}).get(ip)
            if isinstance(per_client, dict):
                ip_ctx.update(per_client)

            st = ct_stats.get(
                ip,
                {
                    "ports": set(),
                    "syn_unanswered": 0,
                    "total_conns": 0,
                    "recent_conns": 0,
                    "sensitive_targeted": False,
                    "iat_cv": None,
                    "port_entropy": 0.0,
                },
            )
            ids_st = ids_stats.get(ip, {"count": 0, "max_severity": 0, "last_signature": ""})
            unique_ports = len(st["ports"])
            syn_unanswered = st["syn_unanswered"]
            recent_rate = st["recent_conns"] / 2.0
            total_conns = st["total_conns"]
            sensitive_targeted = st["sensitive_targeted"]

            if sensitive_targeted and float(ip_ctx["resource_sensitivity"]) < 75.0:
                ip_ctx["resource_sensitivity"] = 80.0

            prev_p = self.last_ip_pkts.get(ip, curr_ip_pkts.get(ip, 0))
            ip_pkt_rate = max(0.0, (curr_ip_pkts.get(ip, 0) - prev_p) / dt) if ip in curr_ip_pkts else (
                total_pkt_rate if ip == self.client_ip else 0.0
            )
            self.last_ip_pkts[ip] = curr_ip_pkts.get(ip, 0)

            conn_rate = (
                float(ip_ctx["simulated_conn_rate_override"])
                if ip_ctx.get("simulated_conn_rate_override") is not None
                else max(ip_pkt_rate / 4.0, recent_rate)
            )
            u_ports = (
                int(ip_ctx["simulated_unique_ports_override"])
                if ip_ctx.get("simulated_unique_ports_override") is not None
                else max(1, unique_ports)
            )
            syn_cnt = (
                int(ip_ctx["simulated_syn_override"])
                if ip_ctx.get("simulated_syn_override") is not None
                else syn_unanswered
            )
            ids_sev = (
                int(ip_ctx["simulated_ids_severity_override"])
                if ip_ctx.get("simulated_ids_severity_override") is not None
                else ids_st["max_severity"]
            )
            ids_cnt = (
                int(ip_ctx["simulated_ids_alerts_override"])
                if ip_ctx.get("simulated_ids_alerts_override") is not None
                else ids_st["count"]
            )

            results[ip] = {
                "client_ip": ip,
                "timestamp": now,
                "device_posture_risk": float(ip_ctx["device_posture_risk"]),
                "off_hours": bool(ip_ctx["off_hours"]),
                "resource_sensitivity": float(ip_ctx["resource_sensitivity"]),
                "conn_rate": round(conn_rate, 2),
                "unique_ports": u_ports,
                "syn_unanswered": syn_cnt,
                "raw_pkt_rate": round(ip_pkt_rate, 2),
                "active_conntrack_flows": total_conns,
                "iat_cv": (
                    float(ip_ctx["simulated_iat_cv_override"])
                    if ip_ctx.get("simulated_iat_cv_override") is not None
                    else st.get("iat_cv")
                ),
                "port_entropy": float(st.get("port_entropy") or 0.0),
                "ids_alert_count": ids_cnt,
                "ids_max_severity": ids_sev,
                "ids_last_signature": ids_st["last_signature"],
            }

        self.last_time = now
        return results

    def collect(self) -> dict:
        """Geriye dönük uyumluluk: birincil client_ip için öznitelik döndürür."""
        all_data = self.collect_all()
        return all_data.get(
            self.client_ip,
            {
                "client_ip": self.client_ip,
                "timestamp": time.time(),
                "device_posture_risk": 10.0,
                "off_hours": False,
                "resource_sensitivity": 30.0,
                "conn_rate": 0.0,
                "unique_ports": 1,
                "syn_unanswered": 0,
                "raw_pkt_rate": 0.0,
                "active_conntrack_flows": 0,
            },
        )
