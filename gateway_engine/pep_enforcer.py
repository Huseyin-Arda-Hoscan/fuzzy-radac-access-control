#!/usr/bin/env python3
"""
Politika Yürütme Noktası (PEP - Policy Enforcement Point)
Dinamik çoklu-IP otomasyonunu (TIER_0 .. TIER_3) ve manuel güvenlik duvarı
kurallarını (IP Engelle, Whitelist, Port Engeli, Özel Hız Sınırı) Linux ağ katmanında
iptables (PEP_ENFORCE zinciri) ve per-IP tc HTB kurallarıyla gerçek zamanlı uygular.
"""
import json
import subprocess
import time


class PEPEnforcer:
    def __init__(self, client_ip="192.168.50.10", server_ip="192.168.60.20"):
        self.client_ip = client_ip
        self.server_ip = server_ip
        self.ip_tiers = {}
        self.manual_rules = {}  # key -> {"ip": str, "action": str, "ports": str, "rate_kbit": int}
        self._last_snapshot = None
        self.client_iface = self._detect_iface_for_subnet("192.168.50.")
        self.server_iface = self._detect_iface_for_subnet("192.168.60.")
        self._init_chains()

    @property
    def current_tier(self):
        return self.ip_tiers.get(self.client_ip)

    def _detect_iface_for_subnet(self, prefix="192.168.60.") -> str:
        try:
            out = subprocess.check_output(["ip", "-o", "-4", "addr", "show"], text=True)
            for line in out.splitlines():
                if prefix in line:
                    return line.split()[1]
        except Exception:
            pass
        return "eth2"

    def _run(self, cmd: list):
        subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)

    def _init_chains(self):
        self._run(["iptables", "-N", "PEP_ENFORCE"])
        self._run(["iptables", "-F", "PEP_ENFORCE"])
        self._run(["iptables", "-D", "FORWARD", "-j", "PEP_ENFORCE"])
        self._run(["iptables", "-I", "FORWARD", "1", "-j", "PEP_ENFORCE"])
        self._clear_tc()

    def _clear_tc(self):
        for iface in (self.client_iface, self.server_iface):
            if iface:
                self._run(["tc", "qdisc", "del", "dev", iface, "root"])

    def _sync_tc_per_ip(self, shaped_ips: dict):
        """
        shaped_ips: {ip_str: (rate_kbit, burst_kbit)}
        Diğer masum dinamik IP'lerin hızını etkilemeden yalnızca kısıtlı IP'leri tc HTB + u32 ile daraltır.
        """
        self._clear_tc()
        if not shaped_ips:
            return

        for idx_iface, iface in enumerate((self.server_iface, self.client_iface)):
            if not iface:
                continue
            # Root HTB + varsayılan kısıtsız 1:999 sınıfı
            self._run(["tc", "qdisc", "replace", "dev", iface, "root", "handle", "1:", "htb", "default", "999"])
            self._run(["tc", "class", "replace", "dev", iface, "parent", "1:", "classid", "1:999", "htb", "rate", "1000mbit"])

            match_dir = "src" if idx_iface == 0 else "dst"
            for cid_offset, (ip, (rate_kbit, burst_kbit)) in enumerate(sorted(shaped_ips.items()), start=10):
                cid = f"1:{cid_offset}"
                self._run([
                    "tc", "class", "replace", "dev", iface, "parent", "1:", "classid", cid,
                    "htb", "rate", f"{rate_kbit}kbit", "ceil", f"{rate_kbit}kbit", "burst", f"{burst_kbit}kbit",
                ])
                target_match = ip if "/" in ip else f"{ip}/32"
                self._run([
                    "tc", "filter", "replace", "dev", iface, "protocol", "ip", "parent", "1:", "prio", "1",
                    "u32", "match", "ip", match_dir, target_match, "flowid", cid,
                ])

    def set_manual_rule(self, rule_id: str, ip: str, action: str, ports: str = "", rate_kbit: int = 256):
        self.manual_rules[rule_id] = {
            "ip": ip.strip(),
            "action": action.upper().strip(),
            "ports": (ports or "").strip(),
            "rate_kbit": int(rate_kbit or 256),
        }
        return self.sync_rules()

    def remove_manual_rule(self, rule_id: str):
        self.manual_rules.pop(rule_id, None)
        return self.sync_rules()

    def flush_manual_rules(self):
        self.manual_rules.clear()
        return self.sync_rules()

    def _apply_auto_tier_iptables(self, ip: str, tier: str, shaped_ips: dict):
        if tier == "TIER_0_ALLOW":
            self._run(["iptables", "-A", "PEP_ENFORCE", "-s", ip, "-d", self.server_ip, "-j", "ACCEPT"])
        elif tier == "TIER_1_RATELIMIT":
            shaped_ips[ip] = (256, 16)
            self._run([
                "iptables", "-A", "PEP_ENFORCE", "-s", ip, "-d", self.server_ip,
                "-m", "limit", "--limit", "15/sec", "--limit-burst", "20", "-j", "ACCEPT",
            ])
            self._run(["iptables", "-A", "PEP_ENFORCE", "-s", ip, "-d", self.server_ip, "-j", "DROP"])
        elif tier == "TIER_2_RESTRICT":
            shaped_ips[ip] = (128, 8)
            self._run([
                "iptables", "-A", "PEP_ENFORCE", "-s", ip, "-d", self.server_ip,
                "-p", "tcp", "-m", "multiport", "--dports", "8080,22,9000", "-j", "REJECT",
            ])
            self._run([
                "iptables", "-A", "PEP_ENFORCE", "-s", ip, "-d", self.server_ip,
                "-p", "tcp", "--dport", "80", "-m", "limit", "--limit", "5/sec", "-j", "ACCEPT",
            ])
            self._run(["iptables", "-A", "PEP_ENFORCE", "-s", ip, "-d", self.server_ip, "-j", "DROP"])
        elif tier == "TIER_3_QUARANTINE":
            self._run(["iptables", "-A", "PEP_ENFORCE", "-s", ip, "-d", self.server_ip, "-j", "DROP"])

    def sync_rules(self) -> float:
        """Mevcut manuel kuralları + dinamik IP kademelerini tek atomik geçişte uygular."""
        t0 = time.perf_counter_ns()
        snapshot = json.dumps(
            {"tiers": self.ip_tiers, "manual": self.manual_rules},
            sort_keys=True,
        )
        if snapshot == self._last_snapshot:
            t1 = time.perf_counter_ns()
            return round((t1 - t0) / 1_000_000.0, 3)

        self._run(["iptables", "-F", "PEP_ENFORCE"])
        shaped_ips = {}
        overridden_ips = set()

        # 1. Önce Manuel Güvenlik Duvarı Kuralları uygulanır (öncelikli)
        for rule_id in sorted(self.manual_rules.keys()):
            rule = self.manual_rules[rule_id]
            ip = rule["ip"]
            act = rule["action"]
            ports = rule.get("ports", "")
            rate = int(rule.get("rate_kbit", 256))
            src_args = ["-s", ip] if ip and ip not in ("*", "ANY", "0.0.0.0/0") else []

            if act in ("DROP", "BLOCK_IP"):
                self._run(["iptables", "-A", "PEP_ENFORCE"] + src_args + ["-j", "DROP"])
                if ip:
                    overridden_ips.add(ip)
            elif act in ("ACCEPT", "WHITELIST_IP"):
                self._run(["iptables", "-A", "PEP_ENFORCE"] + src_args + ["-j", "ACCEPT"])
                if ip:
                    overridden_ips.add(ip)
            elif act in ("REJECT_PORTS", "BLOCK_PORT") and ports:
                self._run(
                    ["iptables", "-A", "PEP_ENFORCE"]
                    + src_args
                    + ["-p", "tcp", "-m", "multiport", "--dports", ports, "-j", "REJECT"]
                )
            elif act in ("RATELIMIT", "RATELIMIT_IP") and ip:
                shaped_ips[ip] = (rate, max(8, rate // 16))
                self._run([
                    "iptables", "-A", "PEP_ENFORCE", "-s", ip, "-d", self.server_ip,
                    "-m", "limit", "--limit", "15/sec", "--limit-burst", "20", "-j", "ACCEPT",
                ])
                overridden_ips.add(ip)

        # 2. Ardından manuel olarak tam geçersiz kılınmamış dinamik IP'lerin RAdAC kademeleri
        for ip, tier in sorted(self.ip_tiers.items()):
            if ip in overridden_ips:
                continue
            self._apply_auto_tier_iptables(ip, tier, shaped_ips)

        self._sync_tc_per_ip(shaped_ips)
        self._last_snapshot = snapshot
        t1 = time.perf_counter_ns()
        return round((t1 - t0) / 1_000_000.0, 3)

    def enforce_all(self, tiers_by_ip: dict) -> float:
        """Tüm dinamik IP'lerin kademelerini günceller ve uygulama süresini (ms) döndürür."""
        self.ip_tiers = dict(tiers_by_ip)
        return self.sync_rules()

    def enforce(self, tier: str, client_ip: str = None) -> float:
        """Tek IP veya varsayılan client_ip için geriye dönük uyumlu enforce çağrısı."""
        ip = client_ip or self.client_ip
        self.ip_tiers[ip] = tier
        return self.sync_rules()

    def get_iptables_snapshot(self) -> str:
        try:
            return subprocess.check_output(
                ["iptables", "-L", "PEP_ENFORCE", "-v", "-n", "--line-numbers"],
                stderr=subprocess.STDOUT,
                text=True,
            )
        except Exception as e:
            return f"[HATA] iptables okunamadı: {e}"

    def get_tc_snapshot(self) -> str:
        lines = []
        for iface in (self.server_iface, self.client_iface):
            if not iface:
                continue
            try:
                out = subprocess.check_output(
                    ["tc", "class", "show", "dev", iface],
                    stderr=subprocess.STDOUT,
                    text=True,
                ).strip()
                if out:
                    lines.append(f"--- {iface} ---\n{out}")
            except Exception:
                pass
        return "\n".join(lines) if lines else "(Aktif tc bant genişliği kısıtlaması yok)"

    def cleanup(self):
        self._run(["iptables", "-F", "PEP_ENFORCE"])
        self._clear_tc()
        self.ip_tiers.clear()
        self.manual_rules.clear()
        self._last_snapshot = None
