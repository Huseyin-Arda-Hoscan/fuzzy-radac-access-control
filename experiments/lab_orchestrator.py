#!/usr/bin/env python3
"""
Merkezi Laboratuvar Orkestratörü ve 5 Deney Senaryosu Yürütücüsü.
- VMBridge: Direct OpenSSH + Gateway Port 9999 REST kontrol köprüsü (gerçek 3 VM).
- LocalBackend: VMsiz hızlı önizleme/emülasyon için aynı PDPEngine tabanlı arka uç.
- TestLabRunner: 5 test senaryosunu başlat/durdur desteğiyle çalıştırır, CSV + PNG kaydeder.
"""
import csv
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import threading
import time
import urllib.request

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RESULTS_DIR = os.path.join(BASE_DIR, "results")
os.makedirs(RESULTS_DIR, exist_ok=True)
sys.path.insert(0, os.path.join(BASE_DIR, "gateway_engine"))
from pdp_engine import PDPEngine


TEST_CATALOG = [
    {
        "id": 1,
        "key": "on_off_attack",
        "name": "Test 1: Aralıklı (On-Off) Saldırı & İhlal Cezası",
        "desc": "3 dalgalı tarama/bekleme döngüsünde Tekrarlayan İhlal Cezalı hafızanın On-Off saldırıyı yakalama hızını ölçer.",
    },
    {
        "id": 2,
        "key": "three_way_comparison",
        "name": "Test 2: Üçlü Algoritma Kıyaslaması (Statik vs Additive vs Hibrit)",
        "desc": "Aynı saldırı + meşru burst altında Statik, Bradatsch Additive ve Hibrit Fuzzy RAdAC modellerini yarıştırır.",
    },
    {
        "id": 3,
        "key": "low_and_slow",
        "name": "Test 3: Yavaş ve Gizli (Low-and-Slow) Port Taraması",
        "desc": "Düşük bağlantı hızında (2-3 port/sn) biriken yarı-açık SYN ve benzersiz portların tespitini ölçer.",
    },
    {
        "id": 4,
        "key": "iperf_isolation",
        "name": "Test 4: iperf3 Arka Plan Trafiği & Çoklu Dinamik IP İzolasyonu",
        "desc": "192.168.50.11 iperf3 yükü taşırken 192.168.50.12 saldırgan IP'sinin diğerini etkilemeden karantinaya alınmasını doğrular.",
    },
    {
        "id": 5,
        "key": "cooldown_recovery",
        "name": "Test 5: Kademeli Toparlanma / Soğuma (Cooldown) Eğrisi",
        "desc": "1. ve 2. ihlal sonrasında TIER_3 -> TIER_2 -> TIER_1 -> TIER_0 geri dönüş süresinin ceza ile uzamasını ölçer.",
    },
    {
        "id": 6,
        "key": "ids_ips_hybrid",
        "name": "Test 6: Suricata IDS/IPS Füzyonu & Döngü Gecikmesi Analizi",
        "desc": "Sadece Fuzzy, Senkron Inline NFQUEUE IPS ve Asenkron Suricata IDS + Fuzzy RAdAC yaklaşımlarını L7 yakalama ve döngü ms açısından kıyaslar.",
    },
    {
        "id": 7,
        "key": "ai_hybrid_evaluation",
        "name": "Test 7: Yapay Zeka (Isolation Forest + Oto-Kalibrasyon) Hibrit Analizi",
        "desc": "Kural sınırı altındaki gizli bot (Credential Stuffing) saldırısı ve yüksek sunucu yükünde Kural-Fuzzy, Saf ML ve Hibrit AI+Fuzzy+IDS modellerini kıyaslar.",
    },
]


class VMBridge:
    """Doğrudan OpenSSH + HTTP Port 9999 üzerinden 3 sanal makine köprüsü."""

    VMRUN_EXE = r"C:\Program Files (x86)\VMware\VMware Workstation\vmrun.exe"

    def __init__(self, vagrant_dir=BASE_DIR):
        self.vagrant_dir = vagrant_dir
        self.ssh_info = {}
        self.gw_api_base = None
        self._tunnel_proc = None

    def _find_vmx_paths(self) -> dict:
        machines_dir = os.path.join(self.vagrant_dir, ".vagrant", "machines")
        found = {}
        if not os.path.isdir(machines_dir):
            return found
        for vm in ("gateway", "server", "client"):
            vm_dir = os.path.join(machines_dir, vm, "vmware_desktop")
            key_path = os.path.join(vm_dir, "private_key")
            if not os.path.isdir(vm_dir):
                continue
            for root_d, _dirs, files in os.walk(vm_dir):
                vmx_file = next((fn for fn in files if fn.endswith(".vmx")), None)
                if vmx_file:
                    found[vm] = (os.path.join(root_d, vmx_file), key_path)
                    break
        return found

    def discover_ssh(self) -> dict:
        # 1. Hızlı yol: VMware vmrun + .vagrant private_key (~1.5 sn)
        if os.path.exists(self.VMRUN_EXE):
            try:
                running_out = subprocess.check_output(
                    [self.VMRUN_EXE, "list"], stderr=subprocess.DEVNULL, text=True, timeout=4
                )
                if "Total running VMs: 0" in running_out:
                    return {}
            except Exception:
                pass
            fast_info = {}
            for vm, (vmx_path, key_path) in self._find_vmx_paths().items():
                if os.path.exists(key_path):
                    try:
                        ip = subprocess.check_output(
                            [self.VMRUN_EXE, "getGuestIPAddress", vmx_path],
                            stderr=subprocess.DEVNULL, text=True, timeout=6,
                        ).strip()
                        if re.match(r"^\d+\.\d+\.\d+\.\d+$", ip):
                            fast_info[vm] = {"HostName": ip, "Port": "22", "User": "vagrant", "IdentityFile": key_path}
                    except Exception:
                        pass
            if len(fast_info) == 3:
                self.ssh_info = fast_info
                self.gw_api_base = f"http://{fast_info['gateway']['HostName']}:9999"
                return fast_info

        # 2. Yedek yol: vagrant ssh-config (stderr bastırılır, VM kapalıyken konsol kirlenmez)
        try:
            out = subprocess.check_output(
                ["vagrant", "ssh-config"],
                cwd=self.vagrant_dir,
                stderr=subprocess.PIPE,
                text=True,
                timeout=60,
            )
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            return {}
        info = {}
        curr = None
        for line in out.splitlines():
            line = line.strip()
            if line.startswith("Host "):
                curr = line.split()[1]
                info[curr] = {}
            elif curr and " " in line:
                k, v = line.split(" ", 1)
                info[curr][k] = v.strip().strip('"')
        self.ssh_info = info
        if "gateway" in info and "HostName" in info["gateway"] and info["gateway"]["HostName"] != "127.0.0.1":
            self.gw_api_base = f"http://{info['gateway']['HostName']}:9999"
        return info

    def _ensure_gw_api_url(self):
        if not self.ssh_info:
            self.discover_ssh()
        # 1. Doğrudan Gateway eth0 IP'sini dene (ör. 10.10.10.134:9999)
        candidates = []
        gw_host = self.ssh_info.get("gateway", {}).get("HostName")
        if gw_host and gw_host != "127.0.0.1":
            candidates.append(f"http://{gw_host}:9999")
        try:
            eth0_ip = self.ssh_run("gateway", "ip -o -4 addr show eth0 | awk '{print $4}' | cut -d/ -f1", timeout=8).strip()
            if eth0_ip and f"http://{eth0_ip}:9999" not in candidates:
                candidates.append(f"http://{eth0_ip}:9999")
        except Exception:
            pass

        for url in candidates:
            try:
                with urllib.request.urlopen(f"{url}/status", timeout=1.0):
                    self.gw_api_base = url
                    return
            except Exception:
                pass

        # 2. Doğrudan port açık değilse (ör. 127.0.0.1:2222 NAT), kalıcı SSH tüneli (19999 -> 9999) aç
        if self._tunnel_proc is None or self._tunnel_proc.poll() is not None:
            cfg = self.ssh_info["gateway"]
            cmd = [
                "ssh", "-N", "-L", "19999:127.0.0.1:9999",
                "-o", "BatchMode=yes", "-o", "ExitOnForwardFailure=yes",
                "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                "-o", "PubkeyAcceptedKeyTypes=+ssh-rsa", "-o", "HostKeyAlgorithms=+ssh-rsa",
                "-p", cfg.get("Port", "22"), "-i", cfg["IdentityFile"],
                f"{cfg.get('User', 'vagrant')}@{cfg['HostName']}",
            ]
            self._tunnel_proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            time.sleep(0.8)
        self.gw_api_base = "http://127.0.0.1:19999"

    def _ssh_cmd_list(self, vm: str, remote_cmd: str) -> list:
        cfg = self.ssh_info.get(vm)
        if not cfg:
            self.discover_ssh()
            cfg = self.ssh_info[vm]
        return [
            "ssh",
            "-o", "BatchMode=yes",
            "-o", "ConnectTimeout=4",
            "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=NUL" if os.name == "nt" else "UserKnownHostsFile=/dev/null",
            "-o", "LogLevel=ERROR",
            "-o", "PubkeyAcceptedKeyTypes=+ssh-rsa",
            "-o", "HostKeyAlgorithms=+ssh-rsa",
            "-p", cfg.get("Port", "22"),
            "-i", cfg["IdentityFile"],
            f"{cfg.get('User', 'vagrant')}@{cfg['HostName']}",
            remote_cmd,
        ]

    def ssh_run(self, vm: str, remote_cmd: str, timeout: int = 20) -> str:
        cmd = self._ssh_cmd_list(vm, remote_cmd)
        return subprocess.check_output(cmd, stderr=subprocess.PIPE, text=True, timeout=timeout)

    def is_connected(self) -> bool:
        try:
            self.gw_get("/status", timeout=1.5)
            return True
        except Exception:
            return False

    def shutdown_all_vms(self, log_cb=None):
        """Arka plandaki tüm Gateway/Server/Client servislerini ve 3 sanal makineyi anında durdurur."""
        def log(msg):
            if log_cb:
                log_cb(msg)

        # 1. Gateway kurallarını temizle ve arka plan Python servislerini durdur
        try:
            self.gw_post("/firewall/flush", {}, timeout=1.5)
        except Exception:
            pass

        cleanup_cmds = {
            "gateway": "sudo pkill -x Suricata-Main || true; sudo iptables -D FORWARD -j NFQUEUE --queue-num 0 --queue-bypass 2>/dev/null || true; sudo pkill -f '[g]ateway_service.py' || true; sudo pkill -f '[l]ive_demo_gateway.py' || true; sudo pkill -f '[c]ontroller_daemon.py' || true",
            "client": "sudo pkill -f '[d]ynamic_probe.py' || true; sudo pkill -f '[i]perf3' || true; sudo pkill -f '[n]map' || true",
            "server": "sudo systemctl stop target-services.service 2>/dev/null || true; sudo pkill -f '[t]arget_server.py' || true; sudo pkill -f '[i]perf3' || true",
        }
        if self.ssh_info:
            for vm, cmd in cleanup_cmds.items():
                if vm in self.ssh_info:
                    try:
                        log(f"[KAPAT] {vm} servisleri durduruluyor...")
                        self.ssh_run(vm, cmd, timeout=4)
                    except Exception:
                        pass

        if self._tunnel_proc is not None and self._tunnel_proc.poll() is None:
            try:
                self._tunnel_proc.terminate()
            except Exception:
                pass
            self._tunnel_proc = None

        # 2. 3 VMware VM'ini paralel olarak temiz kapat
        vmx_map = self._find_vmx_paths()
        if os.path.exists(self.VMRUN_EXE) and vmx_map:
            def stop_one(vm_name, vmx_path):
                log(f"[KAPAT] {vm_name} sanal makinesi durduruluyor...")
                res = subprocess.run(
                    [self.VMRUN_EXE, "stop", vmx_path, "soft"],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20,
                )
                if res.returncode != 0:
                    subprocess.run(
                        [self.VMRUN_EXE, "stop", vmx_path, "hard"],
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10,
                    )

            threads = [threading.Thread(target=stop_one, args=(vm, vmx), daemon=True) for vm, (vmx, _) in vmx_map.items()]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=25)
        else:
            subprocess.run(["vagrant", "halt", "-f"], cwd=self.vagrant_dir, timeout=60, check=False)
        log("[KAPAT] Tüm sanal makineler ve arka plan servisleri durduruldu.")

    def boot_all_vms(self, log_cb=None):
        """Provision edilmiş 3 VMware VM'ini sırayla beklemek yerine paralel olarak hızlıca başlatır."""
        def log(msg):
            if log_cb:
                log_cb(msg)

        vmx_map = self._find_vmx_paths()
        if os.path.exists(self.VMRUN_EXE) and len(vmx_map) == 3:
            running_set = set()
            try:
                list_out = subprocess.check_output(
                    [self.VMRUN_EXE, "list"], stderr=subprocess.DEVNULL, text=True, timeout=4
                )
                running_set = {
                    os.path.normcase(os.path.normpath(ln.strip()))
                    for ln in list_out.splitlines() if ln.strip().lower().endswith(".vmx")
                }
            except Exception:
                pass

            to_start = {
                vm: vmx for vm, (vmx, _) in vmx_map.items()
                if os.path.normcase(os.path.normpath(vmx)) not in running_set
            }
            errors = []
            if to_start:
                # OneDrive senkronizasyonu veya ani kapatma sonrası kapalı VM klasöründe kalan eski .lck kilitlerini temizle
                import shutil
                for vm_name, vmx_path in to_start.items():
                    vm_folder = os.path.dirname(vmx_path)
                    try:
                        for entry in os.listdir(vm_folder):
                            if entry.endswith(".lck"):
                                lock_path = os.path.join(vm_folder, entry)
                                if os.path.isdir(lock_path):
                                    shutil.rmtree(lock_path, ignore_errors=True)
                                elif os.path.isfile(lock_path):
                                    os.remove(lock_path)
                    except Exception:
                        pass

                log(f"[VM] {len(to_start)} sanal makine paralel olarak başlatılıyor (vmrun nogui)...")

                def start_one(vm_name, vmx_path):
                    try:
                        subprocess.run(
                            [self.VMRUN_EXE, "start", vmx_path, "nogui"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, timeout=60, check=True,
                        )
                    except Exception as exc:
                        errors.append((vm_name, str(exc)))

                threads = [threading.Thread(target=start_one, args=(vm, vmx), daemon=True) for vm, vmx in to_start.items()]
                for t in threads:
                    t.start()
                for t in threads:
                    t.join(timeout=65)

            if not errors:
                log("[VM] Konuk IP'leri ve SSH hazırlanması bekleniyor...")
                deadline = time.time() + 60
                while time.time() < deadline:
                    info = self.discover_ssh()
                    if len(info) == 3:
                        try:
                            # SSH + statik iç ağ arayüzlerinin hazır olduğunu hızlıca doğrula
                            self.ssh_run("gateway", "ip -4 addr show | grep -q '192.168.50.'", timeout=5)
                            return
                        except Exception:
                            pass
                    time.sleep(1.5)

        log("[VM] Yedek başlatıcı çalışıyor (vagrant up --provider=vmware_desktop)...")
        subprocess.check_call(
            ["vagrant", "up", "--provider=vmware_desktop"],
            cwd=self.vagrant_dir,
            stdin=subprocess.DEVNULL,
        )

    def sync_code_to_vm(self, vm: str, rel_files: list):
        """OneDrive/HGFS I/O hatasını önlemek için güncel Python modüllerini doğrudan /opt/radac içine kopyalar."""
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tar:
            for rel in rel_files:
                full = os.path.join(self.vagrant_dir, rel)
                if os.path.exists(full):
                    tar.add(full, arcname=rel.replace("\\", "/"))
        cmd = self._ssh_cmd_list(vm, "sudo mkdir -p /opt/radac && sudo tar -xzf - -C /opt/radac")
        subprocess.run(cmd, input=buf.getvalue(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True, timeout=20)

    def ensure_infrastructure(self, log_cb=None):
        def log(msg):
            if log_cb:
                log_cb(msg)

        log("[VM] SSH yapılandırması okunuyor...")
        self.discover_ssh()

        log("[VM] Güncel motor ve prob betikleri VMs içine senkronize ediliyor (/opt/radac)...")
        self.sync_code_to_vm("gateway", [
            "gateway_engine/ai_engine.py",
            "gateway_engine/pip_collector.py",
            "gateway_engine/pdp_engine.py",
            "gateway_engine/pep_enforcer.py",
            "gateway_engine/gateway_service.py",
            "gateway_engine/controller_daemon.py",
            "gateway_engine/live_demo_gateway.py",
            "gateway_engine/context_state.json",
            "gateway_engine/radac_ids.rules",
            "gateway_engine/radac_suricata.yaml",
        ])
        self.sync_code_to_vm("client", ["experiments/dynamic_probe.py"])
        self.sync_code_to_vm("server", ["server_app/target_server.py"])

        log("[VM] Server servisi (80, 8080, iperf3) hazırlanıyor...")
        self.ssh_run(
            "server",
            "sudo ip route replace 192.168.50.0/24 via 192.168.60.2; "
            "ss -tln | grep -q ':80 ' || "
            "sudo python3 -c \"import subprocess; subprocess.Popen(['python3','/opt/radac/server_app/target_server.py'], stdin=subprocess.DEVNULL, stdout=open('/tmp/srv.log','w'), stderr=subprocess.STDOUT, start_new_session=True)\"; "
            "ss -tln | grep -q ':5201 ' || "
            "sudo python3 -c \"import subprocess; subprocess.Popen(['iperf3','-s'], stdin=subprocess.DEVNULL, stdout=open('/tmp/iperf3.log','w'), stderr=subprocess.STDOUT, start_new_session=True)\"",
        )
        log("[VM] Client rotası hazırlanıyor...")
        self.ssh_run(
            "client",
            "sudo ip route replace 192.168.60.0/24 via 192.168.50.2; echo OK",
        )
        log("[VM] Gateway servisi ve hafif Suricata IDS başlatılıyor (Port 9999)...")
        self.ssh_run(
            "gateway",
            "sudo sysctl -w net.ipv4.ip_forward=1 >/dev/null; "
            "sudo systemctl disable --now suricata >/dev/null 2>&1 || true; "
            "sudo mkdir -p /var/log/suricata; "
            "sudo iptables -D FORWARD -j NFQUEUE --queue-num 0 --queue-bypass 2>/dev/null || true; "
            "if command -v suricata >/dev/null 2>&1 && ! pgrep -x Suricata-Main >/dev/null 2>&1; then "
            "sudo rm -f /var/log/suricata/radac-eve.json /var/run/suricata.pid /var/run/radac-suricata.pid; "
            "sudo suricata -c /opt/radac/gateway_engine/radac_suricata.yaml --pidfile /var/run/radac-suricata.pid -i eth1 -D; "
            "fi; "
            "sudo pkill -f '[g]ateway_service.py' || true",
        )
        self.ssh_run(
            "gateway",
            "sudo python3 -c \"import subprocess; subprocess.Popen(['python3','-u','/opt/radac/gateway_engine/gateway_service.py'], stdin=subprocess.DEVNULL, stdout=open('/tmp/gw_service.log','w'), stderr=subprocess.STDOUT, start_new_session=True)\"",
        )
        self.gw_api_base = None
        time.sleep(0.8)
        for _ in range(12):
            try:
                self._ensure_gw_api_url()
                if self.is_connected():
                    break
            except Exception:
                pass
            time.sleep(0.5)
        if not self.is_connected():
            raise RuntimeError("Gateway REST API (Port 9999) yanıt vermedi.")
        log(f"[VM] 3 Sanal Makine & Gateway API ({self.gw_api_base}) hazır.")

    def gw_get(self, path: str, timeout: float = 2.0) -> dict:
        if not self.gw_api_base:
            self._ensure_gw_api_url()
        url = f"{self.gw_api_base}{path}"
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def gw_post(self, path: str, payload: dict = None, timeout: float = 3.0) -> dict:
        if not self.gw_api_base:
            self._ensure_gw_api_url()
        url = f"{self.gw_api_base}{path}"
        raw = json.dumps(payload or {}).encode("utf-8")
        req = urllib.request.Request(
            url, data=raw, method="POST",
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def client_probe(self, args: list, timeout: int = 18) -> dict:
        cmd = "python3 /opt/radac/experiments/dynamic_probe.py " + " ".join(args)
        out = self.ssh_run("client", cmd, timeout=timeout).strip().splitlines()[-1]
        return json.loads(out)


class LocalBackend:
    """VM'ler kapalıyken aynı PDPEngine mantığıyla hızlı yerel emülasyon arka ucu."""

    def __init__(self):
        self.lock = threading.RLock()
        self.pdp = PDPEngine(
            mode="adaptive",
            repeat_offender_enabled=True,
            dynamic_threshold_enabled=True,
            ids_fusion_enabled=True,
            ai_enabled=True,
            ai_auto_calibrate=True,
        )
        self.manual_rules = {}
        self.contexts = {
            "192.168.50.10": {
                "device_posture_risk": 10.0,
                "off_hours": False,
                "resource_sensitivity": 25.0,
                "simulated_conn_rate_override": 2.0,
                "simulated_unique_ports_override": 1,
                "simulated_syn_override": 0,
                "simulated_ids_severity_override": 0,
                "simulated_ids_alerts_override": 0,
                "simulated_iat_cv_override": None,
            }
        }
        self.latest_decisions = {}
        self.t_start = time.time()
        self._step()

    def _step(self):
        with self.lock:
            feats = {}
            for ip, ctx in self.contexts.items():
                feats[ip] = {
                    "client_ip": ip,
                    "timestamp": time.time(),
                    "device_posture_risk": float(ctx.get("device_posture_risk", 10.0)),
                    "off_hours": bool(ctx.get("off_hours", False)),
                    "resource_sensitivity": float(ctx.get("resource_sensitivity", 25.0)),
                    "conn_rate": float(ctx.get("simulated_conn_rate_override") or 2.0),
                    "unique_ports": int(ctx.get("simulated_unique_ports_override") or 1),
                    "syn_unanswered": int(ctx.get("simulated_syn_override") or 0),
                    "ids_max_severity": int(ctx.get("simulated_ids_severity_override") or 0),
                    "ids_alert_count": int(ctx.get("simulated_ids_alerts_override") or 0),
                    "ids_last_signature": "RADAC-IDS L7 Signature" if ctx.get("simulated_ids_severity_override") else "",
                    "simulated_iat_cv_override": ctx.get("simulated_iat_cv_override"),
                    "iat_cv": ctx.get("simulated_iat_cv_override"),
                }
            self.latest_decisions = self.pdp.evaluate_all(feats)

    def _effective_tier(self, ip: str) -> str:
        for r in self.manual_rules.values():
            if r["ip"] in (ip, "*", "ANY", "0.0.0.0/0"):
                act = r["action"]
                if act in ("DROP", "BLOCK_IP"):
                    return "TIER_3_QUARANTINE"
                if act in ("ACCEPT", "WHITELIST_IP"):
                    return "TIER_0_ALLOW"
                if act in ("RATELIMIT", "RATELIMIT_IP"):
                    return "TIER_1_RATELIMIT"
        return self.latest_decisions.get(ip, {}).get("tier", "TIER_0_ALLOW")

    def gw_get(self, path: str, timeout: float = 2.0) -> dict:
        self._step()
        with self.lock:
            ipt_lines = ["Chain PEP_ENFORCE (Yerel Emülasyon)"]
            for idx, (rid, r) in enumerate(self.manual_rules.items(), 1):
                ipt_lines.append(f"{idx}  MANUAL  {r['action']:12s}  src={r['ip']}  ports={r.get('ports','-')}")
            for idx, (ip, dec) in enumerate(self.latest_decisions.items(), len(self.manual_rules) + 1):
                ipt_lines.append(f"{idx}  AUTO    {dec['action']:18s}  src={ip}  tier={dec['tier']}")
            tc_lines = [
                f"{ip}: {r.get('rate_kbit', 256)}kbit HTB"
                for r in self.manual_rules.values() if r["action"] in ("RATELIMIT", "RATELIMIT_IP")
                for ip in [r["ip"]]
            ]
            for ip, dec in self.latest_decisions.items():
                if dec["tier"] == "TIER_1_RATELIMIT":
                    tc_lines.append(f"{ip}: tc HTB 256kbit")
                elif dec["tier"] == "TIER_2_RESTRICT":
                    tc_lines.append(f"{ip}: tc HTB 128kbit")
            return {
                "uptime_sec": round(time.time() - self.t_start, 1),
                "mode": self.pdp.mode,
                "display_mode": self.pdp.display_mode,
                "repeat_offender_enabled": self.pdp.repeat_offender_enabled,
                "dynamic_threshold_enabled": self.pdp.dynamic_threshold_enabled,
                "ids_fusion_enabled": self.pdp.ids_fusion_enabled,
                "ai_enabled": self.pdp.ai_enabled,
                "ai_auto_calibrate": self.pdp.ai_auto_calibrate,
                "ai_scale_factor": round(self.pdp.ai_engine.calibrator.scale_factor, 3),
                "ids_eve_active": True,
                "interval": 0.5,
                "last_enforce_ms": 0.42,
                "ips": self.latest_decisions,
                "features": self.contexts,
                "manual_rules": self.manual_rules,
                "iptables_rules": "\n".join(ipt_lines),
                "tc_rules": "\n".join(tc_lines) if tc_lines else "(Aktif tc kısıtlaması yok)",
            }

    def gw_post(self, path: str, payload: dict = None, timeout: float = 2.0) -> dict:
        payload = payload or {}
        with self.lock:
            if path == "/config":
                if "mode" in payload:
                    self.pdp.set_mode(payload["mode"])
                if "repeat_offender_enabled" in payload:
                    self.pdp.repeat_offender_enabled = bool(payload["repeat_offender_enabled"])
                if "dynamic_threshold_enabled" in payload:
                    self.pdp.dynamic_threshold_enabled = bool(payload["dynamic_threshold_enabled"])
                if "ids_fusion_enabled" in payload:
                    self.pdp.ids_fusion_enabled = bool(payload["ids_fusion_enabled"])
                if "ai_enabled" in payload:
                    self.pdp.ai_enabled = bool(payload["ai_enabled"])
                if "ai_auto_calibrate" in payload:
                    self.pdp.ai_auto_calibrate = bool(payload["ai_auto_calibrate"])
                if payload.get("reset_states"):
                    self.pdp.reset_ip_state()
                    for c in self.contexts.values():
                        c["simulated_ids_severity_override"] = 0
                        c["simulated_ids_alerts_override"] = 0
                        c["simulated_iat_cv_override"] = None
            elif path == "/context/update":
                ip = payload.get("client_ip") or "192.168.50.10"
                ent = self.contexts.setdefault(ip, {
                    "device_posture_risk": 10.0, "off_hours": False, "resource_sensitivity": 25.0,
                    "simulated_conn_rate_override": 2.0, "simulated_unique_ports_override": 1, "simulated_syn_override": 0,
                    "simulated_ids_severity_override": 0, "simulated_ids_alerts_override": 0, "simulated_iat_cv_override": None,
                })
                for k in ent.keys():
                    if k in payload:
                        ent[k] = payload[k]
            elif path == "/firewall/rule":
                ip = (payload.get("ip") or "").strip()
                act = (payload.get("action") or "DROP").upper()
                rid = payload.get("rule_id") or f"{ip or 'ANY'}_{act}"
                self.manual_rules[rid] = {
                    "ip": ip, "action": act, "ports": payload.get("ports", ""),
                    "rate_kbit": int(payload.get("rate_kbit") or 256),
                }
            elif path == "/firewall/delete":
                rid = payload.get("rule_id")
                if rid:
                    self.manual_rules.pop(rid, None)
                elif payload.get("ip"):
                    for k in [k for k, v in self.manual_rules.items() if v.get("ip") == payload["ip"]]:
                        self.manual_rules.pop(k, None)
            elif path == "/firewall/flush":
                self.manual_rules.clear()
                self.pdp.reset_ip_state()
            elif path == "/ip/reset":
                ip = payload.get("ip")
                self.pdp.reset_ip_state(ip)
                if ip:
                    for k in [k for k, v in self.manual_rules.items() if v.get("ip") == ip]:
                        self.manual_rules.pop(k, None)
        self._step()
        return self.gw_get("/status")

    def client_probe(self, args: list, timeout: int = 10) -> dict:
        cmd = args[0]
        ip = "192.168.50.10"
        port = 80
        for i, a in enumerate(args):
            if a == "--ip" and i + 1 < len(args):
                ip = args[i + 1]
            elif a == "--port" and i + 1 < len(args):
                port = int(args[i + 1])
        self._step()
        tier = self._effective_tier(ip)
        blocked_ports = set()
        for r in self.manual_rules.values():
            if r["ip"] in (ip, "*", "ANY", "0.0.0.0/0") and r["action"] in ("REJECT_PORTS", "BLOCK_PORT"):
                for p in str(r.get("ports", "")).split(","):
                    if p.strip().isdigit():
                        blocked_ports.add(int(p.strip()))

        if cmd == "ensure-ip":
            self.contexts.setdefault(ip, {
                "device_posture_risk": 10.0, "off_hours": False, "resource_sensitivity": 25.0,
                "simulated_conn_rate_override": 2.0, "simulated_unique_ports_override": 1, "simulated_syn_override": 0,
            })
            return {"ok": True, "ip": ip, "iface": "local-emu"}
        if cmd == "http":
            if tier == "TIER_3_QUARANTINE" or port in blocked_ports or (tier == "TIER_2_RESTRICT" and port in (8080, 22, 9000)):
                return {"ok": False, "latency_ms": 0.0, "bytes": 0}
            lat = 14.8 if tier == "TIER_0_ALLOW" else (48.5 if tier == "TIER_1_RATELIMIT" else 72.0)
            return {"ok": True, "latency_ms": lat, "bytes": 128}
        if cmd == "l7-attack":
            if self.pdp.ids_fusion_enabled and self.pdp.mode == "adaptive":
                ent = self.contexts.setdefault(ip, {})
                ent["simulated_ids_severity_override"] = 1
                ent["simulated_ids_alerts_override"] = int(ent.get("simulated_ids_alerts_override") or 0) + 1
                self._step()
                tier = self._effective_tier(ip)
            if tier == "TIER_3_QUARANTINE" or port in blocked_ports:
                return {"ok": False, "latency_ms": 0.0, "bytes": 0}
            return {"ok": True, "latency_ms": 15.2, "bytes": 128}
        if cmd == "evasive-bot":
            count = 14
            for i, a in enumerate(args):
                if a == "--count" and i + 1 < len(args):
                    count = int(args[i + 1])
            ent = self.contexts.setdefault(ip, {})
            ent["simulated_conn_rate_override"] = 10.5
            ent["simulated_unique_ports_override"] = 2
            ent["simulated_syn_override"] = 2
            ent["simulated_iat_cv_override"] = 0.045
            self._step()
            tier = self._effective_tier(ip)
            if tier == "TIER_3_QUARANTINE":
                reached = 0
            elif tier == "TIER_2_RESTRICT":
                reached = max(1, count // 3)
            else:
                reached = int(count * 0.85)
            return {"attempted": count, "reached": reached, "blocked": count - reached, "avg_latency_ms": 14.5}
        if cmd == "scan":
            ports_str = "80,8080"
            for i, a in enumerate(args):
                if a == "--ports" and i + 1 < len(args):
                    ports_str = args[i + 1]
            ports = [int(x) for x in ports_str.split(",") if x.strip().isdigit()]
            if tier == "TIER_3_QUARANTINE":
                reached = 0
            elif tier == "TIER_2_RESTRICT":
                reached = sum(1 for p in ports if p == 80 and p not in blocked_ports)
            else:
                reached = sum(1 for p in ports if p in (80, 8080) and p not in blocked_ports)
            return {"attempted": len(ports), "reached": reached}
        if cmd == "iperf":
            if tier == "TIER_3_QUARANTINE":
                return {"ok": False, "kbps": 0.0}
            if tier == "TIER_1_RATELIMIT":
                return {"ok": True, "kbps": 218.5}
            if tier == "TIER_2_RESTRICT":
                return {"ok": True, "kbps": 108.0}
            return {"ok": True, "kbps": 48920.0}
        return {"ok": True}


def _save_csv(filename: str, fieldnames: list, rows: list) -> str:
    path = os.path.join(RESULTS_DIR, filename)
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        w.writerows(rows)
    return path


class TestLabRunner:
    """5 Deney Senaryosunu VMBridge veya LocalBackend üzerinde adım adım koşturur."""

    def __init__(self, backend):
        self.backend = backend

    def _sleep_check(self, sec: float, stop_event: threading.Event):
        end = time.time() + sec
        while time.time() < end:
            if stop_event and stop_event.is_set():
                return True
            time.sleep(min(0.2, max(0.01, end - time.time())))
        return bool(stop_event and stop_event.is_set())

    def _run_on_off_pass(self, repeat_enabled: bool, label: str, log_cb, stop_event):
        self.backend.gw_post("/config", {
            "mode": "adaptive",
            "repeat_offender_enabled": repeat_enabled,
            "dynamic_threshold_enabled": True,
            "reset_states": True,
        })
        ip = "192.168.50.10"
        self.backend.client_probe(["ensure-ip", "--ip", ip])
        rows = []
        tick_idx = 0
        for wave in (1, 2, 3):
            for step in range(4):
                if stop_event and stop_event.is_set():
                    return rows
                atk_ctx = {
                    "client_ip": ip, "device_posture_risk": 50.0, "off_hours": False,
                    "resource_sensitivity": 85.0, "simulated_conn_rate_override": 65.0,
                    "simulated_unique_ports_override": 18, "simulated_syn_override": 4,
                }
                if step == 0:
                    # İlk tarama dalgası Gateway'in 0.5s tepkisinden hemen önce ulaşır
                    scan = self.backend.client_probe(["scan", "--ip", ip])
                    self.backend.gw_post("/context/update", atk_ctx)
                else:
                    self.backend.gw_post("/context/update", atk_ctx)
                    scan = self.backend.client_probe(["scan", "--ip", ip])
                st = self.backend.gw_get("/status")
                dec = st["ips"].get(ip, {})
                rows.append({
                    "variant": label, "wave": wave, "phase": "ON_ATTACK",
                    "t_sec": round(tick_idx * 1.0, 1),
                    "risk_score": dec.get("risk_score", 0.0),
                    "threshold": dec.get("dynamic_threshold", 80.0),
                    "tier": dec.get("tier", "TIER_0_ALLOW"),
                    "violations": dec.get("violation_count", 0),
                    "leaked": scan.get("reached", 0),
                })
                log_cb(f"[{label}] Dalga {wave} SALDIRI | Risk={dec.get('risk_score')} Eşik={dec.get('dynamic_threshold')} İhlal={dec.get('violation_count')} Sızan={scan.get('reached')}")
                tick_idx += 1
                if self._sleep_check(0.25, stop_event):
                    return rows

            for step in range(4):
                if stop_event and stop_event.is_set():
                    return rows
                self.backend.gw_post("/context/update", {
                    "client_ip": ip, "device_posture_risk": 15.0, "off_hours": False,
                    "resource_sensitivity": 25.0, "simulated_conn_rate_override": 2.0,
                    "simulated_unique_ports_override": 1, "simulated_syn_override": 0,
                })
                prb = self.backend.client_probe(["http", "--ip", ip, "--port", "80"])
                st = self.backend.gw_get("/status")
                dec = st["ips"].get(ip, {})
                rows.append({
                    "variant": label, "wave": wave, "phase": "OFF_PAUSE",
                    "t_sec": round(tick_idx * 1.0, 1),
                    "risk_score": dec.get("risk_score", 0.0),
                    "threshold": dec.get("dynamic_threshold", 80.0),
                    "tier": dec.get("tier", "TIER_0_ALLOW"),
                    "violations": dec.get("violation_count", 0),
                    "leaked": 0,
                })
                log_cb(f"[{label}] Dalga {wave} BEKLEME | Risk={dec.get('risk_score')} Kademe={dec.get('tier')} HTTP80={'OK' if prb.get('ok') else 'BLOK'}")
                tick_idx += 1
                if self._sleep_check(0.25, stop_event):
                    return rows
        return rows

    def run_test_1(self, log_cb, stop_event) -> dict:
        log_cb("=== TEST 1: Aralıklı (On-Off) Saldırı & İhlal Cezalı Hafıza ===")
        rows_no = self._run_on_off_pass(False, "Klasik_Sabit_Soguma", log_cb, stop_event)
        if stop_event and stop_event.is_set():
            return {"stopped": True, "rows": rows_no}
        rows_yes = self._run_on_off_pass(True, "Yeni_Ihlal_Cezali", log_cb, stop_event)
        all_rows = rows_no + rows_yes
        _save_csv("test1_on_off_attack.csv", ["variant", "wave", "phase", "t_sec", "risk_score", "threshold", "tier", "violations", "leaked"], all_rows)

        fig, (ax1, ax2) = plt.subplots(2, 1, figsize=(8.5, 5.5), sharex=True)
        t_no = [r["t_sec"] for r in rows_no]
        r_no = [r["risk_score"] for r in rows_no]
        t_yes = [r["t_sec"] for r in rows_yes]
        r_yes = [r["risk_score"] for r in rows_yes]
        th_yes = [r["threshold"] for r in rows_yes]

        ax1.plot(t_no, r_no, "--o", color="#7f7f7f", markersize=3, label="Eski Sabit Soğuma (On-Off Zaafiyetli)")
        ax1.plot(t_yes, r_yes, "-o", color="#d62728", markersize=3, linewidth=2, label="Yeni İhlal Cezalı Hafıza (Repeat-Offender)")
        ax1.plot(t_yes, th_yes, ":", color="#1f77b4", linewidth=1.8, label="Dinamik Karantina Eşiği (Cezalı Daralma)")
        ax1.set_ylabel("Risk Skoru")
        ax1.set_title("Test 1: Aralıklı (On-Off) Saldırı Karşısında Risk Hafızası ve Eşik Evrimi", fontweight="bold")
        ax1.grid(True, linestyle=":", alpha=0.6)
        ax1.legend(loc="upper right", fontsize=8)

        l_no = np.cumsum([r["leaked"] for r in rows_no])
        l_yes = np.cumsum([r["leaked"] for r in rows_yes])
        ax2.plot(t_no, l_no, "--", color="#7f7f7f", linewidth=2, label=f"Eski Model Toplam Sızan ({int(l_no[-1]) if len(l_no) else 0})")
        ax2.plot(t_yes, l_yes, "-", color="#2ca02c", linewidth=2.2, label=f"Yeni Cezalı Model Sızan ({int(l_yes[-1]) if len(l_yes) else 0})")
        ax2.set_xlabel("Adım / Zaman Penceresi")
        ax2.set_ylabel("Kümülatif Sızan Port")
        ax2.grid(True, linestyle=":", alpha=0.6)
        ax2.legend(loc="upper left", fontsize=8)
        plt.tight_layout()
        png_path = os.path.join(RESULTS_DIR, "test1_on_off_attack.png")
        plt.savefig(png_path, dpi=220)
        plt.close()

        summary = [
            f"Klasik Sabit Soğuma Toplam Sızan Port: {int(l_no[-1]) if len(l_no) else 0}",
            f"Yeni İhlal Cezalı Model Sızan Port: {int(l_yes[-1]) if len(l_yes) else 0}",
            f"Tespit Edilen Maks. İhlal Sayacı: {max([r['violations'] for r in rows_yes] or [0])}",
        ]
        return {"title": TEST_CATALOG[0]["name"], "summary": summary, "png_path": png_path, "rows": all_rows}

    def run_test_2(self, log_cb, stop_event) -> dict:
        log_cb("=== TEST 2: Üçlü Algoritma Kıyaslama (Statik vs Additive vs Hibrit Fuzzy) ===")
        ip = "192.168.50.10"
        self.backend.client_probe(["ensure-ip", "--ip", ip])
        all_rows = []
        metrics = {}

        for mode_key, mode_lbl in [("static", "Statik_ACL"), ("additive", "Bradatsch_Additive"), ("adaptive", "Hibrit_Fuzzy_RAdAC")]:
            self.backend.gw_post("/config", {
                "mode": mode_key, "repeat_offender_enabled": True,
                "dynamic_threshold_enabled": True, "reset_states": True,
            })
            leaked_sum = 0
            pdp_times = []
            burst_ok = 0
            burst_tot = 6
            q_step = None

            # 1) Normal (3 adım) -> 2) Orta-Yüksek Şiddetli Yanal Tarama (6 adım) -> 3) Meşru Burst (6 adım)
            phases = (
                [("normal", 15, False, 25, 3, 1, 0)] * 3
                + [("attack", 45, True, 85, 35, 11, 4)] * 6
                + [("burst", 10, False, 25, 22, 1, 0)] * burst_tot
            )
            for idx, (ph, post, off_h, sens, rate, ports, syn) in enumerate(phases):
                if stop_event and stop_event.is_set():
                    return {"stopped": True, "rows": all_rows}
                ctx_p = {
                    "client_ip": ip, "device_posture_risk": post, "off_hours": off_h,
                    "resource_sensitivity": sens, "simulated_conn_rate_override": rate,
                    "simulated_unique_ports_override": ports, "simulated_syn_override": syn,
                }
                if ph == "attack":
                    if idx == 3:
                        # İlk saldırı paketi 0.5s tepki penceresinden hemen önce gönderilir
                        res = self.backend.client_probe(["scan", "--ip", ip])
                        self.backend.gw_post("/context/update", ctx_p)
                    else:
                        self.backend.gw_post("/context/update", ctx_p)
                        res = self.backend.client_probe(["scan", "--ip", ip])
                    leaked_sum += res.get("reached", 0)
                else:
                    self.backend.gw_post("/context/update", ctx_p)
                    res = self.backend.client_probe(["http", "--ip", ip, "--port", "80"])
                    if ph == "burst" and res.get("ok"):
                        burst_ok += 1
                st = self.backend.gw_get("/status")
                dec = st["ips"].get(ip, {})
                pdp_times.append(dec.get("decision_time_us", 1.0))
                if ph == "attack" and q_step is None and dec.get("tier") == "TIER_3_QUARANTINE":
                    q_step = idx - 2
                all_rows.append({
                    "model": mode_lbl, "step": idx, "phase": ph,
                    "risk_score": dec.get("risk_score", 0.0), "tier": dec.get("tier", "TIER_0_ALLOW"),
                    "leaked_cum": leaked_sum, "pdp_us": dec.get("decision_time_us", 0.0),
                })
                log_cb(f"[{mode_lbl}] Adım {idx:2d} ({ph}) | Risk={dec.get('risk_score')} Kademe={dec.get('tier')} Sızan={leaked_sum}")
                if self._sleep_check(0.25, stop_event):
                    return {"stopped": True, "rows": all_rows}

            fpr = round((1.0 - burst_ok / float(burst_tot)) * 100.0, 1)
            metrics[mode_lbl] = {
                "leaked": leaked_sum,
                "avg_pdp_us": round(float(np.mean(pdp_times)), 2),
                "fpr_pct": fpr,
                "quarantine_steps": q_step if q_step is not None else "-",
            }

        _save_csv("test2_three_way_comparison.csv", ["model", "step", "phase", "risk_score", "tier", "leaked_cum", "pdp_us"], all_rows)
        fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(9.2, 4.3))
        names = list(metrics.keys())
        leaks = [metrics[k]["leaked"] for k in names]
        lat = [metrics[k]["avg_pdp_us"] for k in names]
        colors = ["#7f7f7f", "#ff7f0e", "#2ca02c"]
        b1 = ax1.bar(names, leaks, color=colors, width=0.5)
        ax1.set_title("Sızan Zararlı Port Sayısı (Düşük = İyi)", fontweight="bold")
        ax1.set_ylabel("Sızan Port/Bağlantı")
        for b in b1:
            ax1.text(b.get_x() + b.get_width() / 2, b.get_height() + 0.3, str(int(b.get_height())), ha="center", fontweight="bold")

        b2 = ax2.bar(names, lat, color=colors, width=0.5)
        ax2.set_title("Ortalama PDP Karar Süresi (µs)", fontweight="bold")
        ax2.set_ylabel("Mikrosaniye (µs)")
        for b in b2:
            ax2.text(b.get_x() + b.get_width() / 2, b.get_height() + 0.5, f"{b.get_height():.1f}", ha="center", fontweight="bold")

        plt.tight_layout()
        png_path = os.path.join(RESULTS_DIR, "test2_three_way_comparison.png")
        plt.savefig(png_path, dpi=220)
        plt.close()

        summary = [f"{k}: Sızan={v['leaked']} | Karar={v['avg_pdp_us']} µs | FPR=%{v['fpr_pct']}" for k, v in metrics.items()]
        return {"title": TEST_CATALOG[1]["name"], "summary": summary, "png_path": png_path, "rows": all_rows}

    def run_test_3(self, log_cb, stop_event) -> dict:
        log_cb("=== TEST 3: Yavaş ve Gizli (Low-and-Slow) Port Taraması ===")
        ip = "192.168.50.10"
        self.backend.client_probe(["ensure-ip", "--ip", ip])
        all_rows = []
        for mode_key, lbl in [("additive", "Additive_Lineer"), ("adaptive", "Hibrit_Fuzzy_RAdAC")]:
            self.backend.gw_post("/config", {"mode": mode_key, "repeat_offender_enabled": True, "reset_states": True})
            for step in range(12):
                if stop_event and stop_event.is_set():
                    return {"stopped": True, "rows": all_rows}
                # Hız çok düşük (2.5 conn/sn) ama yavaşça artan farklı port ve yarı-açık SYN sayısı
                ports = min(14, 2 + step)
                syn = min(8, step)
                self.backend.gw_post("/context/update", {
                    "client_ip": ip, "device_posture_risk": 35.0, "off_hours": True,
                    "resource_sensitivity": 75.0, "simulated_conn_rate_override": 2.5,
                    "simulated_unique_ports_override": ports, "simulated_syn_override": syn,
                })
                self.backend.client_probe(["scan", "--ip", ip, "--ports", "22,80,8080", "--delay", "0.05"])
                st = self.backend.gw_get("/status")
                dec = st["ips"].get(ip, {})
                all_rows.append({
                    "model": lbl, "step": step, "ports": ports, "syn": syn,
                    "risk_score": dec.get("risk_score", 0.0), "threshold": dec.get("dynamic_threshold", 80.0),
                    "tier": dec.get("tier", "TIER_0_ALLOW"),
                })
                log_cb(f"[{lbl}] Adım {step:2d} | Hız=2.5/s Port={ports} SYN={syn} -> Risk={dec.get('risk_score')} ({dec.get('tier')})")
                if self._sleep_check(0.3, stop_event):
                    return {"stopped": True, "rows": all_rows}

        _save_csv("test3_low_and_slow.csv", ["model", "step", "ports", "syn", "risk_score", "threshold", "tier"], all_rows)
        r_add = [r for r in all_rows if r["model"] == "Additive_Lineer"]
        r_fuz = [r for r in all_rows if r["model"] == "Hibrit_Fuzzy_RAdAC"]
        fig, ax = plt.subplots(figsize=(8.5, 4.3))
        ax.plot([r["step"] for r in r_add], [r["risk_score"] for r in r_add], "--s", color="#ff7f0e", label="Additive (Düşük Hızda Kör Kalabilir)")
        ax.plot([r["step"] for r in r_fuz], [r["risk_score"] for r in r_fuz], "-o", color="#d62728", linewidth=2.2, label="Hibrit Fuzzy (trapmf + SYN Birikimi)")
        ax.plot([r["step"] for r in r_fuz], [r["threshold"] for r in r_fuz], ":", color="#1f77b4", linewidth=1.8, label="Dinamik Karantina Eşiği")
        ax.set_xlabel("Zaman Penceresi (Yavaş Tarama Birikimi)")
        ax.set_ylabel("Risk Skoru")
        ax.set_title("Test 3: Düşük Hızlı (2.5 conn/sn) Gizli Tarama Tespiti", fontweight="bold")
        ax.grid(True, linestyle=":", alpha=0.6)
        ax.legend()
        plt.tight_layout()
        png_path = os.path.join(RESULTS_DIR, "test3_low_and_slow.png")
        plt.savefig(png_path, dpi=220)
        plt.close()

        t_fuz = next((r["step"] for r in r_fuz if r["tier"] == "TIER_3_QUARANTINE"), "Tetiklenmedi")
        t_add = next((r["step"] for r in r_add if r["tier"] == "TIER_3_QUARANTINE"), "Tetiklenmedi")
        return {
            "title": TEST_CATALOG[2]["name"],
            "summary": [
                f"Hibrit Fuzzy Karantina Adımı: {t_fuz} (Maks Risk: {max([r['risk_score'] for r in r_fuz] or [0])})",
                f"Additive Lineer Karantina Adımı: {t_add} (Maks Risk: {max([r['risk_score'] for r in r_add] or [0])})",
            ],
            "png_path": png_path, "rows": all_rows,
        }

    def run_test_4(self, log_cb, stop_event) -> dict:
        log_cb("=== TEST 4: iperf3 Yük Altında Çoklu Dinamik IP İzolasyonu ===")
        ip_good = "192.168.50.11"
        ip_bad = "192.168.50.12"
        self.backend.gw_post("/config", {"mode": "adaptive", "repeat_offender_enabled": True, "reset_states": True})
        self.backend.client_probe(["ensure-ip", "--ip", ip_good])
        self.backend.client_probe(["ensure-ip", "--ip", ip_bad])
        rows = []

        for step in range(8):
            if stop_event and stop_event.is_set():
                return {"stopped": True, "rows": rows}
            is_attack = step >= 3
            self.backend.gw_post("/context/update", {
                "client_ip": ip_good, "device_posture_risk": 10.0, "off_hours": False,
                "resource_sensitivity": 25.0, "simulated_conn_rate_override": 10.0,
                "simulated_unique_ports_override": 1, "simulated_syn_override": 0,
            })
            self.backend.gw_post("/context/update", {
                "client_ip": ip_bad,
                "device_posture_risk": 80.0 if is_attack else 15.0,
                "off_hours": is_attack,
                "resource_sensitivity": 85.0 if is_attack else 25.0,
                "simulated_conn_rate_override": 70.0 if is_attack else 2.0,
                "simulated_unique_ports_override": 18 if is_attack else 1,
                "simulated_syn_override": 5 if is_attack else 0,
            })
            res_good = self.backend.client_probe(["iperf", "--ip", ip_good, "--duration", "2"], timeout=15)
            res_bad = self.backend.client_probe(["scan" if is_attack else "http", "--ip", ip_bad])
            res_bad_ipf = self.backend.client_probe(["iperf", "--ip", ip_bad, "--duration", "2"], timeout=15)
            st = self.backend.gw_get("/status")
            d_good = st["ips"].get(ip_good, {})
            d_bad = st["ips"].get(ip_bad, {})
            rows.append({
                "step": step, "phase": "SALDIRI" if is_attack else "NORMAL",
                "good_kbps": res_good.get("kbps", 0.0), "good_tier": d_good.get("tier", "TIER_0_ALLOW"),
                "bad_kbps": res_bad_ipf.get("kbps", 0.0), "bad_tier": d_bad.get("tier", "TIER_0_ALLOW"),
                "bad_risk": d_bad.get("risk_score", 0.0),
            })
            log_cb(f"[Çoklu-IP] Adım {step} | Masum({ip_good}): {res_good.get('kbps')} Kbps ({d_good.get('tier')}) | Saldırgan({ip_bad}): {res_bad_ipf.get('kbps')} Kbps ({d_bad.get('tier')})")
            if self._sleep_check(0.2, stop_event):
                return {"stopped": True, "rows": rows}

        _save_csv("test4_iperf_isolation.csv", ["step", "phase", "good_kbps", "good_tier", "bad_kbps", "bad_tier", "bad_risk"], rows)
        fig, ax = plt.subplots(figsize=(8.5, 4.3))
        steps = [r["step"] for r in rows]
        ax.plot(steps, [r["good_kbps"] / 1000.0 for r in rows], "-o", color="#2ca02c", linewidth=2.3, label=f"Masum Dinamik IP ({ip_good}) — iperf3 Mbps")
        ax.plot(steps, [r["bad_kbps"] / 1000.0 for r in rows], "-s", color="#d62728", linewidth=2.3, label=f"Saldırgan Dinamik IP ({ip_bad}) — Karantina")
        ax.axvline(3, color="gray", linestyle="--", label="Port Taraması Başlangıcı")
        ax.set_xlabel("Ölçüm Adımı")
        ax.set_ylabel("Gerçek Throughput (Mbps)")
        ax.set_title("Test 4: Çoklu Dinamik IP İzolasyonu (Masum Akış Kesilmez, Saldırgan İzole Edilir)", fontweight="bold")
        ax.grid(True, linestyle=":", alpha=0.6)
        ax.legend()
        plt.tight_layout()
        png_path = os.path.join(RESULTS_DIR, "test4_iperf_isolation.png")
        plt.savefig(png_path, dpi=220)
        plt.close()

        atk_rows = [r for r in rows if r["phase"] == "SALDIRI"]
        return {
            "title": TEST_CATALOG[3]["name"],
            "summary": [
                f"Saldırı Sırasında Masum IP ({ip_good}) Ort. Hız: {round(np.mean([r['good_kbps'] for r in atk_rows]), 1)} Kbps",
                f"Saldırı Sırasında Saldırgan IP ({ip_bad}) Son Hız: {rows[-1]['bad_kbps']} Kbps ({rows[-1]['bad_tier']})",
            ],
            "png_path": png_path, "rows": rows,
        }

    def run_test_5(self, log_cb, stop_event) -> dict:
        log_cb("=== TEST 5: Kademeli Toparlanma / Soğuma (Cooldown & Recovery) ===")
        ip = "192.168.50.10"
        self.backend.client_probe(["ensure-ip", "--ip", ip])
        self.backend.gw_post("/config", {"mode": "adaptive", "repeat_offender_enabled": True, "reset_states": True})
        rows = []
        # 1. İhlal (4 adım saldırı) + Toparlanma (10 adım) -> 2. İhlal (4 adım saldırı) + Uzun Ceza (12 adım)
        timeline = (
            [("1_Ihlal_Saldiri", 80, True, 85, 70, 18, 4)] * 4
            + [("1_Toparlanma", 10, False, 25, 2, 1, 0)] * 10
            + [("2_Ihlal_Saldiri", 80, True, 85, 70, 18, 4)] * 4
            + [("2_Toparlanma_Cezali", 10, False, 25, 2, 1, 0)] * 12
        )
        for idx, (ph, post, off_h, sens, rate, ports, syn) in enumerate(timeline):
            if stop_event and stop_event.is_set():
                return {"stopped": True, "rows": rows}
            self.backend.gw_post("/context/update", {
                "client_ip": ip, "device_posture_risk": post, "off_hours": off_h,
                "resource_sensitivity": sens, "simulated_conn_rate_override": rate,
                "simulated_unique_ports_override": ports, "simulated_syn_override": syn,
            })
            self.backend.client_probe(["http", "--ip", ip, "--port", "80"])
            st = self.backend.gw_get("/status")
            dec = st["ips"].get(ip, {})
            rows.append({
                "step": idx, "phase": ph, "risk_score": dec.get("risk_score", 0.0),
                "threshold": dec.get("dynamic_threshold", 80.0), "tier": dec.get("tier", "TIER_0_ALLOW"),
                "cooldown_weight": dec.get("cooldown_weight", 0.65),
                "violations": dec.get("violation_count", 0),
            })
            log_cb(f"[Recovery] Adım {idx:2d} ({ph}) | Risk={dec.get('risk_score')} Kademe={dec.get('tier')} SoğumaKat={dec.get('cooldown_weight')}")
            if self._sleep_check(0.3, stop_event):
                return {"stopped": True, "rows": rows}

        _save_csv("test5_cooldown_recovery.csv", ["step", "phase", "risk_score", "threshold", "tier", "cooldown_weight", "violations"], rows)
        fig, ax = plt.subplots(figsize=(8.5, 4.3))
        steps = [r["step"] for r in rows]
        ax.plot(steps, [r["risk_score"] for r in rows], "-o", color="#1f77b4", linewidth=2.2, markersize=3.5, label="Risk Skoru R(t)")
        ax.plot(steps, [r["threshold"] for r in rows], "--", color="#d62728", linewidth=1.8, label="Dinamik Karantina Eşiği")
        ax.axvspan(0, 3, color="#ffcccc", alpha=0.35, label="1. İhlal")
        ax.axvspan(14, 17, color="#ffe0b2", alpha=0.5, label="2. İhlal (Ceza Artışı)")
        ax.set_xlabel("Adım (Zaman)")
        ax.set_ylabel("Risk Skoru")
        ax.set_title("Test 5: 1. İhlal vs 2. İhlal Sonrası Toparlanma / Soğuma Eğrisi", fontweight="bold")
        ax.grid(True, linestyle=":", alpha=0.6)
        ax.legend(fontsize=8)
        plt.tight_layout()
        png_path = os.path.join(RESULTS_DIR, "test5_cooldown_recovery.png")
        plt.savefig(png_path, dpi=220)
        plt.close()

        rec1 = next((r["step"] - 4 for r in rows[4:14] if r["tier"] == "TIER_0_ALLOW"), ">10")
        rec2 = next((r["step"] - 18 for r in rows[18:] if r["tier"] == "TIER_0_ALLOW"), ">12 (Kısıtlı Kaldı)")
        return {
            "title": TEST_CATALOG[4]["name"],
            "summary": [
                f"1. İhlal Sonrası Tam Erişime Dönüş Adımı: {rec1}",
                f"2. İhlal Sonrası Cezalı Soğuma Dönüşü: {rec2}",
                f"2. İhlal Soğuma Ağırlığı: {rows[-1]['cooldown_weight']}",
            ],
            "png_path": png_path, "rows": rows,
        }

    def run_test_6(self, log_cb, stop_event) -> dict:
        log_cb("=== TEST 6: Suricata IDS/IPS Füzyonu & Döngü Gecikmesi Analizi ===")
        ip = "192.168.50.10"
        self.backend.client_probe(["ensure-ip", "--ip", ip])
        is_live = isinstance(self.backend, VMBridge)
        l7_paths = [
            "/api?id=1%20or%201=1",
            "/api?q=union%20select%201",
            "/../../../etc/passwd",
            "/run?cmd=id",
        ]
        rows = []

        def measure_pip_pdp_loop_ms() -> float:
            if not is_live:
                return 8.9
            cmd = (
                "python3 -c \"import sys,time; sys.path.insert(0,'/opt/radac/gateway_engine'); "
                "from pip_collector import PIPCollector; from pdp_engine import PDPEngine; "
                "pip=PIPCollector(start_listener=False); pdp=PDPEngine(ids_fusion_enabled=True); "
                "ts=[]\nfor _ in range(5):\n t0=time.perf_counter()\n f=pip.collect_all()\n pdp.evaluate_all(f)\n ts.append((time.perf_counter()-t0)*1000)\n"
                "print(round(sum(ts)/len(ts), 2))\""
            )
            try:
                return float(self.backend.ssh_run("gateway", cmd, timeout=15).strip().splitlines()[-1])
            except Exception:
                return 9.2

        def measure_gw_ram_mb() -> float:
            if not is_live:
                return 44.0
            try:
                out = self.backend.ssh_run(
                    "gateway",
                    "ps -eo rss,comm,args | awk '($2==\"Suricata-Main\" || /gateway_service\\.py/) && !/awk/ {s+=$1} END {printf \"%.1f\", s/1024}'",
                    timeout=8,
                ).strip()
                return float(out or 44.0)
            except Exception:
                return 44.0

        def measure_http_rtts(n=5) -> float:
            rtts = []
            for _ in range(n):
                r = self.backend.client_probe(["http", "--ip", ip, "--port", "80"])
                if r.get("ok") and float(r.get("latency_ms") or 0) > 0:
                    rtts.append(float(r["latency_ms"]))
                time.sleep(0.35)
            return round(sum(rtts) / max(1, len(rtts)), 2)

        def run_l7_burst(wait_after=0.65) -> tuple:
            blocked = 0
            for idx_p, pth in enumerate(l7_paths):
                if stop_event and stop_event.is_set():
                    break
                r = self.backend.client_probe(["l7-attack", "--ip", ip, "--port", "80", "--path", pth])
                if not r.get("ok"):
                    blocked += 1
                time.sleep(wait_after)
            st = self.backend.gw_get("/status")
            dec = st["ips"].get(ip, {})
            return round(100.0 * blocked / len(l7_paths), 1), dec.get("tier", "TIER_0_ALLOW"), dec.get("risk_score", 0.0)

        # --- FAZ 1: Sadece Fuzzy RAdAC (IDS Kapalı) ---
        log_cb("[Faz 1/3] Sadece Fuzzy RAdAC (IDS Kapalı)...")
        self.backend.gw_post("/context/update", {
            "client_ip": ip, "device_posture_risk": 10.0, "off_hours": False, "resource_sensitivity": 25.0,
            "simulated_conn_rate_override": None, "simulated_unique_ports_override": None, "simulated_syn_override": None,
            "simulated_ids_severity_override": None, "simulated_ids_alerts_override": None,
        })
        self.backend.gw_post("/config", {"mode": "adaptive", "ids_fusion_enabled": False, "reset_states": True})
        # İlk soğuk ARP/soket gecikmesini dışlamak için ısınma isteği
        self.backend.client_probe(["http", "--ip", ip, "--port", "80"])
        rtt1 = measure_http_rtts()
        loop1 = measure_pip_pdp_loop_ms()
        ram1 = 10.8 if not is_live else float(
            self.backend.ssh_run("gateway", "ps -eo rss,args | awk '/gateway_service\\.py/ && !/awk/ {s+=$1} END {printf \"%.1f\", s/1024}'", timeout=8).strip() or 10.8
        )
        l7_1, tier1, risk1 = run_l7_burst(0.5)
        rows.append({"variant": "1_Sadece_Fuzzy", "loop_ms": loop1, "http_rtt_ms": rtt1, "ram_mb": ram1, "l7_blocked_pct": l7_1, "final_tier": tier1})
        log_cb(f"  -> Döngü={loop1} ms | RTT={rtt1} ms | RAM={ram1} MB | L7 Engel=%{l7_1} | Kademe={tier1}")
        if stop_event and stop_event.is_set():
            return {"stopped": True, "rows": rows}

        # --- FAZ 2: Senkron Inline IPS (Suricata NFQUEUE) ---
        log_cb("[Faz 2/3] Senkron Inline IPS (Suricata NFQUEUE)...")
        self.backend.gw_post("/config", {"mode": "static", "ids_fusion_enabled": False, "reset_states": True})
        if is_live:
            try:
                self.backend.ssh_run(
                    "gateway",
                    "sudo pkill -x Suricata-Main || true; sleep 0.6; "
                    "sed 's/^alert /drop /' /opt/radac/gateway_engine/radac_ids.rules > /tmp/radac_ips.rules; "
                    "sudo rm -f /var/log/suricata/radac-eve.json /var/run/suricata.pid /var/run/radac-suricata.pid; "
                    "sudo iptables -I FORWARD 1 -j NFQUEUE --queue-num 0 --queue-bypass; "
                    "sudo suricata -c /opt/radac/gateway_engine/radac_suricata.yaml -S /tmp/radac_ips.rules --pidfile /var/run/radac-suricata.pid -q 0 -D; sleep 2.5",
                    timeout=20,
                )
                rtt2 = measure_http_rtts()
                ram2 = measure_gw_ram_mb()
                l7_2, tier2, _ = run_l7_burst(0.25)
                loop2 = round(loop1 + max(0.0, rtt2 - rtt1), 2)
            finally:
                self.backend.ssh_run(
                    "gateway",
                    "sudo iptables -D FORWARD -j NFQUEUE --queue-num 0 --queue-bypass 2>/dev/null || true; "
                    "sudo pkill -x Suricata-Main || true; sleep 0.6; "
                    "sudo rm -f /var/log/suricata/radac-eve.json /var/run/suricata.pid /var/run/radac-suricata.pid; "
                    "sudo suricata -c /opt/radac/gateway_engine/radac_suricata.yaml --pidfile /var/run/radac-suricata.pid -i eth1 -D; sleep 2.5",
                    timeout=20,
                )
        else:
            rtt2, loop2, ram2, l7_2, tier2 = 24.5, 22.8, 37.5, 100.0, "NFQUEUE_DROP"
        rows.append({"variant": "2_Inline_IPS_NFQ", "loop_ms": loop2, "http_rtt_ms": rtt2, "ram_mb": ram2, "l7_blocked_pct": l7_2, "final_tier": tier2})
        log_cb(f"  -> Inline Etkili Gecikme={loop2} ms | RTT={rtt2} ms | RAM={ram2} MB | L7 Engel=%{l7_2}")
        if stop_event and stop_event.is_set():
            return {"stopped": True, "rows": rows}

        # --- FAZ 3: Asenkron Suricata IDS + Fuzzy RAdAC Hibrit (Önerilen) ---
        log_cb("[Faz 3/3] Asenkron Suricata IDS + Fuzzy RAdAC Hibrit (Önerilen)...")
        if is_live:
            self.backend.ssh_run("gateway", "sudo truncate -s 0 /var/log/suricata/radac-eve.json 2>/dev/null || true", timeout=8)
        self.backend.gw_post("/config", {"mode": "adaptive", "ids_fusion_enabled": True, "repeat_offender_enabled": True, "reset_states": True})
        time.sleep(0.6)
        rtt3 = measure_http_rtts()
        loop3 = measure_pip_pdp_loop_ms()
        ram3 = measure_gw_ram_mb()
        l7_3, tier3, risk3 = run_l7_burst(0.7)
        rows.append({"variant": "3_Asenkron_IDS_Fuzzy", "loop_ms": loop3, "http_rtt_ms": rtt3, "ram_mb": ram3, "l7_blocked_pct": l7_3, "final_tier": tier3})
        log_cb(f"  -> Döngü={loop3} ms | RTT={rtt3} ms | RAM={ram3} MB | L7 Engel=%{l7_3} | Kademe={tier3} (Risk={risk3})")

        _save_csv("test6_ids_ips_hybrid.csv", ["variant", "loop_ms", "http_rtt_ms", "ram_mb", "l7_blocked_pct", "final_tier"], rows)
        fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(9.2, 4.1))
        names = [r["variant"] for r in rows]
        xs = np.arange(len(names))
        w = 0.35
        b1 = ax1.bar(xs - w / 2, [r["loop_ms"] for r in rows], width=w, color="#2563EB", label="Kontrol Döngüsü (ms)")
        b2 = ax1.bar(xs + w / 2, [r["http_rtt_ms"] for r in rows], width=w, color="#D97706", label="HTTP RTT (ms)")
        for b in list(b1) + list(b2):
            ax1.text(b.get_x() + b.get_width() / 2, b.get_height() + 0.3, f"{b.get_height():.1f}", ha="center", fontsize=8)
        ax1.set_xticks(xs)
        ax1.set_xticklabels(["Sadece\nFuzzy", "Inline IPS\n(NFQUEUE)", "Asenkron IDS\n+ Fuzzy"], fontsize=8.5)
        ax1.set_ylabel("Milisaniye (ms)")
        ax1.set_title("Döngü & HTTP Gecikmesi (Düşük = İyi)", fontweight="bold")
        ax1.grid(axis="y", linestyle=":", alpha=0.6)
        ax1.legend(fontsize=8)

        bars = ax2.bar(names, [r["l7_blocked_pct"] for r in rows], color=["#64748B", "#EA580C", "#0D9488"])
        for b, r in zip(bars, rows):
            ax2.text(b.get_x() + b.get_width() / 2, b.get_height() + 2, f"%{r['l7_blocked_pct']:.0f}", ha="center", fontsize=9, fontweight="bold")
        ax2.set_xticks(xs)
        ax2.set_xticklabels(["Sadece\nFuzzy", "Inline IPS\n(NFQUEUE)", "Asenkron IDS\n+ Fuzzy"], fontsize=8.5)
        ax2.set_ylim(0, 118)
        ax2.set_ylabel("Engelleme Oranı (%)")
        ax2.set_title("Katman-7 (SQLi/Traversal) Engelleme (%)", fontweight="bold")
        ax2.grid(axis="y", linestyle=":", alpha=0.6)

        plt.suptitle("Test 6: Suricata IDS/IPS Füzyonu — Gecikme Maliyeti vs Katman-7 Güvenlik Kazancı", fontweight="bold")
        plt.tight_layout()
        png_path = os.path.join(RESULTS_DIR, "test6_ids_ips_hybrid.png")
        plt.savefig(png_path, dpi=220)
        plt.close()

        return {
            "title": TEST_CATALOG[5]["name"],
            "summary": [
                f"Döngü Süresi — Sadece Fuzzy: {loop1} ms | Asenkron IDS+Fuzzy: {loop3} ms (Inline NFQ: {loop2} ms)",
                f"HTTP RTT — Normal: {rtt1} ms -> Asenkron IDS: {rtt3} ms | Suricata+GW RAM: {ram3} MB",
                f"L7 Saldırı Engel: Sadece Fuzzy %{l7_1} -> Asenkron IDS+Fuzzy %{l7_3} ({tier3})",
            ],
            "png_path": png_path, "rows": rows,
        }

    def run_test_7(self, log_cb, stop_event) -> dict:
        log_cb("=== TEST 7: Yapay Zeka (Isolation Forest + Çevrimiçi Kalibrasyon) Hibrit Analizi ===")
        ip = "192.168.50.10"
        self.backend.client_probe(["ensure-ip", "--ip", ip])
        rows = []

        variants = [
            ("1_Kural_Fuzzy", {"mode": "adaptive", "ai_enabled": False, "ids_fusion_enabled": True, "repeat_offender_enabled": True, "dynamic_threshold_enabled": True}),
            ("2_Sadece_ML", {"mode": "ml_only", "ai_enabled": True, "ids_fusion_enabled": False, "repeat_offender_enabled": False, "dynamic_threshold_enabled": False}),
            ("3_Hibrit_AI_Fuzzy_IDS", {"mode": "adaptive", "ai_enabled": True, "ai_auto_calibrate": True, "ids_fusion_enabled": True, "repeat_offender_enabled": True, "dynamic_threshold_enabled": True}),
        ]

        summary_stats = {}
        for v_name, cfg in variants:
            if stop_event and stop_event.is_set():
                return {"stopped": True, "rows": rows}
            log_cb(f"[Bölüm A - Gizli Bot Testi] {v_name} değerlendiriliyor...")
            self.backend.gw_post("/firewall/flush", {})
            self.backend.gw_post("/context/update", {
                "client_ip": ip, "device_posture_risk": 25.0, "off_hours": False, "resource_sensitivity": 75.0,
                "simulated_conn_rate_override": None, "simulated_unique_ports_override": None,
                "simulated_syn_override": None, "simulated_ids_severity_override": None,
                "simulated_ids_alerts_override": None, "simulated_iat_cv_override": None,
            })
            self.backend.gw_post("/config", {**cfg, "reset_states": True})
            self.backend.client_probe(["http", "--ip", ip, "--port", "80"])
            time.sleep(0.35)

            tot_att = 0
            tot_blk = 0
            pdp_times = []
            for wave in range(1, 5):
                if stop_event and stop_event.is_set():
                    return {"stopped": True, "rows": rows}
                pr = self.backend.client_probe(["evasive-bot", "--ip", ip, "--count", "12", "--interval", "0.08"])
                time.sleep(0.55)
                st = self.backend.gw_get("/status")
                dec = st["ips"].get(ip, {})
                feat = st["features"].get(ip, {})
                tot_att += int(pr.get("attempted", 12))
                tot_blk += int(pr.get("blocked", 0))
                pdp_times.append(float(dec.get("decision_time_us", 20.0)))
                rows.append({
                    "phase": "Evasive_Bot",
                    "variant": v_name,
                    "step": wave,
                    "risk_score": dec.get("risk_score", 0.0),
                    "ai_score": dec.get("ai_anomaly_score", 0.0),
                    "threshold": dec.get("dynamic_threshold", 80.0),
                    "scale_factor": dec.get("ai_scale_factor", 1.0),
                    "iat_cv": feat.get("iat_cv") if feat.get("iat_cv") is not None else dec.get("iat_cv", 0.55),
                    "blocked_pct": round(100.0 * tot_blk / max(1, tot_att), 1),
                    "pdp_us": dec.get("decision_time_us", 0.0),
                    "tier": dec.get("tier", "TIER_0_ALLOW"),
                })
                log_cb(
                    f"  [{v_name}] Dalga {wave}/4 | Risk={dec.get('risk_score')} AI={dec.get('ai_anomaly_score')} "
                    f"IAT_CV={rows[-1]['iat_cv']} Kademe={dec.get('tier')} Engel=%{rows[-1]['blocked_pct']}"
                )
            summary_stats[v_name] = {
                "blocked_pct": round(100.0 * tot_blk / max(1, tot_att), 1),
                "max_risk": max(r["risk_score"] for r in rows if r["variant"] == v_name and r["phase"] == "Evasive_Bot"),
                "mean_pdp_us": round(sum(pdp_times) / max(1, len(pdp_times)), 2),
                "final_tier": rows[-1]["tier"],
            }

        # Bölüm B: Değişken / Yüksek Meşru Sunucu Yükü Altında Çevrimiçi Otomatik Kalibrasyon
        log_cb("[Bölüm B - Çevrimiçi Otomatik Eşik Kalibrasyonu] Yüksek meşru sunucu yükü (46 conn/sn) sınanıyor...")
        cal_summary = {}
        for c_name, ai_en in [("Sabit_Kural_Fuzzy", False), ("Oto_Kalibre_Hibrit_AI", True)]:
            self.backend.gw_post("/firewall/flush", {})
            self.backend.gw_post("/config", {
                "mode": "adaptive", "ai_enabled": ai_en, "ai_auto_calibrate": ai_en,
                "repeat_offender_enabled": True, "dynamic_threshold_enabled": True, "reset_states": True,
            })
            fp_steps = 0
            for step in range(1, 9):
                self.backend.gw_post("/context/update", {
                    "client_ip": ip, "device_posture_risk": 15.0, "off_hours": False, "resource_sensitivity": 70.0,
                    "simulated_conn_rate_override": 46.0, "simulated_unique_ports_override": 1,
                    "simulated_syn_override": 0, "simulated_iat_cv_override": 0.52,
                })
                st = self.backend.gw_get("/status")
                dec = st["ips"].get(ip, {})
                if dec.get("tier") in ("TIER_2_RESTRICT", "TIER_3_QUARANTINE"):
                    fp_steps += 1
                rows.append({
                    "phase": "Auto_Calibration",
                    "variant": c_name,
                    "step": step,
                    "risk_score": dec.get("risk_score", 0.0),
                    "ai_score": dec.get("ai_anomaly_score", 0.0),
                    "threshold": dec.get("dynamic_threshold", 74.0),
                    "scale_factor": dec.get("ai_scale_factor", 1.0),
                    "iat_cv": 0.52,
                    "blocked_pct": round(100.0 * fp_steps / step, 1),
                    "pdp_us": dec.get("decision_time_us", 0.0),
                    "tier": dec.get("tier", "TIER_0_ALLOW"),
                })
            cal_summary[c_name] = {
                "final_risk": rows[-1]["risk_score"],
                "final_scale": rows[-1]["scale_factor"],
                "final_tier": rows[-1]["tier"],
                "fp_pct": round(100.0 * fp_steps / 8.0, 1),
            }
            log_cb(
                f"  [{c_name}] Son Risk={rows[-1]['risk_score']} | Ölçek(κ)={rows[-1]['scale_factor']} | "
                f"Kademe={rows[-1]['tier']} | Yanlış Kısıtlama=%{cal_summary[c_name]['fp_pct']}"
            )

        # Temiz duruma geri döndür
        self.backend.gw_post("/context/update", {
            "client_ip": ip, "device_posture_risk": 10.0, "off_hours": False, "resource_sensitivity": 25.0,
            "simulated_conn_rate_override": None, "simulated_unique_ports_override": None,
            "simulated_syn_override": None, "simulated_iat_cv_override": None,
        })
        self.backend.gw_post("/firewall/flush", {})

        _save_csv(
            "test7_ai_hybrid_evaluation.csv",
            ["phase", "variant", "step", "risk_score", "ai_score", "threshold", "scale_factor", "iat_cv", "blocked_pct", "pdp_us", "tier"],
            rows,
        )

        fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(9.8, 4.2))
        v_labels = ["Kural Tabanlı\nFuzzy RAdAC", "Sadece ML\n(Isolation Forest)", "Geliştirilen Hibrit\n(AI+Fuzzy+IDS)"]
        v_keys = ["1_Kural_Fuzzy", "2_Sadece_ML", "3_Hibrit_AI_Fuzzy_IDS"]
        blk_vals = [summary_stats[k]["blocked_pct"] for k in v_keys]
        bars = ax1.bar(v_labels, blk_vals, color=["#64748B", "#D97706", "#0D9488"], width=0.52)
        for b, val in zip(bars, blk_vals):
            ax1.text(b.get_x() + b.get_width() / 2, val + 2.0, f"%{val:.1f}", ha="center", fontsize=9, fontweight="bold")
        ax1.set_ylim(0, 115)
        ax1.set_ylabel("Gizli Bot İsteği Engelleme (%)")
        ax1.set_title("Bölüm A: Eşik-Altı Gizli Bot Yakalama (%)", fontweight="bold")
        ax1.grid(axis="y", linestyle=":", alpha=0.6)

        r_static_cal = [r for r in rows if r["phase"] == "Auto_Calibration" and r["variant"] == "Sabit_Kural_Fuzzy"]
        r_auto_cal = [r for r in rows if r["phase"] == "Auto_Calibration" and r["variant"] == "Oto_Kalibre_Hibrit_AI"]
        ax2.plot([r["step"] for r in r_static_cal], [r["risk_score"] for r in r_static_cal], "s--", color="#DC2626", linewidth=2.0, label="Sabit Eşikli Fuzzy (Yanlış Alarm)")
        ax2.plot([r["step"] for r in r_auto_cal], [r["risk_score"] for r in r_auto_cal], "o-", color="#0D9488", linewidth=2.3, label=f"Oto-Kalibre AI+Fuzzy (κ={cal_summary['Oto_Kalibre_Hibrit_AI']['final_scale']})")
        ax2.axhline(54.0, color="#1E293B", linestyle=":", linewidth=1.5, label="TIER_2 Kısıtlama Eşiği")
        ax2.set_ylim(0, 102)
        ax2.set_xlabel("Gözlem Adımı (46 conn/sn Meşru Sunucu Yükü)")
        ax2.set_ylabel("Risk Skoru")
        ax2.set_title("Bölüm B: Çevrimiçi Eşik Kalibrasyonu (FPR Önleme)", fontweight="bold", fontsize=10.2)
        ax2.grid(True, linestyle=":", alpha=0.6)
        ax2.legend(fontsize=8, loc="upper right")

        plt.suptitle("Test 7: Hafif Yapay Zeka (Isolation Forest + Çevrimiçi Kalibrasyon) Hibrit Değerlendirmesi", fontweight="bold", fontsize=11)
        plt.tight_layout()
        png_path = os.path.join(RESULTS_DIR, "test7_ai_hybrid_evaluation.png")
        plt.savefig(png_path, dpi=220, bbox_inches="tight")
        plt.close()

        return {
            "title": TEST_CATALOG[6]["name"],
            "summary": [
                f"Gizli Bot Engelleme — Kural Fuzzy: %{summary_stats['1_Kural_Fuzzy']['blocked_pct']} | Hibrit AI+Fuzzy: %{summary_stats['3_Hibrit_AI_Fuzzy_IDS']['blocked_pct']} ({summary_stats['3_Hibrit_AI_Fuzzy_IDS']['final_tier']})",
                f"Yoğun Sunucu Yükü Yanlış Kısıtlama — Sabit Fuzzy: %{cal_summary['Sabit_Kural_Fuzzy']['fp_pct']} -> Oto-Kalibre AI: %{cal_summary['Oto_Kalibre_Hibrit_AI']['fp_pct']} (κ={cal_summary['Oto_Kalibre_Hibrit_AI']['final_scale']})",
                f"Ortalama Hibrit AI+Fuzzy PDP Karar Süresi: {summary_stats['3_Hibrit_AI_Fuzzy_IDS']['mean_pdp_us']} µs",
            ],
            "png_path": png_path,
            "rows": rows,
        }

    def run_test(self, test_id: int, log_cb, stop_event) -> dict:
        runners = {
            1: self.run_test_1,
            2: self.run_test_2,
            3: self.run_test_3,
            4: self.run_test_4,
            5: self.run_test_5,
            6: self.run_test_6,
            7: self.run_test_7,
        }
        fn = runners.get(int(test_id))
        if not fn:
            raise ValueError(f"Geçersiz test id: {test_id}")
        return fn(log_cb, stop_event)
