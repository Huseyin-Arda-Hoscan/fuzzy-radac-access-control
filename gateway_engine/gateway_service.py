#!/usr/bin/env python3
"""
Gateway Yönetim ve Kontrol Servisi (VM 2: GATEWAY - Port 9999)
Hem sürekli PIP -> PDP -> PEP döngüsünü çoklu dinamik IP'ler için koşturur,
hem de Desktop İstemci / Güvenlik Duvarı Arayüzü için anlık HTTP JSON API sunar.
"""
import http.server
import json
import os
import signal
import socketserver
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pip_collector import PIPCollector, CONTEXT_FILE
from pdp_engine import PDPEngine
from pep_enforcer import PEPEnforcer


class GatewayController:
    def __init__(self):
        self.lock = threading.RLock()
        self.pip = PIPCollector()
        self.pdp = PDPEngine(
            mode="adaptive",
            repeat_offender_enabled=True,
            dynamic_threshold_enabled=True,
            ids_fusion_enabled=True,
            ai_enabled=True,
            ai_auto_calibrate=True,
        )
        self.pep = PEPEnforcer()
        self.pep.cleanup()
        self.interval = 0.5
        self.running = True
        self.latest_decisions = {}
        self.latest_features = {}
        self.last_enforce_ms = 0.0
        self.t_start = time.time()

    def step(self):
        with self.lock:
            features_by_ip = self.pip.collect_all()
            decisions_by_ip = self.pdp.evaluate_all(features_by_ip)
            tiers_by_ip = {ip: dec["tier"] for ip, dec in decisions_by_ip.items()}
            enforce_ms = self.pep.enforce_all(tiers_by_ip)
            self.latest_features = features_by_ip
            self.latest_decisions = decisions_by_ip
            self.last_enforce_ms = enforce_ms

    def loop_forever(self):
        while self.running:
            t0 = time.time()
            try:
                self.step()
            except Exception as e:
                print(f"[GW-LOOP HATA] {e}", flush=True)
            with self.lock:
                iv = self.interval
            rem = iv - (time.time() - t0)
            if rem > 0:
                time.sleep(rem)

    def get_status(self) -> dict:
        with self.lock:
            return {
                "uptime_sec": round(time.time() - self.t_start, 1),
                "mode": self.pdp.mode,
                "display_mode": self.pdp.display_mode,
                "repeat_offender_enabled": self.pdp.repeat_offender_enabled,
                "dynamic_threshold_enabled": self.pdp.dynamic_threshold_enabled,
                "ids_fusion_enabled": self.pdp.ids_fusion_enabled,
                "ai_enabled": self.pdp.ai_enabled,
                "ai_auto_calibrate": self.pdp.ai_auto_calibrate,
                "ai_scale_factor": round(self.pdp.ai_engine.calibrator.scale_factor, 3) if self.pdp.ai_engine else 1.0,
                "ai_baseline_rate": round(self.pdp.ai_engine.calibrator.mean_rate, 2) if self.pdp.ai_engine else 4.0,
                "ids_eve_active": os.path.exists("/var/log/suricata/radac-eve.json"),
                "interval": self.interval,
                "last_enforce_ms": self.last_enforce_ms,
                "ips": self.latest_decisions,
                "features": self.latest_features,
                "manual_rules": self.pep.manual_rules,
                "iptables_rules": self.pep.get_iptables_snapshot(),
                "tc_rules": self.pep.get_tc_snapshot(),
            }

    def update_config(self, payload: dict) -> dict:
        with self.lock:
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
            if "interval" in payload:
                self.interval = max(0.2, min(5.0, float(payload["interval"])))
            if payload.get("reset_states"):
                self.pdp.reset_ip_state()
                self.pip.clear_event_window()
        self.step()
        return self.get_status()

    def update_context(self, payload: dict) -> dict:
        with self.lock:
            ctx = self.pip._load_context()
            ip = payload.get("client_ip")
            if "monitored_ips" in payload and isinstance(payload["monitored_ips"], list):
                ctx["monitored_ips"] = payload["monitored_ips"]
            if ip:
                clients = ctx.setdefault("clients", {})
                c_entry = clients.setdefault(ip, {})
                for k in (
                    "device_posture_risk",
                    "off_hours",
                    "resource_sensitivity",
                    "simulated_conn_rate_override",
                    "simulated_unique_ports_override",
                    "simulated_syn_override",
                    "simulated_ids_severity_override",
                    "simulated_ids_alerts_override",
                    "simulated_iat_cv_override",
                ):
                    if k in payload:
                        c_entry[k] = payload[k]
                monitored = set(ctx.get("monitored_ips") or [])
                monitored.add(ip)
                ctx["monitored_ips"] = sorted(monitored)
            else:
                for k in (
                    "device_posture_risk",
                    "off_hours",
                    "resource_sensitivity",
                    "simulated_conn_rate_override",
                    "simulated_unique_ports_override",
                    "simulated_syn_override",
                    "simulated_ids_severity_override",
                    "simulated_ids_alerts_override",
                    "simulated_iat_cv_override",
                ):
                    if k in payload:
                        ctx[k] = payload[k]
            tmp_path = CONTEXT_FILE + ".tmp"
            with open(tmp_path, "w", encoding="utf-8") as f:
                json.dump(ctx, f, indent=2)
            os.replace(tmp_path, CONTEXT_FILE)
        self.step()
        return {"ok": True, "context": ctx}

    def add_firewall_rule(self, payload: dict) -> dict:
        with self.lock:
            ip = (payload.get("ip") or "").strip()
            action = (payload.get("action") or "DROP").upper()
            ports = (payload.get("ports") or "").strip()
            rate_kbit = int(payload.get("rate_kbit") or 256)
            rule_id = payload.get("rule_id") or f"{ip or 'ANY'}_{action}"
            ms = self.pep.set_manual_rule(rule_id, ip, action, ports=ports, rate_kbit=rate_kbit)
            return {"ok": True, "enforce_ms": ms, "manual_rules": self.pep.manual_rules}

    def delete_firewall_rule(self, payload: dict) -> dict:
        with self.lock:
            rule_id = payload.get("rule_id")
            if rule_id:
                self.pep.remove_manual_rule(rule_id)
            elif payload.get("ip"):
                ip = payload["ip"].strip()
                to_del = [k for k, v in self.pep.manual_rules.items() if v.get("ip") == ip]
                for k in to_del:
                    self.pep.remove_manual_rule(k)
            return {"ok": True, "manual_rules": self.pep.manual_rules}

    def flush_firewall(self) -> dict:
        with self.lock:
            self.pep.flush_manual_rules()
            self.pdp.reset_ip_state()
            self.pip.clear_event_window()
        self.step()
        return self.get_status()

    def reset_ip(self, payload: dict) -> dict:
        with self.lock:
            ip = payload.get("ip")
            self.pdp.reset_ip_state(ip)
            self.pip.clear_event_window(ip)
            if ip:
                to_del = [k for k, v in self.pep.manual_rules.items() if v.get("ip") == ip]
                for k in to_del:
                    self.pep.remove_manual_rule(k)
        self.step()
        return self.get_status()


class ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def make_handler(ctrl: GatewayController):
    class Handler(http.server.BaseHTTPRequestHandler):
        def _send_json(self, code: int, obj: dict):
            raw = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _read_json(self) -> dict:
            length = int(self.headers.get("Content-Length", 0))
            if length <= 0:
                return {}
            body = self.rfile.read(length).decode("utf-8")
            return json.loads(body) if body else {}

        def do_GET(self):
            if self.path == "/status" or self.path == "/":
                self._send_json(200, ctrl.get_status())
            else:
                self._send_json(404, {"error": "Not found"})

        def do_POST(self):
            try:
                payload = self._read_json()
                if self.path == "/config":
                    self._send_json(200, ctrl.update_config(payload))
                elif self.path == "/context/update":
                    self._send_json(200, ctrl.update_context(payload))
                elif self.path == "/firewall/rule":
                    self._send_json(200, ctrl.add_firewall_rule(payload))
                elif self.path == "/firewall/delete":
                    self._send_json(200, ctrl.delete_firewall_rule(payload))
                elif self.path == "/firewall/flush":
                    self._send_json(200, ctrl.flush_firewall())
                elif self.path == "/ip/reset":
                    self._send_json(200, ctrl.reset_ip(payload))
                else:
                    self._send_json(404, {"error": "Not found"})
            except Exception as e:
                self._send_json(500, {"error": str(e)})

        def log_message(self, format, *args):
            return

    return Handler


def main():
    ctrl = GatewayController()

    def stop_handler(signum, frame):
        ctrl.running = False
        ctrl.pep.cleanup()
        sys.exit(0)

    signal.signal(signal.SIGINT, stop_handler)
    signal.signal(signal.SIGTERM, stop_handler)

    worker = threading.Thread(target=ctrl.loop_forever, daemon=True)
    worker.start()

    srv = ThreadedHTTPServer(("0.0.0.0", 9999), make_handler(ctrl))
    print("[GATEWAY SERVICE] PIP-PDP-PEP Dinamik Motor & Firewall API Port 9999 aktif.", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        ctrl.running = False
        ctrl.pep.cleanup()


if __name__ == "__main__":
    main()
