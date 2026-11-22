#!/usr/bin/env python3
"""
Canlı PyCharm Demo Gateway Döngüsü (VM 2: GATEWAY).
Tüm dinamik IP'ler için PIP -> PDP -> PEP zincirini çalıştırır
ve her döngüde Risk Skoru, İhlal Sayısı ile PEP aksiyonunu terminale basar.
"""
import signal
import sys
import time

sys.path.insert(0, "/vagrant/gateway_engine")
from pip_collector import PIPCollector
from pdp_engine import PDPEngine
from pep_enforcer import PEPEnforcer


def main():
    pip = PIPCollector()
    pdp = PDPEngine(mode="adaptive", repeat_offender_enabled=True)
    pep = PEPEnforcer()
    pep.cleanup()

    def handle_exit(signum, frame):
        pep.cleanup()
        sys.exit(0)

    signal.signal(signal.SIGTERM, handle_exit)
    signal.signal(signal.SIGINT, handle_exit)

    print(
        "Süre(s) | İstemci IP      | Hız   | Port | Risk  | Eşik | İhlal | Kademe (PEP Aksiyonu)",
        flush=True,
    )
    print("-" * 88, flush=True)
    t0 = time.time()

    try:
        while True:
            feats = pip.collect_all()
            decs = pdp.evaluate_all(feats)
            pep.enforce_all({ip: d["tier"] for ip, d in decs.items()})
            elapsed = time.time() - t0
            for ip, f in sorted(feats.items()):
                d = decs[ip]
                print(
                    f"{elapsed:6.1f}s | {ip:<15s} | {f['conn_rate']:5.1f} | "
                    f"{f['unique_ports']:4d} | {d['risk_score']:5.1f} | "
                    f"{d['dynamic_threshold']:4.0f} | {d.get('violation_count', 0):5d} | "
                    f"{d['tier']} ({d['action']})",
                    flush=True,
                )
            time.sleep(0.8)
    except KeyboardInterrupt:
        pass
    finally:
        pep.cleanup()


if __name__ == "__main__":
    main()
