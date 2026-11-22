#!/usr/bin/env python3
"""
Gateway Üzerinde Çalışan Ana Kontrol Döngüsü (PIP -> PDP -> PEP)
Her 0.5 saniyede bir tüm aktif/dinamik IP'ler için telemetri + bağlam verisini okur,
risk skorunu hesaplar, ağ katmanı kuralını (iptables + tc) uygular ve CSV loguna kaydeder.
"""
import argparse
import csv
import os
import signal
import time

from pdp_engine import PDPEngine
from pep_enforcer import PEPEnforcer
from pip_collector import PIPCollector

RUNNING = True


def handle_sig(signum, frame):
    global RUNNING
    RUNNING = False


signal.signal(signal.SIGINT, handle_sig)
signal.signal(signal.SIGTERM, handle_sig)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=["static", "additive", "adaptive", "hybrid"], default="adaptive")
    parser.add_argument("--interval", type=float, default=0.5)
    parser.add_argument("--duration", type=float, default=60.0)
    parser.add_argument("--no-repeat-offender", action="store_true")
    parser.add_argument("--no-dynamic-threshold", action="store_true")
    parser.add_argument("--output", type=str, default="/vagrant/results/gateway_metrics.csv")
    args = parser.parse_args()

    os.makedirs(os.path.dirname(args.output), exist_ok=True)

    pip = PIPCollector()
    pdp = PDPEngine(
        mode=args.mode,
        repeat_offender_enabled=not args.no_repeat_offender,
        dynamic_threshold_enabled=not args.no_dynamic_threshold,
    )
    pep = PEPEnforcer()

    fieldnames = [
        "elapsed_sec",
        "timestamp",
        "client_ip",
        "mode",
        "device_posture_risk",
        "off_hours",
        "resource_sensitivity",
        "conn_rate",
        "unique_ports",
        "syn_unanswered",
        "raw_pkt_rate",
        "risk_score",
        "instant_risk",
        "dynamic_threshold",
        "violation_count",
        "cooldown_weight",
        "tier",
        "action",
        "pdp_decision_us",
        "pep_enforce_ms",
    ]

    t_start = time.time()
    with open(args.output, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()

        while RUNNING and (time.time() - t_start) <= args.duration:
            loop_t0 = time.time()
            features_by_ip = pip.collect_all()
            decisions_by_ip = pdp.evaluate_all(features_by_ip)
            tiers_by_ip = {ip: d["tier"] for ip, d in decisions_by_ip.items()}
            enforce_ms = pep.enforce_all(tiers_by_ip)

            for ip, features in sorted(features_by_ip.items()):
                decision = decisions_by_ip[ip]
                writer.writerow({
                    "elapsed_sec": round(loop_t0 - t_start, 2),
                    "timestamp": round(loop_t0, 3),
                    "client_ip": ip,
                    "mode": args.mode,
                    "device_posture_risk": features["device_posture_risk"],
                    "off_hours": int(features["off_hours"]),
                    "resource_sensitivity": features["resource_sensitivity"],
                    "conn_rate": features["conn_rate"],
                    "unique_ports": features["unique_ports"],
                    "syn_unanswered": features["syn_unanswered"],
                    "raw_pkt_rate": features["raw_pkt_rate"],
                    "risk_score": decision["risk_score"],
                    "instant_risk": decision.get("instant_risk", decision["risk_score"]),
                    "dynamic_threshold": decision["dynamic_threshold"],
                    "violation_count": decision.get("violation_count", 0),
                    "cooldown_weight": decision.get("cooldown_weight", 0.0),
                    "tier": decision["tier"],
                    "action": decision["action"],
                    "pdp_decision_us": decision["decision_time_us"],
                    "pep_enforce_ms": enforce_ms,
                })
            f.flush()

            sleep_rem = args.interval - (time.time() - loop_t0)
            if sleep_rem > 0:
                time.sleep(sleep_rem)

    pep.cleanup()


if __name__ == "__main__":
    main()
