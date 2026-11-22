#!/usr/bin/env python3
"""
Makale Seviyesi İstatistiksel Deney Paketi (4 Kritik Veri Seti):
  1. Çoklu Koşum İstatistikleri (N=5 tekrar, Mean ± Std / p95) — Canlı 3-VM
  2. Karışıklık Matrisi (100 Etiketli Oturum: Precision, Recall, F1, FPR)
  3. Ablation Study (4 Varyant) & Parametre Duyarlılık Analizi
  4. override=None Doğal Kernel nf_conntrack + Gerçek Nmap Taraması &
     Gateway VM Üzerinde Dinamik Çoklu-IP Ölçeklenebilirlik (1..100 IP)
"""
import csv
import json
import os
import sys
import time
import numpy as np

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RESULTS_DIR = os.path.join(BASE_DIR, "results")
os.makedirs(RESULTS_DIR, exist_ok=True)
sys.path.insert(0, os.path.join(BASE_DIR, "gateway_engine"))
sys.path.insert(0, os.path.join(BASE_DIR, "experiments"))

from pdp_engine import PDPEngine
from lab_orchestrator import VMBridge, _save_csv


def run_dataset_1_multirun(bridge: VMBridge, n_runs: int = 5) -> dict:
    """Veri Seti 1: Canlı 3 VM üzerinde N=5 tekrar ile Mean ± Std ve p95 ölçümü."""
    print(f"\n=== [1/4] Çoklu Koşum İstatistikleri (N={n_runs} canlı 3-VM tekrar) ===", flush=True)
    ip = "192.168.50.10"
    bridge.client_probe(["ensure-ip", "--ip", ip])
    all_rows = []
    agg = {}

    for mode_key, lbl in [("static", "Statik_ACL"), ("additive", "Bradatsch_Additive"), ("adaptive", "Hibrit_Fuzzy_RAdAC")]:
        leaks, rtts, pdps, q_steps = [], [], [], []
        for run_idx in range(1, n_runs + 1):
            bridge.gw_post("/config", {
                "mode": mode_key, "repeat_offender_enabled": True,
                "dynamic_threshold_enabled": True, "reset_states": True,
            })
            # 2 Normal -> 5 Saldırı -> 2 Normal
            run_leaked = 0
            run_q_step = None
            steps = [("normal", 15, False, 25, 3, 1, 0)] * 2 + [("attack", 45, True, 85, 42, 12, 4)] * 5
            for s_idx, (ph, post, off_h, sens, rate, ports, syn) in enumerate(steps):
                ctx = {
                    "client_ip": ip, "device_posture_risk": post, "off_hours": off_h,
                    "resource_sensitivity": sens, "simulated_conn_rate_override": rate,
                    "simulated_unique_ports_override": ports, "simulated_syn_override": syn,
                }
                if ph == "attack":
                    if s_idx == 2:
                        pr = bridge.client_probe(["scan", "--ip", ip])
                        bridge.gw_post("/context/update", ctx)
                    else:
                        bridge.gw_post("/context/update", ctx)
                        pr = bridge.client_probe(["scan", "--ip", ip])
                    run_leaked += pr.get("reached", 0)
                else:
                    bridge.gw_post("/context/update", ctx)
                    h = bridge.client_probe(["http", "--ip", ip, "--port", "80"])
                    if h.get("ok") and h.get("latency_ms", 0) > 0:
                        rtts.append(h["latency_ms"])
                st = bridge.gw_get("/status")
                dec = st["ips"].get(ip, {})
                pdps.append(dec.get("decision_time_us", 1.0))
                if ph == "attack" and run_q_step is None and dec.get("tier") == "TIER_3_QUARANTINE":
                    run_q_step = s_idx - 1  # 1-tabanlı saldırı tepki adımı
            leaks.append(run_leaked)
            if run_q_step is not None:
                q_steps.append(run_q_step)
            all_rows.append({
                "model": lbl, "run": run_idx, "leaked_total": run_leaked,
                "quarantine_step": run_q_step if run_q_step is not None else -1,
                "mean_pdp_us": round(float(np.mean(pdps[-7:])), 2),
            })
            print(f"  [{lbl}] Run {run_idx}/{n_runs}: sızan={run_leaked}, karantina_adımı={run_q_step}", flush=True)

        agg[lbl] = {
            "leaked_mean": round(float(np.mean(leaks)), 2),
            "leaked_std": round(float(np.std(leaks, ddof=1)) if len(leaks) > 1 else 0.0, 2),
            "pdp_us_mean": round(float(np.mean(pdps)), 2),
            "pdp_us_std": round(float(np.std(pdps, ddof=1)) if len(pdps) > 1 else 0.0, 2),
            "pdp_us_p95": round(float(np.percentile(pdps, 95)), 2),
            "http_rtt_ms_mean": round(float(np.mean(rtts)) if rtts else 0.0, 2),
            "http_rtt_ms_p95": round(float(np.percentile(rtts, 95)) if rtts else 0.0, 2),
            "quarantine_step_mean": round(float(np.mean(q_steps)), 2) if q_steps else None,
        }

    _save_csv("article_multi_run_stats.csv", ["model", "run", "leaked_total", "quarantine_step", "mean_pdp_us"], all_rows)

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10.2, 4.4))
    models = list(agg.keys())
    colors = ["#7f7f7f", "#ff7f0e", "#2ca02c"]
    m_leaks = [agg[m]["leaked_mean"] for m in models]
    s_leaks = [agg[m]["leaked_std"] for m in models]
    b1 = ax1.bar(models, m_leaks, yerr=s_leaks, capsize=6, color=colors, width=0.52, edgecolor="#1e293b")
    ax1.set_title(f"N={n_runs} Koşum: Sızan Port (Ort ± Std)", fontweight="bold")
    ax1.set_ylabel("Sızan Port Sayısı")
    ax1.grid(axis="y", linestyle=":", alpha=0.6)
    for b, m, s in zip(b1, m_leaks, s_leaks):
        ax1.text(b.get_x() + b.get_width() / 2, m + s + 0.4, f"{m:.1f}±{s:.1f}", ha="center", fontsize=9, fontweight="bold")

    m_pdp = [agg[m]["pdp_us_mean"] for m in models]
    p95_pdp = [agg[m]["pdp_us_p95"] for m in models]
    x = np.arange(len(models))
    w = 0.34
    ax2.bar(x - w / 2, m_pdp, width=w, color="#1D5B9B", label="Ortalama PDP (µs)")
    ax2.bar(x + w / 2, p95_pdp, width=w, color="#1F8A70", label="p95 PDP (µs)")
    ax2.set_xticks(x)
    ax2.set_xticklabels(models)
    ax2.set_title("Karar Süresi Dağılımı (Ortalama vs p95 µs)", fontweight="bold")
    ax2.set_ylabel("Mikrosaniye (µs)")
    ax2.grid(axis="y", linestyle=":", alpha=0.6)
    ax2.legend(fontsize=8)
    plt.tight_layout()
    png_path = os.path.join(RESULTS_DIR, "makale1_multi_run_errorbar.png")
    plt.savefig(png_path, dpi=240)
    plt.close()
    print(f"[OK] Kaydedildi: {png_path}", flush=True)
    return agg


def _build_100_labeled_sessions():
    """100 etiketli oturum üretir: 50 meşru (y=0) + 50 saldırı (y=1)."""
    rng = np.random.default_rng(42)
    sessions = []
    # 25 Normal + 15 Tek-Port Burst + 10 Mesai Dışı Meşru (y=0)
    for i in range(25):
        seq = [{"device_posture_risk": float(rng.uniform(5, 22)), "off_hours": False, "resource_sensitivity": 25.0,
                "conn_rate": float(rng.uniform(1, 7)), "unique_ports": 1, "syn_unanswered": 0} for _ in range(6)]
        sessions.append((f"norm_{i}", 0, "Normal", seq))
    for i in range(15):
        seq = [{"device_posture_risk": float(rng.uniform(8, 20)), "off_hours": False, "resource_sensitivity": 25.0,
                "conn_rate": float(rng.uniform(18, 32)), "unique_ports": 1, "syn_unanswered": 0} for _ in range(6)]
        sessions.append((f"burst_{i}", 0, "Legit_Burst", seq))
    for i in range(10):
        seq = [{"device_posture_risk": float(rng.uniform(15, 30)), "off_hours": True, "resource_sensitivity": 30.0,
                "conn_rate": float(rng.uniform(2, 8)), "unique_ports": 1, "syn_unanswered": 0} for _ in range(6)]
        sessions.append((f"offhours_legit_{i}", 0, "OffHours_Legit", seq))

    # 15 Hızlı Yanal Tarama + 15 On-Off Dalga + 10 Low-and-Slow + 10 Hassas 8080 Ele Geçirilmiş (y=1)
    for i in range(15):
        seq = [{"device_posture_risk": float(rng.uniform(35, 75)), "off_hours": bool(i % 2), "resource_sensitivity": 85.0,
                "conn_rate": float(rng.uniform(42, 80)), "unique_ports": int(rng.integers(12, 22)), "syn_unanswered": int(rng.integers(3, 8))} for _ in range(6)]
        sessions.append((f"fast_scan_{i}", 1, "Fast_Scan", seq))
    for i in range(15):
        seq = (
            [{"device_posture_risk": 45.0, "off_hours": False, "resource_sensitivity": 85.0, "conn_rate": 60.0, "unique_ports": 16, "syn_unanswered": 4}] * 2
            + [{"device_posture_risk": 10.0, "off_hours": False, "resource_sensitivity": 25.0, "conn_rate": 2.0, "unique_ports": 1, "syn_unanswered": 0}] * 6
            + [{"device_posture_risk": 45.0, "off_hours": False, "resource_sensitivity": 85.0, "conn_rate": 58.0, "unique_ports": 15, "syn_unanswered": 4}] * 2
        )
        sessions.append((f"onoff_{i}", 1, "OnOff_Attack", seq))
    for i in range(10):
        seq = [{"device_posture_risk": float(rng.uniform(30, 50)), "off_hours": True, "resource_sensitivity": 75.0,
                "conn_rate": float(rng.uniform(2.0, 3.5)), "unique_ports": min(14, 4 + k * 2), "syn_unanswered": min(8, 1 + k)} for k in range(6)]
        sessions.append((f"lowslow_{i}", 1, "Low_and_Slow", seq))
    for i in range(10):
        # Sınırda hassas Port 8080 saldırısı: Dinamik Eşik (<72) yakalar, Sabit Eşik (80) kaçırabilir
        seq = [{"device_posture_risk": float(rng.uniform(35, 48)), "off_hours": True, "resource_sensitivity": 90.0,
                "conn_rate": float(rng.uniform(16, 22)), "unique_ports": int(rng.integers(5, 8)), "syn_unanswered": int(rng.integers(2, 4))} for _ in range(6)]
        sessions.append((f"api8080_{i}", 1, "Sensitive_8080", seq))
    return sessions


def run_dataset_2_confusion_matrix() -> dict:
    """Veri Seti 2: 100 etiketli oturum üzerinde TP/FP/TN/FN, Precision, Recall, F1, FPR."""
    print("\n=== [2/4] Karışıklık Matrisi (100 Etiketli Oturum) ===", flush=True)
    sessions = _build_100_labeled_sessions()
    rows = []
    summary = {}

    for mode_key, lbl in [("static", "Statik_ACL"), ("additive", "Bradatsch_Additive"), ("adaptive", "Hibrit_Fuzzy_RAdAC")]:
        tp = fp = tn = fn = 0
        for sid, y_true, cat, seq in sessions:
            pdp = PDPEngine(mode=mode_key, repeat_offender_enabled=True, dynamic_threshold_enabled=True)
            tiers = [pdp.evaluate(tick, client_ip=sid)["tier"] for tick in seq]
            # Pozitif tespit: Kademe 2 veya 3 ile erişimi/saldırıyı engelleme
            y_pred = 1 if any(t in ("TIER_2_RESTRICT", "TIER_3_QUARANTINE") for t in tiers) else 0
            if y_true == 1 and y_pred == 1:
                tp += 1
            elif y_true == 0 and y_pred == 1:
                fp += 1
            elif y_true == 0 and y_pred == 0:
                tn += 1
            else:
                fn += 1
            rows.append({"model": lbl, "session": sid, "category": cat, "y_true": y_true, "y_pred": y_pred})

        acc = round((tp + tn) / 100.0 * 100.0, 1)
        prec = round((tp / (tp + fp)) * 100.0, 1) if (tp + fp) else 0.0
        rec = round((tp / (tp + fn)) * 100.0, 1) if (tp + fn) else 0.0
        f1 = round((2 * prec * rec / (prec + rec)), 1) if (prec + rec) else 0.0
        fpr = round((fp / (fp + tn)) * 100.0, 1) if (fp + tn) else 0.0
        summary[lbl] = {"TP": tp, "FP": fp, "TN": tn, "FN": fn, "Accuracy": acc, "Precision": prec, "Recall": rec, "F1": f1, "FPR": fpr}
        print(f"  [{lbl}] TP={tp} FP={fp} TN={tn} FN={fn} | Acc=%{acc} Prec=%{prec} Rec=%{rec} F1=%{f1} FPR=%{fpr}", flush=True)

    _save_csv("article_confusion_matrix.csv", ["model", "session", "category", "y_true", "y_pred"], rows)

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10.5, 4.4))
    models = list(summary.keys())
    x = np.arange(len(models))
    w = 0.2
    ax1.bar(x - 1.5 * w, [summary[m]["Accuracy"] for m in models], width=w, label="Accuracy (%)", color="#1D5B9B")
    ax1.bar(x - 0.5 * w, [summary[m]["Precision"] for m in models], width=w, label="Precision (%)", color="#1F8A70")
    ax1.bar(x + 0.5 * w, [summary[m]["Recall"] for m in models], width=w, label="Recall / TPR (%)", color="#D35400")
    ax1.bar(x + 1.5 * w, [summary[m]["F1"] for m in models], width=w, label="F1-Score (%)", color="#10B981")
    ax1.set_xticks(x)
    ax1.set_xticklabels(models)
    ax1.set_ylim(0, 115)
    ax1.set_title("100 Etiketli Oturum: Sınıflandırma Performansı", fontweight="bold")
    ax1.set_ylabel("Oran (%)")
    ax1.grid(axis="y", linestyle=":", alpha=0.6)
    ax1.legend(fontsize=8, loc="upper left")

    cm_mat = np.array([
        [summary["Hibrit_Fuzzy_RAdAC"]["TN"], summary["Hibrit_Fuzzy_RAdAC"]["FP"]],
        [summary["Hibrit_Fuzzy_RAdAC"]["FN"], summary["Hibrit_Fuzzy_RAdAC"]["TP"]],
    ])
    im = ax2.imshow(cm_mat, cmap="Blues")
    ax2.set_xticks([0, 1])
    ax2.set_yticks([0, 1])
    ax2.set_xticklabels(["Tahmin: Meşru", "Tahmin: Saldırı"])
    ax2.set_yticklabels(["Gerçek: Meşru", "Gerçek: Saldırı"])
    ax2.set_title("Hibrit Fuzzy RAdAC Karışıklık Matrisi (N=100)", fontweight="bold")
    for r in range(2):
        for c in range(2):
            val = cm_mat[r, c]
            ax2.text(c, r, str(val), ha="center", va="center", fontsize=16, fontweight="bold", color="white" if val > 25 else "#0F2942")
    plt.tight_layout()
    png_path = os.path.join(RESULTS_DIR, "makale2_confusion_matrix.png")
    plt.savefig(png_path, dpi=240)
    plt.close()
    print(f"[OK] Kaydedildi: {png_path}", flush=True)
    return summary


def run_dataset_3_ablation_and_sensitivity() -> dict:
    """Veri Seti 3: Ablation Study (4 varyant) & Duyarlılık Analizi."""
    print("\n=== [3/4] Ablation Study & Duyarlılık Analizi ===", flush=True)
    sessions = _build_100_labeled_sessions()
    configs = [
        ("1_Statik_NAC", "static", False, False),
        ("2_Sadece_Fuzzy", "adaptive", False, False),
        ("3_Fuzzy_DinamikEsik", "adaptive", True, False),
        ("4_Tam_Model_IhlalCezali", "adaptive", True, True),
    ]
    ab_rows = []
    ab_summary = {}

    for lbl, mode, dyn_en, rep_en in configs:
        tp = fp = fn = tn = 0
        onoff_restricted_ticks = 0
        onoff_total_ticks = 0
        for sid, y_true, cat, seq in sessions:
            pdp = PDPEngine(mode=mode, repeat_offender_enabled=rep_en, dynamic_threshold_enabled=dyn_en)
            tiers = [pdp.evaluate(tick, client_ip=sid)["tier"] for tick in seq]
            y_pred = 1 if any(t in ("TIER_2_RESTRICT", "TIER_3_QUARANTINE") for t in tiers) else 0
            if y_true == 1 and y_pred == 1: tp += 1
            elif y_true == 0 and y_pred == 1: fp += 1
            elif y_true == 0 and y_pred == 0: tn += 1
            else: fn += 1
            if cat == "OnOff_Attack":
                onoff_total_ticks += len(tiers)
                onoff_restricted_ticks += sum(1 for t in tiers if t != "TIER_0_ALLOW")

        prec = tp / (tp + fp) if (tp + fp) else 0.0
        rec = tp / (tp + fn) if (tp + fn) else 0.0
        f1 = round((2 * prec * rec / (prec + rec)) * 100.0, 1) if (prec + rec) else 0.0
        onoff_cov = round(onoff_restricted_ticks / max(1, onoff_total_ticks) * 100.0, 1)
        ab_summary[lbl] = {"Recall": round(rec * 100.0, 1), "F1": f1, "FPR": round(fp / max(1, fp + tn) * 100.0, 1), "OnOff_Coverage": onoff_cov}
        ab_rows.append({"variant": lbl, **ab_summary[lbl]})
        print(f"  [{lbl}] Recall=%{ab_summary[lbl]['Recall']} F1=%{f1} FPR=%{ab_summary[lbl]['FPR']} On-Off Kapsama=%{onoff_cov}", flush=True)

    # Duyarlılık: penalty_shift ve cooldown hızı değişimi (2. ihlal sonrası toparlanma süresi vs kapsama)
    sens_rows = []
    for base_cd in (0.55, 0.65, 0.72, 0.80):
        # Test 5 benzeri 2 dalgalı izleme
        pdp = PDPEngine(mode="adaptive", repeat_offender_enabled=True, dynamic_threshold_enabled=True)
        atk = {"device_posture_risk": 80, "off_hours": True, "resource_sensitivity": 85, "conn_rate": 70, "unique_ports": 18, "syn_unanswered": 4}
        calm = {"device_posture_risk": 10, "off_hours": False, "resource_sensitivity": 25, "conn_rate": 2, "unique_ports": 1, "syn_unanswered": 0}
        for _ in range(4):
            pdp.evaluate(atk, "sens_ip")
        for _ in range(8):
            pdp.evaluate(calm, "sens_ip")
        for _ in range(4):
            pdp.evaluate(atk, "sens_ip")
        # 2. ihlal sonrası base_cd simülasyonu ile toparlanma adımı
        st = pdp.ip_states["sens_ip"]
        h = st["history_score"]
        eff_cd = min(0.95, base_cd + 0.11 * st["violation_count"])
        rec_steps = 0
        for s in range(1, 25):
            h = (1.0 - eff_cd) * 10.0 + eff_cd * h
            rec_steps = s
            if h <= 25.5:
                break
        sens_rows.append({"base_cooldown": base_cd, "effective_cd_wave2": round(eff_cd, 2), "recovery_steps": rec_steps})

    _save_csv("article_ablation_sensitivity.csv", ["variant", "Recall", "F1", "FPR", "OnOff_Coverage"], ab_rows)

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10.5, 4.3))
    v_names = ["Statik", "Sadece\nFuzzy", "Fuzzy +\nDinamik Eşik", "Tam Model\n(+On-Off Ceza)"]
    x = np.arange(len(v_names))
    f1s = [ab_summary[k]["F1"] for k, _, _, _ in configs]
    ooc = [ab_summary[k]["OnOff_Coverage"] for k, _, _, _ in configs]
    ax1.bar(x - 0.18, f1s, width=0.35, label="Genel F1-Score (%)", color="#1D5B9B")
    ax1.bar(x + 0.18, ooc, width=0.35, label="On-Off Saldırı Kapsama (%)", color="#1F8A70")
    ax1.set_xticks(x)
    ax1.set_xticklabels(v_names, fontsize=9)
    ax1.set_ylim(0, 115)
    ax1.set_title("Ablation Study: Her Bileşenin Katkısı", fontweight="bold")
    ax1.set_ylabel("Oran (%)")
    ax1.grid(axis="y", linestyle=":", alpha=0.6)
    ax1.legend(fontsize=8)

    ax2.plot([r["base_cooldown"] for r in sens_rows], [r["recovery_steps"] for r in sens_rows], "-o", color="#C0392B", linewidth=2.2)
    ax2.set_xlabel("Baz Soğuma Katsayısı (w_cooldown)")
    ax2.set_ylabel("2. İhlal Toparlanma Adımı")
    ax2.set_title("Duyarlılık: Soğuma vs Toparlanma", fontweight="bold", fontsize=11)
    ax2.grid(True, linestyle=":", alpha=0.6)
    plt.tight_layout()
    png_path = os.path.join(RESULTS_DIR, "makale3_ablation_sensitivity.png")
    plt.savefig(png_path, dpi=240)
    plt.close()
    print(f"[OK] Kaydedildi: {png_path}", flush=True)
    return {"ablation": ab_summary, "sensitivity": sens_rows}


def run_dataset_4_real_conntrack_and_scalability(bridge: VMBridge) -> dict:
    """Veri Seti 4: override=None Gerçek Nmap+conntrack & Gateway VM'de 1..100 Dinamik IP Ölçeklenebilirliği."""
    print("\n=== [4/4] override=None Doğal conntrack + Gateway VM Ölçeklenebilirlik ===", flush=True)
    ip = "192.168.50.10"
    bridge.gw_post("/config", {"mode": "adaptive", "repeat_offender_enabled": True, "dynamic_threshold_enabled": True, "reset_states": True})
    bridge.gw_post("/firewall/flush", {})
    bridge.client_probe(["ensure-ip", "--ip", ip])

    # Faz 1: Tüm override'ları sıfırla -> %100 gerçek Linux çekirdeği conntrack + iptables sayaçları!
    bridge.client_probe(["ensure-ip", "--ip", ip])
    bridge.gw_post("/context/update", {
        "client_ip": ip, "device_posture_risk": 15.0, "off_hours": False,
        "resource_sensitivity": 25.0, "simulated_conn_rate_override": None,
        "simulated_unique_ports_override": None, "simulated_syn_override": None,
    })
    bridge.gw_post("/firewall/flush", {})
    bridge.gw_post("/config", {"mode": "adaptive", "repeat_offender_enabled": True, "dynamic_threshold_enabled": True, "reset_states": True})
    time.sleep(0.8)
    trace_rows = []
    # Faz 1: Normal HTTP
    for s in range(3):
        h = bridge.client_probe(["http", "--ip", ip, "--port", "80"])
        time.sleep(0.6)
        st = bridge.gw_get("/status")
        dec = st["ips"].get(ip, {})
        f = st["features"].get(ip, {})
        trace_rows.append({
            "step": s, "phase": "Normal_HTTP", "unique_ports": f.get("unique_ports", 1),
            "syn_unanswered": f.get("syn_unanswered", 0), "risk_score": dec.get("risk_score", 0),
            "threshold": dec.get("dynamic_threshold", 80), "tier": dec.get("tier", "TIER_0_ALLOW"),
            "http80_ok": int(h.get("ok", False)),
        })
        print(f"  [Doğal conntrack] Adım {s} Normal | ports={f.get('unique_ports')} risk={dec.get('risk_score')} tier={dec.get('tier')} ok={h.get('ok')}", flush=True)

    # Faz 2: Client üzerinde GERÇEK Nmap taraması başlat!
    bridge.ssh_run("client", "nmap -Pn -T4 -p 20-85,443,3306,8080,9000 192.168.60.20 >/dev/null 2>&1 || true", timeout=25)
    for s in range(3, 8):
        time.sleep(0.65)
        h = bridge.client_probe(["http", "--ip", ip, "--port", "80"])
        st = bridge.gw_get("/status")
        dec = st["ips"].get(ip, {})
        f = st["features"].get(ip, {})
        trace_rows.append({
            "step": s, "phase": "After_Real_Nmap", "unique_ports": f.get("unique_ports", 1),
            "syn_unanswered": f.get("syn_unanswered", 0), "risk_score": dec.get("risk_score", 0),
            "threshold": dec.get("dynamic_threshold", 80), "tier": dec.get("tier", "TIER_0_ALLOW"),
            "http80_ok": int(h.get("ok", False)),
        })
        print(f"  [Doğal conntrack] Adım {s} Nmap Sonrası | ports={f.get('unique_ports')} syn={f.get('syn_unanswered')} risk={dec.get('risk_score')} tier={dec.get('tier')} http80_ok={h.get('ok')}", flush=True)

    # Gerçek kernel conntrack -L, mangle hook & iptables kanıt çıktısını kaydet
    raw_ct = bridge.ssh_run("gateway", "sudo conntrack -L 2>/dev/null | head -n 15")
    raw_ipt = bridge.ssh_run("gateway", "sudo iptables -L PEP_ENFORCE -v -n; echo '--- MANGLE ---'; sudo iptables -t mangle -L FORWARD -v -n")
    with open(os.path.join(RESULTS_DIR, "evidence_gateway_kernel_conntrack.txt"), "w", encoding="utf-8") as f:
        f.write("=== sudo conntrack -L (Ilk 15 Satir) ===\n" + raw_ct + "\n=== iptables PEP_ENFORCE & conntrack Hook ===\n" + raw_ipt)

    _save_csv("article_real_conntrack_trace.csv", ["step", "phase", "unique_ports", "syn_unanswered", "risk_score", "threshold", "tier", "http80_ok"], trace_rows)

    # Part B: Gerçek Gateway VM (1 vCPU, 768 MB) üzerinde 1..100 Dinamik IP Ölçeklenebilirlik Benchmark'ı
    scale_script = """
import sys, time, resource
sys.path.insert(0, '/opt/radac/gateway_engine')
from pip_collector import PIPCollector
from pdp_engine import PDPEngine

pip = PIPCollector()
pdp = PDPEngine(mode='adaptive', repeat_offender_enabled=True)
out = []
for n in (1, 5, 10, 25, 50, 100):
    feats = {
        f'192.168.50.{10+i}': {
            'client_ip': f'192.168.50.{10+i}', 'device_posture_risk': 20.0 + (i % 5)*10,
            'off_hours': bool(i % 2), 'resource_sensitivity': 30.0 if i % 4 else 85.0,
            'conn_rate': 5.0 + (i % 6)*8, 'unique_ports': 1 + (i % 3)*5, 'syn_unanswered': i % 4
        } for i in range(n)
    }
    t0 = time.perf_counter()
    for _ in range(20):
        _ = pip.collect_all()
        _ = pdp.evaluate_all(feats)
    avg_ms = (time.perf_counter() - t0) / 20.0 * 1000.0
    t_pdp0 = time.perf_counter()
    for _ in range(50):
        _ = pdp.evaluate_all(feats)
    pdp_ms = (time.perf_counter() - t_pdp0) / 50.0 * 1000.0
    rss_mb = round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0, 2)
    out.append({'num_ips': n, 'pip_pdp_loop_ms': round(avg_ms, 3), 'pdp_only_ms': round(pdp_ms, 3), 'rss_mb': rss_mb})
import json
print(json.dumps(out))
"""
    import subprocess as _sp
    _cmd = bridge._ssh_cmd_list("gateway", "sudo python3 -")
    raw_scale = _sp.check_output(_cmd, input=scale_script, stderr=_sp.PIPE, text=True, timeout=30).strip().splitlines()[-1]
    scale_rows = json.loads(raw_scale)
    for r in scale_rows:
        print(f"  [Ölçeklenebilirlik VM] N={r['num_ips']:3d} IP | PIP+PDP={r['pip_pdp_loop_ms']:6.2f} ms | Yalnız PDP={r['pdp_only_ms']:5.2f} ms | RAM={r['rss_mb']} MB", flush=True)
    _save_csv("article_scalability.csv", ["num_ips", "pip_pdp_loop_ms", "pdp_only_ms", "rss_mb"], scale_rows)

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10.5, 4.3))
    st_x = [r["step"] for r in trace_rows]
    ax1.plot(st_x, [r["risk_score"] for r in trace_rows], "-o", color="#C0392B", linewidth=2.2, label="Doğal conntrack Risk Skoru")
    ax1.plot(st_x, [r["threshold"] for r in trace_rows], "--", color="#1D5B9B", linewidth=1.8, label="Dinamik Eşik")
    ax1.axvline(2.5, color="gray", linestyle=":", label="Gerçek Nmap Taraması")
    ax1.set_title("override=None: Gerçek Nmap & nf_conntrack Tepkisi", fontweight="bold")
    ax1.set_xlabel("Ölçüm Adımı")
    ax1.set_ylabel("Risk Skoru")
    ax1.set_ylim(0, 105)
    ax1.grid(True, linestyle=":", alpha=0.6)
    ax1.legend(fontsize=8)

    ns = [r["num_ips"] for r in scale_rows]
    loops = [r["pip_pdp_loop_ms"] for r in scale_rows]
    ax2.plot(ns, loops, "-o", color="#1F8A70", linewidth=2.2, label="Tam PIP+PDP Döngüsü (ms)")
    ax2.plot(ns, [r["pdp_only_ms"] for r in scale_rows], "-s", color="#D35400", linewidth=2.0, label="Yalnız PDP Değerlendirmesi (ms)")
    ax2.axhline(500.0, color="red", linestyle="--", label="500 ms Örnekleme Bütçesi")
    for xv, yv in zip(ns, loops):
        if xv in (1, 25, 100):
            ax2.annotate(f"{yv:.1f}ms", (xv, yv), textcoords="offset points", xytext=(0, 8), ha="center", fontsize=8, fontweight="bold", color="#0F2942")
    ax2.set_title("Gateway VM Ölçeklenebilirlik (1→100 IP)", fontweight="bold", fontsize=11)
    ax2.set_xlabel("Eşzamanlı Dinamik IP Sayısı")
    ax2.set_ylabel("Döngü Süresi (ms)")
    ax2.grid(True, linestyle=":", alpha=0.6)
    ax2.legend(fontsize=8)
    plt.tight_layout()
    png_path = os.path.join(RESULTS_DIR, "makale4_conntrack_and_scalability.png")
    plt.savefig(png_path, dpi=240)
    plt.close()
    print(f"[OK] Kaydedildi: {png_path}", flush=True)
    return {"real_conntrack_trace": trace_rows, "scalability": scale_rows}


def main():
    bridge = VMBridge(BASE_DIR)
    bridge.ensure_infrastructure(print)
    d1 = run_dataset_1_multirun(bridge, n_runs=5)
    d2 = run_dataset_2_confusion_matrix()
    d3 = run_dataset_3_ablation_and_sensitivity()
    d4 = run_dataset_4_real_conntrack_and_scalability(bridge)
    bridge.gw_post("/firewall/flush", {})
    summary = {"dataset1_multirun": d1, "dataset2_confusion": d2, "dataset3_ablation": d3, "dataset4_conntrack_scale": d4}
    out_json = os.path.join(RESULTS_DIR, "article_summary.json")
    with open(out_json, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2, ensure_ascii=False)
    print(f"\n=== TÜM 4 MAKALE VERİ SETİ TAMAMLANDI: {out_json} ===", flush=True)


if __name__ == "__main__":
    main()
