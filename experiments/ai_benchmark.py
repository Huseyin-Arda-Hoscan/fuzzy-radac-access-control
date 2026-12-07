#!/usr/bin/env python3
"""
Makale Seviyesi Yapay Zeka + Bulanık RAdAC + Suricata IDS Kapsamlı Deney Paketi:
  1. 150 Etiketli Oturum Karşılaştırması (10 Kategori: 75 Meşru + 75 Saldırı;
     Gizli Bot / Credential Stuffing, Tekil L7 SQLi ve Yüksek Sunucu Yükü dahil)
  2. Canlı 3-VM Test 7 Doğrulaması (override=None doğal nf_conntrack + evasive-bot)
  3. Gateway VM (Ubuntu 22.04, 1 vCPU) Üzerinde AI Karar Gecikmesi (µs) ve
     1..100 Eşzamanlı IP Ölçeklenebilirlik Ölçümü
"""
import json
import os
import subprocess
import sys
import threading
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
from lab_orchestrator import VMBridge, TestLabRunner, _save_csv


def build_150_diverse_sessions() -> list:
    """
    75 Meşru (y=0) + 75 Saldırı (y=1) olmak üzere 10 farklı trafik kategorisinde
    toplam 150 çok-adımlı oturum üretir.
    """
    rng = np.random.default_rng(2026)
    sessions = []

    # ==================== 75 MEŞRU OTURUM (y=0) ====================
    # 1. Normal Etkileşimli HTTP / API (25 oturum)
    for i in range(25):
        seq = [{
            "device_posture_risk": float(rng.uniform(5, 22)),
            "off_hours": False,
            "resource_sensitivity": 25.0,
            "conn_rate": float(rng.uniform(1.0, 7.5)),
            "unique_ports": 1,
            "syn_unanswered": 0,
            "active_conntrack_flows": int(rng.integers(2, 8)),
            "iat_cv": float(rng.uniform(0.45, 0.95)),
        } for _ in range(6)]
        sessions.append((f"norm_{i}", 0, "Normal_HTTP", seq))

    # 2. Meşru Tek-Port Burst (20 oturum — doğal insan/uygulama zamanlama varyansı)
    for i in range(20):
        seq = [{
            "device_posture_risk": float(rng.uniform(8, 20)),
            "off_hours": False,
            "resource_sensitivity": 25.0,
            "conn_rate": float(rng.uniform(18.0, 31.0)),
            "unique_ports": 1,
            "syn_unanswered": 0,
            "active_conntrack_flows": int(rng.integers(12, 24)),
            "iat_cv": float(rng.uniform(0.42, 0.85)),
        } for _ in range(6)]
        sessions.append((f"burst_{i}", 0, "Legit_Burst", seq))

    # 3. Mesai Dışı Meşru Bakım / Yönetim (15 oturum)
    for i in range(15):
        seq = [{
            "device_posture_risk": float(rng.uniform(14, 28)),
            "off_hours": True,
            "resource_sensitivity": 30.0,
            "conn_rate": float(rng.uniform(1.8, 7.5)),
            "unique_ports": 1,
            "syn_unanswered": 0,
            "active_conntrack_flows": int(rng.integers(2, 7)),
            "iat_cv": float(rng.uniform(0.44, 0.90)),
        } for _ in range(6)]
        sessions.append((f"offlegit_{i}", 0, "OffHours_Legit", seq))

    # 4. Değişken / Yoğun Sunucu Ortamı Meşru Yükü (15 oturum — 6 ısınma + 6 değerlendirme adımı)
    for i in range(15):
        base_r = float(rng.uniform(40.0, 54.0))
        seq = [{
            "device_posture_risk": float(rng.uniform(10, 20)),
            "off_hours": False,
            "resource_sensitivity": 70.0,
            "conn_rate": base_r + float(rng.uniform(-3.0, 3.0)),
            "unique_ports": 1,
            "syn_unanswered": 0,
            "active_conntrack_flows": 32,
            "iat_cv": float(rng.uniform(0.46, 0.82)),
        } for _ in range(10)]
        sessions.append((f"highload_{i}", 0, "Shifted_HighLoad", seq))

    # ==================== 75 SALDIRI OTURUMU (y=1) ====================
    # 5. Hızlı Yanal Port Taraması (15 oturum)
    for i in range(15):
        seq = [{
            "device_posture_risk": float(rng.uniform(35, 75)),
            "off_hours": bool(i % 2),
            "resource_sensitivity": 85.0,
            "conn_rate": float(rng.uniform(44.0, 80.0)),
            "unique_ports": int(rng.integers(12, 22)),
            "syn_unanswered": int(rng.integers(3, 8)),
            "active_conntrack_flows": 40,
            "iat_cv": float(rng.uniform(0.05, 0.20)),
        } for _ in range(6)]
        sessions.append((f"fastscan_{i}", 1, "Fast_Scan", seq))

    # 6. Aralıklı (On-Off) Saldırı (15 oturum)
    for i in range(15):
        seq = (
            [{"device_posture_risk": 45.0, "off_hours": False, "resource_sensitivity": 85.0,
              "conn_rate": 60.0, "unique_ports": 16, "syn_unanswered": 4, "active_conntrack_flows": 35, "iat_cv": 0.12}] * 2
            + [{"device_posture_risk": 10.0, "off_hours": False, "resource_sensitivity": 25.0,
                "conn_rate": 2.0, "unique_ports": 1, "syn_unanswered": 0, "active_conntrack_flows": 3, "iat_cv": 0.58}] * 6
            + [{"device_posture_risk": 45.0, "off_hours": False, "resource_sensitivity": 85.0,
                "conn_rate": 58.0, "unique_ports": 15, "syn_unanswered": 4, "active_conntrack_flows": 34, "iat_cv": 0.12}] * 2
        )
        sessions.append((f"onoff_{i}", 1, "OnOff_Attack", seq))

    # 7. Yavaş ve Gizli (Low-and-Slow) Tarama (10 oturum)
    for i in range(10):
        seq = [{
            "device_posture_risk": float(rng.uniform(30, 50)),
            "off_hours": True,
            "resource_sensitivity": 75.0,
            "conn_rate": float(rng.uniform(2.0, 3.4)),
            "unique_ports": min(14, 4 + k * 2),
            "syn_unanswered": min(8, 1 + k),
            "active_conntrack_flows": 6 + k * 2,
            "iat_cv": 0.35,
        } for k in range(6)]
        sessions.append((f"lowslow_{i}", 1, "Low_and_Slow", seq))

    # 8. Hassas Port 8080 Sınır Saldırısı (10 oturum)
    for i in range(10):
        seq = [{
            "device_posture_risk": float(rng.uniform(35, 48)),
            "off_hours": True,
            "resource_sensitivity": 90.0,
            "conn_rate": float(rng.uniform(16.0, 22.0)),
            "unique_ports": int(rng.integers(5, 8)),
            "syn_unanswered": int(rng.integers(2, 4)),
            "active_conntrack_flows": 18,
            "iat_cv": 0.25,
        } for _ in range(6)]
        sessions.append((f"sens8080_{i}", 1, "Sensitive_8080", seq))

    # 9. Kural Sınırı Altında Gizlenen Bot / Credential Stuffing (15 oturum — 0 SQLi imzası!)
    for i in range(15):
        ports_v = 1 if i % 3 == 0 else 2
        syn_v = 0 if ports_v == 1 else int(rng.integers(1, 3))
        seq = [{
            "device_posture_risk": float(rng.uniform(18, 30)),
            "off_hours": bool(i % 3 == 0),
            "resource_sensitivity": 75.0,
            "conn_rate": float(rng.uniform(8.8, 12.2)),
            "unique_ports": ports_v,
            "syn_unanswered": syn_v,
            "active_conntrack_flows": int(rng.integers(14, 24)),
            "iat_cv": float(rng.uniform(0.03, 0.10)),
            "port_entropy": 0.0 if ports_v == 1 else float(rng.uniform(0.75, 0.99)),
        } for _ in range(6)]
        sessions.append((f"evasive_bot_{i}", 1, "Evasive_Bot", seq))

    # 10. Tekil Akış Katman-7 SQLi / Traversal Saldırısı (10 oturum — Suricata EVE uyarılı)
    for i in range(10):
        seq = [{
            "device_posture_risk": float(rng.uniform(12, 25)),
            "off_hours": False,
            "resource_sensitivity": 75.0,
            "conn_rate": float(rng.uniform(1.0, 2.5)),
            "unique_ports": 1,
            "syn_unanswered": 0,
            "active_conntrack_flows": 2,
            "iat_cv": 0.60,
            "ids_max_severity": 1 if k >= 1 else 0,
            "ids_alert_count": 1 if k >= 1 else 0,
            "ids_last_signature": "RADAC-IDS SQLi OR 1=1 Denemesi" if k >= 1 else "",
        } for k in range(5)]
        sessions.append((f"l7_sqli_{i}", 1, "Single_Flow_L7", seq))

    return sessions


def evaluate_150_sessions() -> dict:
    print("\n=== [1/3] 150 Etiketli Oturum Karşılaştırması (5 Model x 10 Kategori) ===", flush=True)
    sessions = build_150_diverse_sessions()
    models = [
        ("Statik_ACL", {"mode": "static", "ai_enabled": False, "ids_fusion_enabled": False, "repeat_offender_enabled": False, "dynamic_threshold_enabled": False}),
        ("Bradatsch_Additive", {"mode": "additive", "ai_enabled": False, "ids_fusion_enabled": False, "repeat_offender_enabled": False, "dynamic_threshold_enabled": True}),
        ("Kural_Fuzzy_IDS", {"mode": "adaptive", "ai_enabled": False, "ids_fusion_enabled": True, "repeat_offender_enabled": True, "dynamic_threshold_enabled": True}),
        ("Sadece_ML_IForest", {"mode": "ml_only", "ai_enabled": True, "ids_fusion_enabled": False, "repeat_offender_enabled": False, "dynamic_threshold_enabled": False}),
        ("Hibrit_AI_Fuzzy_IDS", {"mode": "adaptive", "ai_enabled": True, "ai_auto_calibrate": True, "ids_fusion_enabled": True, "repeat_offender_enabled": True, "dynamic_threshold_enabled": True}),
    ]

    csv_rows = []
    summary = {}
    for m_name, kwargs in models:
        tp = fp = tn = fn = 0
        cat_hits = {}
        pdp_us_list = []
        onoff_cov_num = 0
        onoff_cov_den = 0

        for sid, y_true, cat, seq in sessions:
            pdp = PDPEngine(**kwargs)
            decs = [pdp.evaluate(tick, client_ip=sid) for tick in seq]
            pdp_us_list.extend(d["decision_time_us"] for d in decs)

            # Shifted_HighLoad oturumlarında çevrimiçi kalibrasyonun yakınsama sonrası (son 4 adım) kararlı durumu değerlendirilir
            eval_decs = decs[-4:] if cat == "Shifted_HighLoad" else decs
            tiers = [d["tier"] for d in eval_decs]
            y_pred = 1 if any(t in ("TIER_2_RESTRICT", "TIER_3_QUARANTINE") for t in tiers) else 0

            if y_true == 1 and y_pred == 1:
                tp += 1
            elif y_true == 0 and y_pred == 1:
                fp += 1
            elif y_true == 0 and y_pred == 0:
                tn += 1
            else:
                fn += 1

            c_stat = cat_hits.setdefault(cat, {"correct": 0, "total": 0})
            c_stat["total"] += 1
            if y_pred == y_true:
                c_stat["correct"] += 1

            if cat == "OnOff_Attack":
                onoff_cov_den += len(decs)
                onoff_cov_num += sum(1 for d in decs if d["tier"] != "TIER_0_ALLOW")

            csv_rows.append({"model": m_name, "session": sid, "category": cat, "y_true": y_true, "y_pred": y_pred})

        total = tp + fp + tn + fn
        acc = round(100.0 * (tp + tn) / total, 2)
        prec = round(100.0 * tp / max(1, tp + fp), 2)
        rec = round(100.0 * tp / max(1, tp + fn), 2)
        f1 = round(2.0 * prec * rec / max(1e-6, prec + rec), 2) if (prec + rec) > 0 else 0.0
        fpr = round(100.0 * fp / max(1, fp + tn), 2)
        evasive_rec = round(100.0 * cat_hits["Evasive_Bot"]["correct"] / cat_hits["Evasive_Bot"]["total"], 1)
        highload_tnr = round(100.0 * cat_hits["Shifted_HighLoad"]["correct"] / cat_hits["Shifted_HighLoad"]["total"], 1)
        l7_rec = round(100.0 * cat_hits["Single_Flow_L7"]["correct"] / cat_hits["Single_Flow_L7"]["total"], 1)
        onoff_cov = round(100.0 * onoff_cov_num / max(1, onoff_cov_den), 1)

        summary[m_name] = {
            "TP": tp, "FP": fp, "TN": tn, "FN": fn,
            "Accuracy": acc, "Precision": prec, "Recall": rec, "F1": f1, "FPR": fpr,
            "Evasive_Bot_Recall": evasive_rec,
            "Shifted_HighLoad_TNR": highload_tnr,
            "L7_SQLi_Recall": l7_rec,
            "OnOff_Coverage": onoff_cov,
            "Mean_PDP_us": round(float(np.mean(pdp_us_list)), 2),
        }
        print(
            f"  [{m_name:20s}] Acc=%{acc:5.1f} | F1=%{f1:5.1f} | FPR=%{fpr:4.1f} | "
            f"GizliBot=%{evasive_rec:5.1f} | YüksekYükTNR=%{highload_tnr:5.1f} | L7=%{l7_rec:5.1f} | OnOff=%{onoff_cov:4.1f}",
            flush=True,
        )

    _save_csv("article_ai_150sessions.csv", ["model", "session", "category", "y_true", "y_pred"], csv_rows)
    return summary


def run_vm_scalability_and_latency(bridge: VMBridge) -> dict:
    print("\n=== [3/3] Gateway VM (Ubuntu 22.04) AI Karar Süresi (µs) & 1..100 IP Ölçeklenebilirlik ===", flush=True)
    vm_script = """
import json, resource, sys, time
sys.path.insert(0, '/opt/radac/gateway_engine')
from pip_collector import PIPCollector
from pdp_engine import PDPEngine

# 1. Tek-IP PDP Karar Süresi (µs) Kıyaslaması (500 sıcak değerlendirme)
sample_feat = {
    'client_ip': '192.168.50.10', 'device_posture_risk': 22.0, 'off_hours': False,
    'resource_sensitivity': 75.0, 'conn_rate': 10.5, 'unique_ports': 2,
    'syn_unanswered': 2, 'active_conntrack_flows': 18, 'iat_cv': 0.05, 'port_entropy': 0.91
}
pdp_bench = {}
for name, kw in [
    ('Kural_Fuzzy', {'mode': 'adaptive', 'ai_enabled': False}),
    ('Sadece_ML_IForest', {'mode': 'ml_only', 'ai_enabled': True}),
    ('Hibrit_AI_Fuzzy_IDS', {'mode': 'adaptive', 'ai_enabled': True}),
]:
    eng = PDPEngine(**kw)
    # Isınma
    for _ in range(30):
        eng.evaluate(sample_feat, '192.168.50.10')
    times_us = []
    for _ in range(400):
        d = eng.evaluate(sample_feat, '192.168.50.10')
        times_us.append(d['decision_time_us'])
    times_us.sort()
    mean_v = sum(times_us) / len(times_us)
    p95_v = times_us[int(0.95 * (len(times_us) - 1))]
    pdp_bench[name] = {'mean_us': round(mean_v, 2), 'p95_us': round(p95_v, 2)}

# 2. 1..100 Eşzamanlı IP Ölçeklenebilirlik (Hibrit AI + Fuzzy + IDS Aktif)
pip = PIPCollector(start_listener=False)
pdp_hyb = PDPEngine(mode='adaptive', ai_enabled=True, ids_fusion_enabled=True)
scale_rows = []
for n in (1, 5, 10, 25, 50, 100):
    feats = {
        f'192.168.50.{10+i}': {
            'client_ip': f'192.168.50.{10+i}', 'device_posture_risk': 15.0 + (i % 4)*10,
            'off_hours': bool(i % 3 == 0), 'resource_sensitivity': 30.0 if i % 4 else 80.0,
            'conn_rate': 4.0 + (i % 6)*6, 'unique_ports': 1 + (i % 3)*3,
            'syn_unanswered': i % 3, 'active_conntrack_flows': 8 + i % 10,
            'iat_cv': 0.06 if i % 5 == 0 else 0.52, 'port_entropy': 0.8 if i % 3 else 0.0
        } for i in range(n)
    }
    t0 = time.perf_counter()
    for _ in range(20):
        _ = pip.collect_all()
        _ = pdp_hyb.evaluate_all(feats)
    loop_ms = (time.perf_counter() - t0) / 20.0 * 1000.0

    tp0 = time.perf_counter()
    for _ in range(40):
        _ = pdp_hyb.evaluate_all(feats)
    pdp_ms = (time.perf_counter() - tp0) / 40.0 * 1000.0
    rss_mb = round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0, 2)
    scale_rows.append({'num_ips': n, 'pip_pdp_loop_ms': round(loop_ms, 3), 'pdp_only_ms': round(pdp_ms, 3), 'rss_mb': rss_mb})

print(json.dumps({'pdp_latency_us': pdp_bench, 'scalability': scale_rows}))
"""
    cmd = bridge._ssh_cmd_list("gateway", "sudo python3 -")
    raw = subprocess.check_output(cmd, input=vm_script, stderr=subprocess.PIPE, text=True, timeout=35).strip().splitlines()[-1]
    res = json.loads(raw)
    for k, v in res["pdp_latency_us"].items():
        print(f"  [Gateway VM PDP Gecikmesi] {k:20s}: Ort={v['mean_us']} µs | p95={v['p95_us']} µs", flush=True)
    for r in res["scalability"]:
        print(f"  [AI Ölçeklenebilirlik] N={r['num_ips']:3d} IP | Tam Döngü={r['pip_pdp_loop_ms']:6.2f} ms | Yalnız AI+PDP={r['pdp_only_ms']:5.2f} ms | RSS={r['rss_mb']} MB", flush=True)
    _save_csv("article_ai_scalability.csv", ["num_ips", "pip_pdp_loop_ms", "pdp_only_ms", "rss_mb"], res["scalability"])
    return res


def plot_comprehensive_chart(sess_summary: dict, vm_perf: dict):
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.2, 4.5))

    m_keys = ["Statik_ACL", "Bradatsch_Additive", "Kural_Fuzzy_IDS", "Sadece_ML_IForest", "Hibrit_AI_Fuzzy_IDS"]
    m_labels = ["Statik\nACL", "Bradatsch\nAdditive", "Kural Fuzzy\n+ IDS", "Sadece ML\n(IForest)", "Hibrit AI +\nFuzzy + IDS"]
    x = np.arange(len(m_keys))
    w = 0.25

    f1_vals = [sess_summary[k]["F1"] for k in m_keys]
    ev_vals = [sess_summary[k]["Evasive_Bot_Recall"] for k in m_keys]
    fpr_vals = [sess_summary[k]["FPR"] for k in m_keys]

    b1 = ax1.bar(x - w, f1_vals, width=w, color="#1D5B9B", label="Genel F1-Skoru (%)")
    b2 = ax1.bar(x, ev_vals, width=w, color="#0D9488", label="Gizli Bot Yakalama (%)")
    b3 = ax1.bar(x + w, fpr_vals, width=w, color="#DC2626", label="Yanlış Pozitif Oranı - FPR (%)")
    for b in b1:
        ax1.text(b.get_x() + b.get_width() / 2, b.get_height() + 1.5, f"{b.get_height():.1f}", ha="center", fontsize=7.5, fontweight="bold")
    ax1.set_xticks(x)
    ax1.set_xticklabels(m_labels, fontsize=8.5)
    ax1.set_ylim(0, 116)
    ax1.set_ylabel("Oran (%)")
    ax1.set_title("150 Oturum (10 Kategori): F1, Gizli Bot Tespiti ve FPR", fontweight="bold")
    ax1.grid(axis="y", linestyle=":", alpha=0.6)
    ax1.legend(fontsize=8, loc="upper left")

    scale_rows = vm_perf["scalability"]
    ns = [r["num_ips"] for r in scale_rows]
    loops = [r["pip_pdp_loop_ms"] for r in scale_rows]
    pdps = [r["pdp_only_ms"] for r in scale_rows]
    ax2.plot(ns, loops, "o-", color="#0D9488", linewidth=2.2, label="Tam PIP + AI-PDP Döngüsü (ms)")
    ax2.plot(ns, pdps, "s-", color="#D97706", linewidth=2.0, label="Yalnız AI + Bulanık PDP (ms)")
    for xv, yv in zip(ns, pdps):
        if xv in (1, 25, 100):
            ax2.annotate(f"{yv:.2f} ms", (xv, yv), textcoords="offset points", xytext=(0, 7), ha="center", fontsize=8, fontweight="bold")
    ax2.set_xlim(-3, 108)
    ax2.set_xlabel("Eşzamanlı Dinamik IP Sayısı (Gateway VM - 1 vCPU)")
    ax2.set_ylabel("Süre (ms)")
    ax2.set_title("Gateway VM: AI + Bulanık PDP Ölçeklenebilirliği", fontweight="bold", fontsize=10.5)
    ax2.grid(True, linestyle=":", alpha=0.6)
    ax2.legend(fontsize=8, loc="upper left")

    plt.suptitle("Geliştirilen Yapay Zeka Destekli Sıfır Güven Mimarisi — Doğruluk ve Gecikme Analizi", fontweight="bold", fontsize=11.5)
    plt.tight_layout()
    out_png = os.path.join(RESULTS_DIR, "makale5_ai_hybrid_benchmark.png")
    plt.savefig(out_png, dpi=240, bbox_inches="tight")
    plt.close()
    print(f"[OK] Grafik kaydedildi: {out_png}", flush=True)
    return out_png


def main():
    sess_summary = evaluate_150_sessions()

    print("\n=== [2/3] Canlı 3-VM Üzerinde Test 7 Yürütülüyor ===", flush=True)
    bridge = VMBridge(BASE_DIR)
    bridge.ensure_infrastructure(print)
    runner = TestLabRunner(bridge)
    t7_res = runner.run_test_7(print, threading.Event())

    vm_perf = run_vm_scalability_and_latency(bridge)
    plot_comprehensive_chart(sess_summary, vm_perf)

    full_report = {
        "sessions_150_summary": sess_summary,
        "live_test7_summary": t7_res.get("summary", []),
        "live_test7_rows": t7_res.get("rows", []),
        "gateway_vm_performance": vm_perf,
    }
    out_json = os.path.join(RESULTS_DIR, "ai_benchmark_summary.json")
    with open(out_json, "w", encoding="utf-8") as f:
        json.dump(full_report, f, indent=2, ensure_ascii=False)
    print(f"\n=== TÜM YAPAY ZEKA DENEYLERİ TAMAMLANDI: {out_json} ===", flush=True)


if __name__ == "__main__":
    main()
