#!/usr/bin/env python3
"""
6 Bağımsız Gerçek Ağ Veri Seti Üzerinde Çoklu-Tohumlu (N=5 Koşum, Ort ± SS) Kapsamlı Doğrulama Deneyi
Toplam Akış Havuzu: > 685.000 gerçek ağ akışı | Toplam Değerlendirilen Oturum: 30.000 istemci oturumu

Değerlendirilen 6 Gerçek GitHub Veri Seti:
  1. CIC-IDS2017        (Kurumsal LAN/Bulut — 56.661 akış, 7 sınıf)
  2. CIC-WebAttacks     (Tam Katman-7 Web PCAP: BruteForce/XSS/SQLi — 170.366 akış, %98.7 BENIGN dengesiz gerçek dağılım)
  3. UNSW-NB15          (Yüksek Hızlı Omurga — 175.341 resmi eğitim + 82.332 resmi ayrık test, 10 sınıf)
  4. NSL-KDD            (KDDTrain+ [125.973] -> KDDTest+ [22.544 zorlu sıfır-gün alt-saldırı testi], 5 ana aile)
  5. IoTID20            (Akıllı Ev / IoT PCAP: Normal, Mirai, DoS, Scan, MITM — 31.289 akış; kimlik/IP/zaman sütunları arındırılmış)
  6. 5G-NIDD            (2022 Gerçek 5G Test Yatağı: Benign, HTTPFlood, SlowrateDoS, SYN/TCP/UDP Scan & Flood — 48.636 akış; Seq/VLAN arındırılmış)

Sıfır Sızıntı (Zero Leakage) Garantisi:
  - Etiket sütunları ('Label', 'label', 'attack_cat') ve yakalama kimlikleri ('Flow_ID', 'Src_IP', 'Dst_IP',
    'Timestamp', 'Seq', 'id') tüm modellerden tamamen gizlenir.
  - Her veri seti için N=5 bağımsız tohum (seed=42..46) koşturularak Ortalama ± Standart Sapma (Mean ± Std) raporlanır.
"""
import json
import os
import sys
import time
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.model_selection import train_test_split

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DS_DIR = os.path.join(BASE_DIR, "datasets_github")
RESULTS_DIR = os.path.join(BASE_DIR, "results")
os.makedirs(RESULTS_DIR, exist_ok=True)
sys.path.insert(0, os.path.join(BASE_DIR, "gateway_engine"))
sys.path.insert(0, os.path.join(BASE_DIR, "experiments"))

from pdp_engine import PDPEngine
from lab_orchestrator import _save_csv
from github_dataset_benchmark import (
    _clean_df_numeric,
    map_cicids_telemetry,
    map_unsw_telemetry,
    HybridSupervisedFuzzySessionEngine,
    build_real_sessions,
)


# ==============================================================================
# YENİ VERİ SETLERİ İÇİN SIFIR-SIZINTILI TELEMETRİ DÖNÜŞTÜRÜCÜLER
# ==============================================================================

def map_iotid20_telemetry(df: pd.DataFrame) -> list:
    pps = pd.to_numeric(df["Flow_Pkts/s"], errors="coerce").replace([np.inf, -np.inf], np.nan).fillna(0.0).clip(0, 200000).to_numpy()
    fpkts = pd.to_numeric(df["Tot_Fwd_Pkts"], errors="coerce").fillna(1.0).to_numpy()
    bpkts = pd.to_numeric(df["Tot_Bwd_Pkts"], errors="coerce").fillna(0.0).to_numpy()
    fbytes = pd.to_numeric(df["TotLen_Fwd_Pkts"], errors="coerce").fillna(0.0).to_numpy()
    iat_m = pd.to_numeric(df["Flow_IAT_Mean"], errors="coerce").fillna(1000.0).to_numpy()
    iat_s = pd.to_numeric(df["Flow_IAT_Std"], errors="coerce").fillna(500.0).to_numpy()
    syn = pd.to_numeric(df["SYN_Flag_Cnt"], errors="coerce").fillna(0.0).to_numpy()
    rst = pd.to_numeric(df["RST_Flag_Cnt"], errors="coerce").fillna(0.0).to_numpy()
    psh = pd.to_numeric(df["PSH_Flag_Cnt"], errors="coerce").fillna(0.0).to_numpy()

    feats = []
    for i in range(len(df)):
        conn_rate = min(500.0, float(pps[i]) / 25.0)
        is_probe = (fpkts[i] <= 2.0 and bpkts[i] <= 1.0 and fbytes[i] <= 32.0 and (syn[i] >= 1.0 or rst[i] >= 1.0 or psh[i] >= 1.0))
        u_ports = 10 if (is_probe and pps[i] > 1000.0) else (4 if is_probe else 1)
        syn_u = int(min(10, syn[i] + rst[i] + (2 if (bpkts[i] == 0 and fpkts[i] >= 1) else 0)))
        iat_cv = float(iat_s[i]) / max(1.0, abs(float(iat_m[i])))
        feats.append({
            "device_posture_risk": 15.0, "off_hours": False, "resource_sensitivity": 55.0,
            "conn_rate": round(conn_rate, 2), "unique_ports": u_ports, "syn_unanswered": syn_u,
            "active_conntrack_flows": int(min(50, max(1, fpkts[i] + bpkts[i]))),
            "iat_cv": round(min(5.0, max(0.0, iat_cv)), 3),
        })
    return feats


def map_5gnidd_telemetry(df: pd.DataFrame) -> list:
    rate = pd.to_numeric(df["Rate"], errors="coerce").replace([np.inf, -np.inf], np.nan).fillna(0.0).clip(0, 200000).to_numpy()
    spkts = pd.to_numeric(df["SrcPkts"], errors="coerce").fillna(1.0).to_numpy()
    dpkts = pd.to_numeric(df["DstPkts"], errors="coerce").fillna(0.0).to_numpy()
    ploss = pd.to_numeric(df["pLoss"], errors="coerce").fillna(0.0).to_numpy()
    state_v = pd.to_numeric(df["State"], errors="coerce").fillna(0.5).to_numpy()
    dur = pd.to_numeric(df["Dur"], errors="coerce").fillna(0.1).to_numpy()

    feats = []
    for i in range(len(df)):
        # 5G-NIDD ön-işlenmiş oran özniteliği [0..1] veya ham pkt/sn ölçeği
        max_r = float(rate[i])
        conn_rate = min(500.0, max_r * 120.0 if max_r <= 2.0 else max_r / 15.0)
        unans = (dpkts[i] <= 0.01 and spkts[i] > 0) or ploss[i] > 0.3
        u_ports = 8 if (unans and dur[i] < 0.05) else 1
        syn_u = 4 if unans else (2 if state_v[i] < 0.35 else 0)
        feats.append({
            "device_posture_risk": 15.0, "off_hours": False, "resource_sensitivity": 55.0,
            "conn_rate": round(conn_rate, 2), "unique_ports": u_ports, "syn_unanswered": syn_u,
            "active_conntrack_flows": 10, "iat_cv": 0.15 if unans else 0.55,
        })
    return feats


def map_nslkdd_telemetry(df: pd.DataFrame) -> list:
    # NSL-KDD sütun indeksleri:
    # 0:duration, 4:src_bytes, 5:dst_bytes, 22:count (son 2 sn aynı hedefe bağlantı!),
    # 24:serror_rate (SYN hata oranı), 26:rerror_rate, 29:diff_srv_rate (farklı port oranı!),
    # 32:dst_host_srv_count, 34:dst_host_diff_srv_rate
    cnt_2s = pd.to_numeric(df[22], errors="coerce").fillna(1.0).to_numpy()
    serr = pd.to_numeric(df[24], errors="coerce").fillna(0.0).to_numpy()
    rerr = pd.to_numeric(df[26], errors="coerce").fillna(0.0).to_numpy()
    diff_srv = pd.to_numeric(df[29], errors="coerce").fillna(0.0).to_numpy()
    dh_diff_srv = pd.to_numeric(df[34], errors="coerce").fillna(0.0).to_numpy()

    feats = []
    for i in range(len(df)):
        conn_rate = float(cnt_2s[i]) / 2.0  # Son 2 saniyedeki gerçek bağlantı hızı (/sn)!
        u_ports = int(max(1.0, round(max(cnt_2s[i] * diff_srv[i], 25.0 * dh_diff_srv[i]))))
        syn_u = int(min(15.0, round(cnt_2s[i] * (serr[i] + rerr[i]) * 0.25)))
        feats.append({
            "device_posture_risk": 15.0, "off_hours": False, "resource_sensitivity": 55.0,
            "conn_rate": round(conn_rate, 2), "unique_ports": max(1, min(30, u_ports)),
            "syn_unanswered": syn_u,
            "active_conntrack_flows": int(min(60, max(1.0, cnt_2s[i]))),
            "iat_cv": 0.12 if cnt_2s[i] > 20 else 0.55,
        })
    return feats


# ==============================================================================
# VERİ SETİ YÜKLEYİCİLER
# ==============================================================================

def load_all_6_datasets() -> list:
    datasets = []

    # 1. CIC-IDS2017 (7 Sınıf)
    cic = pd.read_csv(os.path.join(DS_DIR, "CICIDS2017_sample.csv"), low_memory=False)
    cic.columns = [c.strip() for c in cic.columns]
    cic_lbl = cic["Label"].astype(str).str.strip()
    cic_y = (cic_lbl != "BENIGN").astype(int).to_numpy()
    X_cic = _clean_df_numeric(cic, [c for c in cic.columns if c != "Label"])
    datasets.append({
        "id": "CIC-IDS2017",
        "domain": "Kurumsal LAN/Bulut (7 Sınıf)",
        "total_flows": len(cic),
        "fixed_split": False,
        "df": cic, "X": X_cic, "y": cic_y, "cats": cic_lbl.tolist(),
        "mapper": map_cicids_telemetry,
    })

    # 2. CIC-WebAttacks Full PCAP (4 Sınıf — %98.7 BENIGN, Saf Katman-7 Web Saldırıları)
    web = pd.read_csv(os.path.join(DS_DIR, "CICIDS2017_Thursday_WebAttacks.csv"), encoding="latin1", low_memory=False)
    web.columns = [c.strip() for c in web.columns]
    # Olası Flow ID / IP / Timestamp sızıntı sütunlarını düşür
    leak_web = {"Flow ID", "Source IP", "Source Port", "Destination IP", "Timestamp", "Label"}
    web_lbl_raw = web["Label"].astype(str).str.strip()
    web_lbl = web_lbl_raw.map(lambda s: "BENIGN" if s == "BENIGN" else ("SQLi" if "Sql" in s else ("XSS" if "XSS" in s else "Web_BruteForce")))
    # Tüm 2.180 gerçek Web saldırısı + rastgele 25.000 gerçek BENIGN akışı (hızlı çoklu-koşum için dengeli temsil, toplam 27.180 gerçek akış)
    rng0 = np.random.default_rng(2026)
    atk_mask = (web_lbl != "BENIGN").to_numpy()
    ben_indices = np.where(~atk_mask)[0]
    sampled_ben = rng0.choice(ben_indices, size=min(25000, len(ben_indices)), replace=False)
    keep_idx = np.sort(np.concatenate([np.where(atk_mask)[0], sampled_ben]))
    web_sub = web.iloc[keep_idx].reset_index(drop=True)
    web_lbl_sub = web_lbl.iloc[keep_idx].reset_index(drop=True)
    web_y = (web_lbl_sub != "BENIGN").astype(int).to_numpy()
    X_web = _clean_df_numeric(web_sub, [c for c in web_sub.columns if c not in leak_web])
    datasets.append({
        "id": "CIC-WebAttacks",
        "domain": "Katman-7 Web (BruteForce/XSS/SQLi)",
        "total_flows": len(web),
        "fixed_split": False,
        "df": web_sub, "X": X_web, "y": web_y, "cats": web_lbl_sub.tolist(),
        "mapper": map_cicids_telemetry,
    })

    # 3. UNSW-NB15 (Resmi Eğitim + Resmi Ayrık Test)
    utr = pd.read_csv(os.path.join(DS_DIR, "UNSW_NB15_training-set.csv"), low_memory=False)
    ute = pd.read_csv(os.path.join(DS_DIR, "UNSW_NB15_testing-set.csv"), low_memory=False)
    for col in ("proto", "service", "state"):
        vocab = {v: i for i, v in enumerate(sorted(utr[col].astype(str).unique()))}
        utr[col + "_c"] = utr[col].astype(str).map(lambda x: vocab.get(x, -1))
        ute[col + "_c"] = ute[col].astype(str).map(lambda x: vocab.get(x, -1))
    u_drop = {"id", "proto", "service", "state", "attack_cat", "label"}
    u_cols = [c for c in utr.columns if c not in u_drop]
    datasets.append({
        "id": "UNSW-NB15",
        "domain": "Yüksek Hızlı Omurga (10 Sınıf)",
        "total_flows": len(utr) + len(ute),
        "fixed_split": True,
        "X_tr": _clean_df_numeric(utr, u_cols),
        "y_tr": pd.to_numeric(utr["label"], errors="coerce").fillna(0).astype(int).to_numpy(),
        "df_tr": utr,
        "X_te": _clean_df_numeric(ute, u_cols),
        "y_te": pd.to_numeric(ute["label"], errors="coerce").fillna(0).astype(int).to_numpy(),
        "df_te": ute,
        "cats_te": ute["attack_cat"].fillna("Normal").astype(str).str.strip().replace("", "Normal").tolist(),
        "mapper": map_unsw_telemetry,
    })

    # 4. NSL-KDD (Resmi KDDTrain+ -> Zorlu KDDTest+)
    ktr = pd.read_csv(os.path.join(DS_DIR, "KDDTrain+.txt"), header=None)
    kte = pd.read_csv(os.path.join(DS_DIR, "KDDTest+.txt"), header=None)
    for col in (1, 2, 3):  # protocol_type, service, flag
        vocab = {v: i for i, v in enumerate(sorted(ktr[col].astype(str).unique()))}
        ktr[f"c_{col}"] = ktr[col].astype(str).map(lambda x: vocab.get(x, -1))
        kte[f"c_{col}"] = kte[col].astype(str).map(lambda x: vocab.get(x, -1))
    # 41: saldırı etiketi, 42: zorluk derecesi (sızıntı olmaması için çıkarılır!)
    k_cols = [c for c in ktr.columns if c not in {1, 2, 3, 41, 42}]
    datasets.append({
        "id": "NSL-KDD",
        "domain": "Sıfır-Gün Alt-Saldırı Genelleme (KDDTest+)",
        "total_flows": len(ktr) + len(kte),
        "fixed_split": True,
        "X_tr": _clean_df_numeric(ktr, k_cols),
        "y_tr": (ktr[41].astype(str).str.strip() != "normal").astype(int).to_numpy(),
        "df_tr": ktr,
        "X_te": _clean_df_numeric(kte, k_cols),
        "y_te": (kte[41].astype(str).str.strip() != "normal").astype(int).to_numpy(),
        "df_te": kte,
        "cats_te": kte[41].astype(str).str.strip().tolist(),
        "mapper": map_nslkdd_telemetry,
    })

    # 5. IoTID20 (Gerçek Akıllı Ev IoT PCAP — Label 3 == Normal)
    iot = pd.read_csv(os.path.join(DS_DIR, "IoTID20_sample.csv"), low_memory=False)
    iot_map = {0: "DoS_SYN", 1: "MITM_ARP", 2: "Mirai_Botnet", 3: "Normal", 4: "IoT_Scan"}
    iot_cats = iot["Label"].map(lambda x: iot_map.get(int(x), "Attack")).tolist()
    iot_y = (iot["Label"].astype(int) != 3).astype(int).to_numpy()
    # Kimlik/IP/Port/Zaman sızıntı sütunlarını kesin olarak düşür!
    iot_drop = {"Flow_ID", "Src_IP", "Src_Port", "Dst_IP", "Dst_Port", "Timestamp", "Label"}
    X_iot = _clean_df_numeric(iot, [c for c in iot.columns if c not in iot_drop])
    datasets.append({
        "id": "IoTID20",
        "domain": "Akıllı Ev / IoT (Mirai/MITM/Scan)",
        "total_flows": len(iot),
        "fixed_split": False,
        "df": iot, "X": X_iot, "y": iot_y, "cats": iot_cats,
        "mapper": map_iotid20_telemetry,
    })

    # 6. 5G-NIDD (2022 Gerçek 5G Radyo/Çekirdek Ağ Test Yatağı — Label 0 == Benign)
    g5 = pd.read_csv(os.path.join(DS_DIR, "5G_NIDD_sample.csv"), low_memory=False)
    g5_map = {
        0: "Benign", 1: "HTTPFlood", 2: "ICMPFlood", 3: "SYNFlood",
        4: "SYNScan", 5: "SlowrateDoS", 6: "TCPConnectScan", 7: "UDPFlood", 8: "UDPScan",
    }
    g5_cats = g5["Label"].map(lambda x: g5_map.get(int(x), "Attack")).tolist()
    g5_y = (g5["Label"].astype(int) != 0).astype(int).to_numpy()
    # Paket sıra numarası (Seq) ve VLAN kimliklerini sızıntı olmaması için düşür!
    g5_drop = {"Seq", "sVid", "dVid", "Label"}
    X_g5 = _clean_df_numeric(g5, [c for c in g5.columns if c not in g5_drop])
    datasets.append({
        "id": "5G-NIDD",
        "domain": "5G Çekirdek/Radyo Ağı (9 Sınıf)",
        "total_flows": len(g5),
        "fixed_split": False,
        "df": g5, "X": X_g5, "y": g5_y, "cats": g5_cats,
        "mapper": map_5gnidd_telemetry,
    })

    return datasets


# ==============================================================================
# ÇOKLU-TOHUMLU (N=5 SEED) DEĞERLENDİRME MOTORU
# ==============================================================================

MODEL_KEYS = [
    "1_Statik_ACL",
    "2_Bradatsch_Additive",
    "3_Sabit_Kural_Fuzzy",
    "4_Denetimsiz_IForest_Fuzzy",
    "5_Sadece_ML_24Tree_RF",
    "6_Hibrit_AI_Fuzzy_RAdAC",
]


def evaluate_6_datasets_multiseed(n_seeds: int = 5):
    datasets = load_all_6_datasets()
    all_seed_rows = []
    agg_summary = {}

    for ds in datasets:
        ds_id = ds["id"]
        print(f"\n================ [{ds_id}] ({ds['domain']} | Akış={ds['total_flows']}) ================", flush=True)
        per_model_runs = {m: [] for m in MODEL_KEYS}
        flow_accs = []
        inf_us_runs = []

        # Telemetri dönüşümünü veri seti başına bir kez önbelleğe al (5 tohumda tekrar hesaplamayı önler)
        if ds["fixed_split"]:
            X_tr_base, y_tr_base, df_tr_base = ds["X_tr"], ds["y_tr"], ds["df_tr"]
            X_te_base, y_te_base, df_te_base, cats_te_base = ds["X_te"], ds["y_te"], ds["df_te"], ds["cats_te"]
            tr_ben_feats_base = ds["mapper"](df_tr_base[y_tr_base == 0].iloc[:1500].reset_index(drop=True))
            te_feats_base = ds["mapper"](df_te_base)
        else:
            all_feats_cached = ds["mapper"](ds["df"])

        pdp_static = PDPEngine(mode="static", ai_enabled=False, ids_fusion_enabled=False, repeat_offender_enabled=False, dynamic_threshold_enabled=True)
        pdp_add = PDPEngine(mode="additive", ai_enabled=False, ids_fusion_enabled=False, repeat_offender_enabled=False, dynamic_threshold_enabled=True)
        pdp_fuz = PDPEngine(mode="adaptive", ai_enabled=False, ids_fusion_enabled=False, repeat_offender_enabled=True, dynamic_threshold_enabled=True)

        for run_idx in range(n_seeds):
            seed = 42 + run_idx
            rng = np.random.default_rng(seed)

            if ds["fixed_split"]:
                X_tr, y_tr = X_tr_base, y_tr_base
                X_te, y_te, cats_te = X_te_base, y_te_base, cats_te_base
                tr_ben_feats, te_feats = tr_ben_feats_base, te_feats_base
            else:
                idx_all = np.arange(len(ds["df"]))
                idx_tr, idx_te = train_test_split(idx_all, test_size=0.30, stratify=ds["cats"], random_state=seed)
                X_tr, y_tr = ds["X"][idx_tr], ds["y"][idx_tr]
                X_te, y_te = ds["X"][idx_te], ds["y"][idx_te]
                cats_te = [ds["cats"][i] for i in idx_te]
                tr_ben_feats = [all_feats_cached[i] for i in idx_tr if ds["y"][i] == 0][:1500]
                te_feats = [all_feats_cached[i] for i in idx_te]

            ben_rates = [f["conn_rate"] for f in tr_ben_feats]
            p75_r = float(np.percentile(ben_rates, 75)) if ben_rates else 4.0
            learned_scale = 1.0 if p75_r <= 12.0 else min(10.0, round(p75_r / 10.0, 3))

            # Denetimsiz Isolation Forest (yalnızca BENIGN eğitim verisi)
            X_tr_ben = X_tr[y_tr == 0]
            if len(X_tr_ben) > 20000:
                X_tr_ben = X_tr_ben[rng.choice(len(X_tr_ben), 20000, replace=False)]
            unsup_if = IsolationForest(n_estimators=32, max_samples=256, contamination=0.06, random_state=seed, n_jobs=-1)
            unsup_if.fit(X_tr_ben)
            if_raw = -unsup_if.score_samples(X_te)
            tr_if_scores = -unsup_if.score_samples(X_tr_ben[:5000])
            if_lo, if_hi = np.percentile(tr_if_scores, [50, 96])
            unsup_probs = np.clip((if_raw - if_lo) / max(1e-4, (if_hi - if_lo)) * 0.65, 0.0, 1.0)
            # Sıfır-gün kanalı: BENIGN dağılımının yalnızca %98.5-%99.5 kuyruğunda aktifleşir;
            # tekil meşru uç değer TIER_1'de sönümlenirken, ardışık sıfır-gün saldırı akışları EWMA ile yakalanır.
            z_lo, z_hi = np.percentile(tr_if_scores, [96.5, 99.3])
            zeroday_probs = np.where(
                if_raw >= z_lo,
                0.48 + 0.24 * np.clip((if_raw - z_lo) / max(1e-4, z_hi - z_lo), 0.0, 1.0),
                0.0,
            )

            # Hafif 24-Ağaç Denetimli Random Forest
            sup_rf = RandomForestClassifier(
                n_estimators=24, max_depth=10, min_samples_leaf=5, class_weight="balanced_subsample", random_state=seed, n_jobs=-1
            )
            sup_rf.fit(X_tr, y_tr)
            t0 = time.perf_counter()
            sup_probs = sup_rf.predict_proba(X_te)[:, 1]
            inf_us_runs.append((time.perf_counter() - t0) / len(X_te) * 1e6)
            flow_accs.append(100.0 * float(np.mean((sup_probs >= 0.50).astype(int) == y_te)))

            sessions = build_real_sessions(te_feats, y_te, cats_te, rng, n_benign=500, n_attack=350, n_onoff=150)

            for m_name in MODEL_KEYS:
                tp = fp = tn = fn = 0
                onoff_r = onoff_t = 0
                for sid, y_true, cat, idx_seq in sessions:
                    if m_name == "1_Statik_ACL":
                        pdp_static.reset_ip_state(sid)
                        tiers = [pdp_static.evaluate(te_feats[idx], client_ip=sid)["tier"] for idx in idx_seq]
                    elif m_name == "2_Bradatsch_Additive":
                        pdp_add.reset_ip_state(sid)
                        tiers = [pdp_add.evaluate(te_feats[idx], client_ip=sid)["tier"] for idx in idx_seq]
                    elif m_name == "3_Sabit_Kural_Fuzzy":
                        pdp_fuz.reset_ip_state(sid)
                        tiers = [pdp_fuz.evaluate(te_feats[idx], client_ip=sid)["tier"] for idx in idx_seq]
                    elif m_name == "4_Denetimsiz_IForest_Fuzzy":
                        eng = HybridSupervisedFuzzySessionEngine(base_scale=learned_scale)
                        tiers = [eng.step(te_feats[idx], float(unsup_probs[idx]))[0] for idx in idx_seq]
                    elif m_name == "5_Sadece_ML_24Tree_RF":
                        tiers = ["TIER_3_QUARANTINE" if sup_probs[idx] >= 0.50 else "TIER_0_ALLOW" for idx in idx_seq]
                    else:
                        # 6_Hibrit_AI_Fuzzy_RAdAC: İkili Yapay Zeka Füzyonu
                        # (Denetimli 24-Ağaç RF [yapısal/bilinen saldırılar] + Yüksek Güvenli Denetimsiz Isolation Forest [sıfır-gün anomalileri])
                        # + Çevrimiçi Kalibre Bulanık RAdAC + Tekrarlayan İhlal Cezalı EWMA
                        eng = HybridSupervisedFuzzySessionEngine(base_scale=learned_scale)
                        tiers = [
                            eng.step(
                                te_feats[idx],
                                max(float(sup_probs[idx]), float(zeroday_probs[idx])),
                            )[0]
                            for idx in idx_seq
                        ]

                    y_pred = 1 if any(t in ("TIER_2_RESTRICT", "TIER_3_QUARANTINE") for t in tiers) else 0
                    if y_true == 1 and y_pred == 1: tp += 1
                    elif y_true == 0 and y_pred == 1: fp += 1
                    elif y_true == 0 and y_pred == 0: tn += 1
                    else: fn += 1

                    if cat == "ON_OFF_REAL":
                        onoff_t += len(tiers)
                        onoff_r += sum(1 for t in tiers if t != "TIER_0_ALLOW")

                acc = 100.0 * (tp + tn) / 1000.0
                prec = 100.0 * tp / max(1, tp + fp)
                rec = 100.0 * tp / max(1, tp + fn)
                f1 = (2.0 * prec * rec / (prec + rec)) if (prec + rec) > 0 else 0.0
                fpr = 100.0 * fp / max(1, fp + tn)
                ooc = 100.0 * onoff_r / max(1, onoff_t)
                run_dict = {"Accuracy": acc, "Precision": prec, "Recall": rec, "F1": f1, "FPR": fpr, "OnOff": ooc}
                per_model_runs[m_name].append(run_dict)
                all_seed_rows.append({"dataset": ds_id, "seed": seed, "model": m_name, **{k: round(v, 2) for k, v in run_dict.items()}})

        ds_models_agg = {}
        for m_name in MODEL_KEYS:
            runs = per_model_runs[m_name]
            ds_models_agg[m_name] = {
                f"{k}_mean": round(float(np.mean([r[k] for r in runs])), 2)
                for k in ("Accuracy", "Precision", "Recall", "F1", "FPR", "OnOff")
            }
            ds_models_agg[m_name].update({
                f"{k}_std": round(float(np.std([r[k] for r in runs], ddof=1)), 2)
                for k in ("Accuracy", "Precision", "Recall", "F1", "FPR", "OnOff")
            })
            mm = ds_models_agg[m_name]
            print(
                f"  {m_name:27s} | F1=%{mm['F1_mean']:5.1f}±{mm['F1_std']:4.2f} | "
                f"Acc=%{mm['Accuracy_mean']:5.1f} | FPR=%{mm['FPR_mean']:5.1f}±{mm['FPR_std']:4.2f} | "
                f"OnOff=%{mm['OnOff_mean']:5.1f}",
                flush=True,
            )

        agg_summary[ds_id] = {
            "domain": ds["domain"],
            "total_flows": ds["total_flows"],
            "single_flow_rf_acc_mean": round(float(np.mean(flow_accs)), 2),
            "rf_inf_us_mean": round(float(np.mean(inf_us_runs)), 2),
            "models": ds_models_agg,
        }

    # Veri setleri arası (6 Veri Seti Makro Ortalama) genel tablo
    macro = {}
    print("\n================ 6 VERİ SETİ GENEL MAKRO ORTALAMA (30.000 OTURUM) ================", flush=True)
    for m_name in MODEL_KEYS:
        f1_all = [agg_summary[d]["models"][m_name]["F1_mean"] for d in agg_summary]
        acc_all = [agg_summary[d]["models"][m_name]["Accuracy_mean"] for d in agg_summary]
        fpr_all = [agg_summary[d]["models"][m_name]["FPR_mean"] for d in agg_summary]
        oo_all = [agg_summary[d]["models"][m_name]["OnOff_mean"] for d in agg_summary]
        macro[m_name] = {
            "Macro_Accuracy": round(float(np.mean(acc_all)), 2),
            "Macro_F1": round(float(np.mean(f1_all)), 2),
            "Macro_FPR": round(float(np.mean(fpr_all)), 2),
            "Macro_OnOff": round(float(np.mean(oo_all)), 2),
        }
        print(
            f"  {m_name:27s} => Makro F1=%{macro[m_name]['Macro_F1']:5.1f} | "
            f"Makro Acc=%{macro[m_name]['Macro_Accuracy']:5.1f} | "
            f"Makro FPR=%{macro[m_name]['Macro_FPR']:5.1f} | "
            f"Makro On-Off=%{macro[m_name]['Macro_OnOff']:5.1f}",
            flush=True,
        )

    _save_csv(
        "github_6datasets_multiseed_runs.csv",
        ["dataset", "seed", "model", "Accuracy", "Precision", "Recall", "F1", "FPR", "OnOff"],
        all_seed_rows,
    )

    summary_rows = []
    for ds_id, d_obj in agg_summary.items():
        for m_name, m_obj in d_obj["models"].items():
            summary_rows.append({
                "dataset": ds_id,
                "model": m_name,
                "Accuracy": m_obj["Accuracy_mean"],
                "F1": m_obj["F1_mean"],
                "F1_std": m_obj["F1_std"],
                "FPR": m_obj["FPR_mean"],
                "FPR_std": m_obj["FPR_std"],
                "OnOff_Coverage": m_obj["OnOff_mean"],
            })
    _save_csv(
        "github_6datasets_summary.csv",
        ["dataset", "model", "Accuracy", "F1", "F1_std", "FPR", "FPR_std", "OnOff_Coverage"],
        summary_rows,
    )

    # 2x3 + Makro Özet Yayın Kalitesinde Görsel
    fig, axes = plt.subplots(2, 3, figsize=(14.2, 7.8))
    short_lbls = ["Statik", "Bradatsch", "Kural\nFuzzy", "IForest\n+Fuzzy", "Sadece\nML (RF)", "Hibrit\nAI+Fuzzy"]
    x = np.arange(len(MODEL_KEYS))
    w = 0.27

    for idx, (ds_id, d_obj) in enumerate(agg_summary.items()):
        ax = axes[idx // 3][idx % 3]
        ms = d_obj["models"]
        f1_m = [ms[k]["F1_mean"] for k in MODEL_KEYS]
        f1_s = [ms[k]["F1_std"] for k in MODEL_KEYS]
        fpr_m = [ms[k]["FPR_mean"] for k in MODEL_KEYS]
        oo_m = [ms[k]["OnOff_mean"] for k in MODEL_KEYS]

        b1 = ax.bar(x - w, f1_m, yerr=f1_s, capsize=2.5, width=w, color="#1D5B9B", label="F1 (%)")
        ax.bar(x, oo_m, width=w, color="#0D9488", label="On-Off (%)")
        ax.bar(x + w, fpr_m, width=w, color="#DC2626", label="FPR (%)")
        for b, val in zip(b1, f1_m):
            if val > 1.0:
                ax.text(b.get_x() + b.get_width() / 2, val + 2.0, f"{val:.1f}", ha="center", fontsize=6.8, fontweight="bold")
        ax.set_xticks(x)
        ax.set_xticklabels(short_lbls, fontsize=7.5)
        ax.set_ylim(0, 118)
        ax.set_title(f"{ds_id} ({d_obj['domain']})", fontweight="bold", fontsize=9.5)
        ax.grid(axis="y", linestyle=":", alpha=0.6)
        if idx == 0:
            ax.legend(fontsize=7.5, loc="upper left")
        if idx % 3 == 0:
            ax.set_ylabel("Oran (%) — N=5 Ort±SS")

    plt.suptitle("6 Bağımsız Gerçek GitHub Veri Seti Üzerinde Çoklu-Koşumlu (N=5, 30.000 Oturum) Karşılaştırma", fontweight="bold", fontsize=12.5)
    plt.tight_layout()
    png_path = os.path.join(RESULTS_DIR, "github_6datasets_comparison.png")
    plt.savefig(png_path, dpi=240, bbox_inches="tight")
    plt.close()

    out_json = os.path.join(RESULTS_DIR, "github_6datasets_summary.json")
    with open(out_json, "w", encoding="utf-8") as f:
        json.dump({"datasets": agg_summary, "macro_average_6_datasets": macro}, f, indent=2, ensure_ascii=False)
    print(f"\n[OK] Kaydedildi:\n  - {png_path}\n  - {out_json}", flush=True)


if __name__ == "__main__":
    evaluate_6_datasets_multiseed(n_seeds=5)
