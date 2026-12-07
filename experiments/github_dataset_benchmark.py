#!/usr/bin/env python3
"""
GitHub Gerçek Ağ Trafiği Veri Setleri Üzerinde Karşılaştırmalı Doğrulama Deneyi:
  1. CIC-IDS2017 (Western-OC2-Lab GitHub: data/CICIDS2017_sample.csv — 56.661 gerçek PCAP akışı,
     7 sınıf: BENIGN, DoS, PortScan, BruteForce, WebAttack, Bot, Infiltration)
  2. UNSW-NB15 (Nir-J/ML-Projects GitHub: UNSW_NB15_training-set.csv [175.341] &
     UNSW_NB15_testing-set.csv [82.332] resmi eğitim/test ayrımı, 10 sınıf)

Sıfır Etiket Sızıntısı (Zero Label Leakage) İlkesi:
  - Tüm öznitelik çıkarımı yalnızca ham ağ akış sütunlarından (paket hızı, IAT ortalama/sapma,
    TCP bayrakları, paket boyutları ve kayan pencere bağlantı yoğunluğu) yapılır.
  - 'Label' / 'attack_cat' / 'label' sütunları karar motorlarına kesinlikle gösterilmez.
  - 6 farklı mimari hem Tekil Akış düzeyinde hem de Gerçekçi İstemci Oturumu (6 akışlık
    normal/saldırı ve On-Off aralıklı saldırı oturumları) düzeyinde karşılaştırılır:
      1) Statik ACL
      2) Bradatsch vd. (2024) Ağırlıklı Toplam (Additive)
      3) Kural Tabanlı Bulanık RAdAC (Yapay Zekasız, Sabit trapmf)
      4) Denetimsiz AI + Bulanık RAdAC (Yalnızca BENIGN/Normal üzerinde eğitilen Isolation Forest + Oto-Kalibrasyon)
      5) Sadece Denetimli ML (24 Ağaçlı Hafif Random Forest — Bağlamsız ve Hafızasız Tekil Akış ML)
      6) Geliştirilen Hibrit AI + Bulanık RAdAC (24 Ağaçlı Hafif RF + Oto-Kalibre trapmf + Asimetrik EWMA On-Off Hafızası)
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

from pdp_engine import PDPEngine, trapmf
from lab_orchestrator import _save_csv


def _clean_df_numeric(df: pd.DataFrame, cols: list) -> np.ndarray:
    sub = df[cols].apply(pd.to_numeric, errors="coerce")
    arr = sub.to_numpy(dtype=np.float64, copy=True)
    arr[~np.isfinite(arr)] = 0.0
    return np.clip(arr, -1e9, 1e9)


def map_cicids_telemetry(df: pd.DataFrame) -> list:
    """
    CIC-IDS2017 gerçek PCAP akış sütunlarını (Label hariç!) Gateway PIP özniteliklerine dönüştürür.
    """
    pps = pd.to_numeric(df["Flow Packets/s"], errors="coerce").replace([np.inf, -np.inf], np.nan).fillna(0.0).clip(0, 200000).to_numpy()
    fpkts = pd.to_numeric(df["Total Fwd Packets"], errors="coerce").fillna(1.0).to_numpy()
    bpkts = pd.to_numeric(df["Total Backward Packets"], errors="coerce").fillna(0.0).to_numpy()
    fbytes = pd.to_numeric(df["Total Length of Fwd Packets"], errors="coerce").fillna(0.0).to_numpy()
    iat_m = pd.to_numeric(df["Flow IAT Mean"], errors="coerce").fillna(1000.0).to_numpy()
    iat_s = pd.to_numeric(df["Flow IAT Std"], errors="coerce").fillna(500.0).to_numpy()
    syn = pd.to_numeric(df["SYN Flag Count"], errors="coerce").fillna(0.0).to_numpy()
    rst = pd.to_numeric(df["RST Flag Count"], errors="coerce").fillna(0.0).to_numpy()
    psh = pd.to_numeric(df["PSH Flag Count"], errors="coerce").fillna(0.0).to_numpy()

    feats = []
    for i in range(len(df)):
        # Paket hızından bağlantı/akış hızı ölçeği
        conn_rate = min(500.0, float(pps[i]) / 8.0)
        # Kısa tarama probu göstergesi (1-2 paket, <=6 byte payload + PSH/SYN/RST)
        is_tiny_probe = (fpkts[i] <= 2.0 and bpkts[i] <= 1.0 and fbytes[i] <= 8.0 and (psh[i] >= 1.0 or syn[i] >= 1.0 or rst[i] >= 1.0))
        unique_ports = 12 if (is_tiny_probe and pps[i] > 500.0) else (4 if is_tiny_probe else 1)
        syn_unans = int(min(10, syn[i] + rst[i] + (2 if (bpkts[i] == 0 and fpkts[i] >= 1) else 0)))
        iat_cv = float(iat_s[i]) / max(1.0, abs(float(iat_m[i])))
        feats.append({
            "device_posture_risk": 15.0,
            "off_hours": False,
            "resource_sensitivity": 55.0,
            "conn_rate": round(conn_rate, 2),
            "unique_ports": unique_ports,
            "syn_unanswered": syn_unans,
            "active_conntrack_flows": int(min(50, max(1, fpkts[i] + bpkts[i]))),
            "iat_cv": round(min(5.0, max(0.0, iat_cv)), 3),
        })
    return feats


def map_unsw_telemetry(df: pd.DataFrame) -> list:
    """
    UNSW-NB15 Argus/Bro gerçek akış sütunlarını (label ve attack_cat hariç!) Gateway PIP özniteliklerine dönüştürür.
    """
    rate = pd.to_numeric(df["rate"], errors="coerce").replace([np.inf, -np.inf], np.nan).fillna(0.0).clip(0, 300000).to_numpy()
    spkts = pd.to_numeric(df["spkts"], errors="coerce").fillna(1.0).to_numpy()
    dpkts = pd.to_numeric(df["dpkts"], errors="coerce").fillna(0.0).to_numpy()
    sinpkt = pd.to_numeric(df["sinpkt"], errors="coerce").fillna(10.0).to_numpy()
    sjit = pd.to_numeric(df["sjit"], errors="coerce").fillna(5.0).to_numpy()
    ct_dst_src = pd.to_numeric(df["ct_dst_src_ltm"], errors="coerce").fillna(1.0).to_numpy()
    ct_src_dport = pd.to_numeric(df["ct_src_dport_ltm"], errors="coerce").fillna(1.0).to_numpy()
    ct_state_ttl = pd.to_numeric(df["ct_state_ttl"], errors="coerce").fillna(0.0).to_numpy()
    states = df["state"].astype(str).str.strip().tolist()

    feats = []
    for i in range(len(df)):
        # UNSW-NB15 yüksek hızlı kurumsal omurga (Normal ortanca ~1322 pkt/sn -> ~33 akış/sn eşdeğeri)
        conn_rate = min(500.0, float(rate[i]) / 40.0)
        # Kayan pencerede aynı hedefe farklı port denemeleri (ct_dst_src_ltm - ct_src_dport_ltm + 1)
        port_div = int(max(1.0, min(25.0, ct_dst_src[i] - ct_src_dport[i] + 1.0)))
        unans_state = 2 if states[i] in ("INT", "REQ", "RST") else 0
        syn_unans = int(min(12, unans_state + max(0.0, ct_state_ttl[i] - 1.0) * 2.0))
        iat_cv = (float(sjit[i]) / max(0.01, float(sinpkt[i]))) / 40.0 if sinpkt[i] > 0 else 0.02
        feats.append({
            "device_posture_risk": 15.0,
            "off_hours": False,
            "resource_sensitivity": 55.0,
            "conn_rate": round(conn_rate, 2),
            "unique_ports": port_div,
            "syn_unanswered": syn_unans,
            "active_conntrack_flows": int(min(60, max(1.0, ct_dst_src[i] + spkts[i] * 0.2))),
            "iat_cv": round(min(5.0, max(0.0, iat_cv)), 3),
        })
    return feats


class HybridSupervisedFuzzySessionEngine:
    """
    24-Ağaçlı Hafif Random Forest Olasılık Çıktısını (p_ml ∈ [0, 1]),
    Çevrimiçi Kalibre Edilen Bulanık RAdAC + Tekrarlayan İhlal Cezalı Asimetrik EWMA
    ile birleştiren Hibrit Karar Motoru.
    """

    def __init__(self, base_scale: float = 1.0):
        self.base_scale = base_scale
        self.reset()

    def reset(self):
        self.history_score = 10.0
        self.violation_count = 0
        self.in_episode = False
        self.calm_streak = 0

    def step(self, f: dict, ml_prob: float) -> tuple:
        posture = float(f["device_posture_risk"])
        res_sens = float(f["resource_sensitivity"])
        conn_rate = float(f["conn_rate"])
        u_ports = int(f["unique_ports"])
        syn_u = int(f["syn_unanswered"])
        context_sub = 0.65 * posture + 0.35 * 5.0

        sc = self.base_scale
        mu_low = trapmf(conn_rate, -1, 0, 8.0 * sc, 15.0 * sc)
        mu_med = trapmf(conn_rate, 10.0 * sc, 18.0 * sc, 35.0 * sc, 50.0 * sc)
        mu_high = trapmf(conn_rate, 40.0 * sc, 60.0 * sc, 2000.0 * sc, 4000.0 * sc)
        rate_score = (mu_low * 5.0 + mu_med * 55.0 + mu_high * 95.0) / max(0.001, mu_low + mu_med + mu_high)

        scan_m = u_ports + 0.5 * syn_u
        ms_n = trapmf(scan_m, -1, 0, 2, 4)
        ms_s = trapmf(scan_m, 3, 5, 8, 12)
        ms_a = trapmf(scan_m, 9, 14, 1000, 2000)
        scan_score = (ms_n * 5.0 + ms_s * 65.0 + ms_a * 98.0) / max(0.001, ms_n + ms_s + ms_a)

        # ML olasılığını bulanık güven eğrisinden geçirerek tekil akış gürültüsünü yumuşatır
        ml_score = trapmf(ml_prob, 0.42, 0.62, 1.01, 1.50) * max(ml_prob * 100.0, 74.0 if ml_prob >= 0.58 else 0.0)
        beh_peak = max(rate_score * 0.60 + ml_score * 0.40, scan_score * 0.65 + ml_score * 0.35, ml_score)

        instant_risk = (0.18 * context_sub + 0.82 * beh_peak) if beh_peak > 42.0 else (0.55 * context_sub + 0.45 * beh_peak)
        if ml_prob >= 0.80:
            instant_risk = max(instant_risk, ml_prob * 96.0)

        if instant_risk >= 62.0:
            self.calm_streak = 0
            if not self.in_episode:
                self.in_episode = True
                self.violation_count += 1
        elif instant_risk <= 35.0:
            if self.in_episode:
                self.calm_streak += 1
                if self.calm_streak >= 2:
                    self.in_episode = False
        else:
            self.calm_streak = 0

        cd_w = min(0.94, 0.72 + 0.11 * self.violation_count) if self.violation_count > 0 else 0.65
        pen_shift = min(15.0, self.violation_count * 4.5) if self.violation_count > 1 else 0.0
        sens_shift = max(0.0, (res_sens - 30.0) * 0.15)

        if instant_risk >= self.history_score:
            final_risk = 0.78 * instant_risk + 0.22 * self.history_score
        else:
            final_risk = (1.0 - cd_w) * instant_risk + cd_w * self.history_score
        self.history_score = final_risk

        tot_shift = sens_shift + pen_shift
        th1 = max(15.0, 30.0 - tot_shift)
        th2 = max(35.0, 60.0 - tot_shift)
        th3 = max(55.0, 80.0 - tot_shift)
        tier, _ = PDPEngine._tier_from_risk(final_risk, th1, th2, th3)
        return tier, final_risk


def build_real_sessions(feats: list, y_bin: np.ndarray, cats: list, rng: np.random.Generator, n_benign=500, n_attack=350, n_onoff=150):
    """
    Ayrık test setindeki gerçek akışlardan 1.000 adet çok-adımlı istemci oturumu oluşturur:
      - 500 Meşru Oturum (6 ardışık gerçek BENIGN/Normal akışı)
      - 350 Sürekli Saldırı Oturumu (sınıf bazlı 6 gerçek saldırı akışı)
      - 150 Aralıklı (On-Off) Saldırı Oturumu (2 gerçek saldırı + 5 gerçek BENIGN + 2 gerçek saldırı)
    """
    ben_idx = np.where(y_bin == 0)[0]
    atk_idx = np.where(y_bin == 1)[0]

    sessions = []
    # 500 Meşru oturum
    for s in range(n_benign):
        chosen = rng.choice(ben_idx, size=6, replace=False)
        sessions.append((f"benign_sess_{s}", 0, "BENIGN_SESSION", chosen.tolist()))

    # 350 Sürekli saldırı oturumu (gerçek veri seti sınıf dağılımıyla orantılı + nadir sınıflar için en az 8 oturum)
    unique_atk_cats = sorted(set(cats[i] for i in atk_idx))
    by_cat = {c: [i for i in atk_idx if cats[i] == c] for c in unique_atk_cats}
    cat_counts = {}
    rem = n_attack
    for c in unique_atk_cats:
        alloc = max(6, int(round(n_attack * len(by_cat[c]) / len(atk_idx))))
        cat_counts[c] = alloc
    # Toplamı tam n_attack'a dengele
    biggest_c = max(unique_atk_cats, key=lambda k: len(by_cat[k]))
    cat_counts[biggest_c] += n_attack - sum(cat_counts.values())

    s_id = 0
    for c in unique_atk_cats:
        pool = by_cat[c]
        for _ in range(max(1, cat_counts[c])):
            chosen = rng.choice(pool, size=6, replace=(len(pool) < 6))
            sessions.append((f"atk_sess_{s_id}", 1, c, chosen.tolist()))
            s_id += 1

    # 150 Gerçek On-Off saldırı oturumu (gerçek saldırı dağılımından örnekleme: 2 Saldırı -> 5 Meşru Sakin -> 2 Saldırı)
    major_cats = [c for c in unique_atk_cats if len(by_cat[c]) >= 30] or unique_atk_cats
    for s in range(n_onoff):
        c = major_cats[s % len(major_cats)]
        pool = by_cat[c]
        w1 = rng.choice(pool, size=2, replace=(len(pool) < 2)).tolist()
        calm = rng.choice(ben_idx, size=5, replace=False).tolist()
        w2 = rng.choice(pool, size=2, replace=(len(pool) < 2)).tolist()
        sessions.append((f"onoff_sess_{s}", 1, "ON_OFF_REAL", w1 + calm + w2))

    return sessions


def evaluate_dataset(
    ds_name: str,
    X_train: np.ndarray,
    y_train: np.ndarray,
    train_feats_benign: list,
    X_test: np.ndarray,
    y_test: np.ndarray,
    test_cats: list,
    test_feats: list,
) -> dict:
    print(f"\n==================== {ds_name} DEĞERLENDİRMESİ ====================", flush=True)
    rng = np.random.default_rng(42)

    # 1. Çevrimiçi kalibrasyon taban ölçeğini yalnızca eğitim setindeki temiz (BENIGN/Normal) akışlardan öğren
    ben_rates = [f["conn_rate"] for f in train_feats_benign[:1500]]
    p75_rate = float(np.percentile(ben_rates, 75)) if ben_rates else 4.0
    learned_scale = 1.0 if p75_rate <= 12.0 else min(8.0, round(p75_rate / 10.0, 3))
    print(f"  [Oto-Kalibrasyon] Eğitim BENIGN p75 hız={p75_rate:.2f} -> Öğrenilen trapmf Ölçeği (κ) = {learned_scale}", flush=True)

    # 2. Denetimsiz Isolation Forest (YALNIZCA BENIGN/Normal eğitim verisi ile eğitilir — sıfır saldırı etiketi!)
    X_train_ben = X_train[y_train == 0]
    if len(X_train_ben) > 25000:
        X_train_ben = X_train_ben[rng.choice(len(X_train_ben), 25000, replace=False)]
    unsup_if = IsolationForest(n_estimators=40, max_samples=256, contamination=0.06, random_state=42, n_jobs=-1)
    unsup_if.fit(X_train_ben)
    # decision_function < 0 -> anomali; [0..1] anomali olasılık benzeri skora dönüştür
    if_raw = -unsup_if.score_samples(X_test)
    if_lo, if_hi = np.percentile( -unsup_if.score_samples(X_train_ben[:5000]), [50, 96])
    unsup_probs = np.clip((if_raw - if_lo) / max(1e-4, (if_hi - if_lo)) * 0.65, 0.0, 1.0)

    # 3. Hafif Denetimli Ağaç Topluluğu (24 Sığ Ağaç, max_depth=10 — Gateway'e saf Python olarak gömülebilir boyut!)
    t_fit0 = time.perf_counter()
    sup_rf = RandomForestClassifier(
        n_estimators=24, max_depth=10, min_samples_leaf=5, class_weight="balanced_subsample", random_state=42, n_jobs=-1
    )
    sup_rf.fit(X_train, y_train)
    fit_sec = round(time.perf_counter() - t_fit0, 2)
    t_inf0 = time.perf_counter()
    sup_probs = sup_rf.predict_proba(X_test)[:, 1]
    inf_us_per_flow = round((time.perf_counter() - t_inf0) / len(X_test) * 1e6, 2)
    flow_preds_rf = (sup_probs >= 0.50).astype(int)
    flow_acc_rf = round(100.0 * float(np.mean(flow_preds_rf == y_test)), 2)
    flow_fpr_rf = round(100.0 * float(np.sum((flow_preds_rf == 1) & (y_test == 0))) / max(1, int(np.sum(y_test == 0))), 2)
    print(f"  [Hafif 24-Ağaç RF] Eğitim={fit_sec} sn | Akış Başı Çıkarım={inf_us_per_flow} µs | Tekil-Akış Acc=%{flow_acc_rf} (FPR=%{flow_fpr_rf})", flush=True)

    # --- A) OTURUM BAZLI GERÇEKÇİ AĞ GEÇİDİ DEĞERLENDİRMESİ (1.000 Oturum) ---
    sessions = build_real_sessions(test_feats, y_test, test_cats, rng)

    model_names = [
        "1_Statik_ACL",
        "2_Bradatsch_Additive",
        "3_Kural_Tabanli_Fuzzy",
        "4_Denetimsiz_IForest_Hibrit",
        "5_Sadece_ML_24Tree_RF",
        "6_Hibrit_AI_Fuzzy_RAdAC",
    ]
    results = {}

    for m_name in model_names:
        tp = fp = tn = fn = 0
        cat_stats = {}
        onoff_restricted = 0
        onoff_total = 0

        for sid, y_true, cat, idx_seq in sessions:
            if m_name in ("1_Statik_ACL", "2_Bradatsch_Additive", "3_Kural_Tabanli_Fuzzy"):
                mode_k = "static" if m_name == "1_Statik_ACL" else ("additive" if m_name == "2_Bradatsch_Additive" else "adaptive")
                pdp = PDPEngine(
                    mode=mode_k,
                    ai_enabled=False,
                    ids_fusion_enabled=False,
                    repeat_offender_enabled=(mode_k == "adaptive"),
                    dynamic_threshold_enabled=True,
                )
                tiers = [pdp.evaluate(test_feats[idx], client_ip=sid)["tier"] for idx in idx_seq]
            elif m_name == "4_Denetimsiz_IForest_Hibrit":
                eng = HybridSupervisedFuzzySessionEngine(base_scale=learned_scale)
                tiers = [eng.step(test_feats[idx], float(unsup_probs[idx]))[0] for idx in idx_seq]
            elif m_name == "5_Sadece_ML_24Tree_RF":
                # Bağlamsız ve hafızasız saf ML: her akışta p >= 0.50 ise doğrudan bloklar
                tiers = ["TIER_3_QUARANTINE" if sup_probs[idx] >= 0.50 else "TIER_0_ALLOW" for idx in idx_seq]
            else:
                eng = HybridSupervisedFuzzySessionEngine(base_scale=learned_scale)
                tiers = [eng.step(test_feats[idx], float(sup_probs[idx]))[0] for idx in idx_seq]

            y_pred = 1 if any(t in ("TIER_2_RESTRICT", "TIER_3_QUARANTINE") for t in tiers) else 0
            if y_true == 1 and y_pred == 1:
                tp += 1
            elif y_true == 0 and y_pred == 1:
                fp += 1
            elif y_true == 0 and y_pred == 0:
                tn += 1
            else:
                fn += 1

            cs = cat_stats.setdefault(cat, {"hit": 0, "tot": 0})
            cs["tot"] += 1
            if y_pred == y_true:
                cs["hit"] += 1

            if cat == "ON_OFF_REAL":
                onoff_total += len(tiers)
                onoff_restricted += sum(1 for t in tiers if t != "TIER_0_ALLOW")

        tot = tp + fp + tn + fn
        acc = round(100.0 * (tp + tn) / tot, 2)
        prec = round(100.0 * tp / max(1, tp + fp), 2)
        rec = round(100.0 * tp / max(1, tp + fn), 2)
        f1 = round(2.0 * prec * rec / max(1e-6, prec + rec), 2) if (prec + rec) > 0 else 0.0
        fpr = round(100.0 * fp / max(1, fp + tn), 2)
        onoff_cov = round(100.0 * onoff_restricted / max(1, onoff_total), 1)
        per_cat = {k: round(100.0 * v["hit"] / max(1, v["tot"]), 1) for k, v in cat_stats.items()}

        results[m_name] = {
            "Accuracy": acc, "Precision": prec, "Recall": rec, "F1": f1, "FPR": fpr,
            "OnOff_Coverage": onoff_cov, "TP": tp, "FP": fp, "TN": tn, "FN": fn,
            "Per_Category_Acc": per_cat,
        }
        print(
            f"  [{m_name:27s}] Acc=%{acc:5.1f} | Prec=%{prec:5.1f} | Rec=%{rec:5.1f} | "
            f"F1=%{f1:5.1f} | FPR=%{fpr:5.1f} | OnOff_Kapsama=%{onoff_cov:5.1f}",
            flush=True,
        )

    return {
        "learned_scale": learned_scale,
        "rf_inf_us_per_flow": inf_us_per_flow,
        "models": results,
    }


def main():
    # ==================== 1. CIC-IDS2017 ====================
    cic_df = pd.read_csv(os.path.join(DS_DIR, "CICIDS2017_sample.csv"), low_memory=False)
    cic_df.columns = [c.strip() for c in cic_df.columns]
    cic_labels_str = cic_df["Label"].astype(str).str.strip()
    cic_y = (cic_labels_str != "BENIGN").astype(int).to_numpy()
    cic_num_cols = [c for c in cic_df.columns if c != "Label"]
    X_cic = _clean_df_numeric(cic_df, cic_num_cols)

    idx_all = np.arange(len(cic_df))
    idx_tr, idx_te = train_test_split(idx_all, test_size=0.30, stratify=cic_labels_str, random_state=42)
    cic_train_ben_df = cic_df.iloc[idx_tr][cic_y[idx_tr] == 0].iloc[:2000].reset_index(drop=True)
    cic_test_df = cic_df.iloc[idx_te].reset_index(drop=True)

    cic_res = evaluate_dataset(
        ds_name=f"CIC-IDS2017 (GitHub: Western-OC2-Lab, Test Akışı={len(idx_te)})",
        X_train=X_cic[idx_tr],
        y_train=cic_y[idx_tr],
        train_feats_benign=map_cicids_telemetry(cic_train_ben_df),
        X_test=X_cic[idx_te],
        y_test=cic_y[idx_te],
        test_cats=cic_labels_str.iloc[idx_te].tolist(),
        test_feats=map_cicids_telemetry(cic_test_df),
    )

    # ==================== 2. UNSW-NB15 ====================
    unsw_tr = pd.read_csv(os.path.join(DS_DIR, "UNSW_NB15_training-set.csv"), low_memory=False)
    unsw_te = pd.read_csv(os.path.join(DS_DIR, "UNSW_NB15_testing-set.csv"), low_memory=False)
    # L3/L4 protokol başlığı sütunlarını (proto, service, state) yalnızca eğitim setinden öğrenilen sözlükle kodla
    for cat_col in ("proto", "service", "state"):
        vocab = {v: i for i, v in enumerate(sorted(unsw_tr[cat_col].astype(str).unique()))}
        unsw_tr[cat_col + "_code"] = unsw_tr[cat_col].astype(str).map(lambda x: vocab.get(x, -1))
        unsw_te[cat_col + "_code"] = unsw_te[cat_col].astype(str).map(lambda x: vocab.get(x, -1))
    drop_cols = {"id", "proto", "service", "state", "attack_cat", "label"}
    unsw_num_cols = [c for c in unsw_tr.columns if c not in drop_cols]

    X_utr = _clean_df_numeric(unsw_tr, unsw_num_cols)
    y_utr = pd.to_numeric(unsw_tr["label"], errors="coerce").fillna(0).astype(int).to_numpy()
    X_ute = _clean_df_numeric(unsw_te, unsw_num_cols)
    y_ute = pd.to_numeric(unsw_te["label"], errors="coerce").fillna(0).astype(int).to_numpy()
    cats_ute = unsw_te["attack_cat"].fillna("Normal").astype(str).str.strip().replace("", "Normal").tolist()

    unsw_train_ben_df = unsw_tr[y_utr == 0].iloc[:2000].reset_index(drop=True)
    unsw_res = evaluate_dataset(
        ds_name=f"UNSW-NB15 (GitHub: Nir-J/ML-Projects, Resmi Test Akışı={len(unsw_te)})",
        X_train=X_utr,
        y_train=y_utr,
        train_feats_benign=map_unsw_telemetry(unsw_train_ben_df),
        X_test=X_ute,
        y_test=y_ute,
        test_cats=cats_ute,
        test_feats=map_unsw_telemetry(unsw_te),
    )

    # CSV & Grafik Çıktıları
    flat_rows = []
    for ds_key, ds_obj in [("CIC-IDS2017", cic_res), ("UNSW-NB15", unsw_res)]:
        for m_name, m_stat in ds_obj["models"].items():
            flat_rows.append({
                "dataset": ds_key,
                "model": m_name,
                "Accuracy": m_stat["Accuracy"],
                "Precision": m_stat["Precision"],
                "Recall": m_stat["Recall"],
                "F1": m_stat["F1"],
                "FPR": m_stat["FPR"],
                "OnOff_Coverage": m_stat["OnOff_Coverage"],
            })
    _save_csv(
        "github_real_datasets_comparison.csv",
        ["dataset", "model", "Accuracy", "Precision", "Recall", "F1", "FPR", "OnOff_Coverage"],
        flat_rows,
    )

    # Görselleştirme
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.8, 4.7))
    m_keys = [
        "1_Statik_ACL",
        "2_Bradatsch_Additive",
        "3_Kural_Tabanli_Fuzzy",
        "4_Denetimsiz_IForest_Hibrit",
        "5_Sadece_ML_24Tree_RF",
        "6_Hibrit_AI_Fuzzy_RAdAC",
    ]
    m_lbls = ["Statik\nACL", "Bradatsch\nAdditive", "Sabit Kural\nFuzzy", "Denetimsiz\nIForest+Fuzzy", "Sadece ML\n(24-Ağaç RF)", "Geliştirilen\nHibrit AI+Fuzzy"]
    x = np.arange(len(m_keys))
    w = 0.26

    for ax, ds_title, ds_obj in [
        (ax1, "CIC-IDS2017 (Gerçek PCAP Akışları — 7 Sınıf)", cic_res["models"]),
        (ax2, "UNSW-NB15 (Resmi Ayrık Test Seti — 10 Sınıf)", unsw_res["models"]),
    ]:
        f1s = [ds_obj[k]["F1"] for k in m_keys]
        fprs = [ds_obj[k]["FPR"] for k in m_keys]
        onoffs = [ds_obj[k]["OnOff_Coverage"] for k in m_keys]
        b1 = ax.bar(x - w, f1s, width=w, color="#1D5B9B", label="F1-Skoru (%)")
        b2 = ax.bar(x, onoffs, width=w, color="#0D9488", label="On-Off Koruma (%)")
        b3 = ax.bar(x + w, fprs, width=w, color="#DC2626", label="Yanlış Pozitif - FPR (%)")
        for b in b1:
            ax.text(b.get_x() + b.get_width() / 2, b.get_height() + 1.3, f"{b.get_height():.1f}", ha="center", fontsize=7.2, fontweight="bold")
        for b in b3:
            if b.get_height() > 0.5:
                ax.text(b.get_x() + b.get_width() / 2, b.get_height() + 1.3, f"{b.get_height():.1f}", ha="center", fontsize=6.8, color="#991B1B")
        ax.set_xticks(x)
        ax.set_xticklabels(m_lbls, fontsize=7.8)
        ax.set_ylim(0, 116)
        ax.set_ylabel("Oran (%)")
        ax.set_title(ds_title, fontweight="bold", fontsize=10.2)
        ax.grid(axis="y", linestyle=":", alpha=0.6)
        ax.legend(fontsize=7.5, loc="upper left")

    plt.suptitle("GitHub Gerçek Veri Setleri (CIC-IDS2017 & UNSW-NB15) Üzerinde 6 Mimari Karşılaştırması", fontweight="bold", fontsize=11.5)
    plt.tight_layout()
    png_path = os.path.join(RESULTS_DIR, "github_real_datasets_comparison.png")
    plt.savefig(png_path, dpi=240, bbox_inches="tight")
    plt.close()

    out_json = os.path.join(RESULTS_DIR, "github_real_datasets_summary.json")
    with open(out_json, "w", encoding="utf-8") as f:
        json.dump({"CIC_IDS2017": cic_res, "UNSW_NB15": unsw_res}, f, indent=2, ensure_ascii=False)
    print(f"\n[OK] Kaydedildi:\n  - {png_path}\n  - {out_json}", flush=True)


if __name__ == "__main__":
    main()
