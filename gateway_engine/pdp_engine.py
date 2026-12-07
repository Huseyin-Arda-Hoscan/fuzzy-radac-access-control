#!/usr/bin/env python3
"""
Politika Karar Noktası (PDP - Policy Decision Point)
Desteklenen Karar Modları:
  - 'static'   : Klasik NAC/ACL (İlk doğrulama sonrası oturum boyu sabit ALLOW)
  - 'additive' : Bradatsch vd. (2024) Ağırlıklı Toplam (Weighted Sum) Skor Modeli
  - 'adaptive' : ('hybrid' aliası ile) Bulanık Mantık (trapmf) + Dinamik Eşik
                 + Tekrarlayan İhlal Cezalı Asimetrik Risk Hafızası (On-Off Koruması)

Referanslar:
- [1] NIST SP 800-162 (ABAC) & [2] NIST SP 800-207 (Zero Trust)
- [5] Atlam vd. (2018) - Bulanık Mantık / Risk-Tabanlı Uyarlanabilir Erişim Kontrolü
- [9] Bradatsch vd. (2024) - Skor-Tabanlı Ağ Düzlemi Erişim Kontrolü ve Dinamik Eşik
- [10] Lee vd. (2017) - Durumsal Farkındalık Tabanlı RAdAC
"""
import time

from ai_engine import HybridAIEngine


def trapmf(x, a, b, c, d):
    """Yamuk (Trapezoidal) Bulanık Üyelik Fonksiyonu."""
    if x <= a or x >= d:
        return 0.0
    elif b <= x <= c:
        return 1.0
    elif a < x < b:
        return (x - a) / float(b - a)
    else:
        return (d - x) / float(d - c)


class PDPEngine:
    VALID_MODES = ("static", "additive", "ml_only", "adaptive", "hybrid")

    def __init__(
        self,
        mode="adaptive",
        repeat_offender_enabled=True,
        dynamic_threshold_enabled=True,
        ids_fusion_enabled=True,
        ai_enabled=True,
        ai_auto_calibrate=True,
    ):
        self.set_mode(mode)
        self.repeat_offender_enabled = bool(repeat_offender_enabled)
        self.dynamic_threshold_enabled = bool(dynamic_threshold_enabled)
        self.ids_fusion_enabled = bool(ids_fusion_enabled)
        self.ai_enabled = bool(ai_enabled)
        self.ai_auto_calibrate = bool(ai_auto_calibrate)
        self.ai_engine = HybridAIEngine() if (self.ai_enabled or self.mode == "ml_only") else None
        self.ip_states = {}

    def set_mode(self, mode: str):
        norm = (mode or "adaptive").strip().lower()
        if norm not in self.VALID_MODES:
            norm = "adaptive"
        self.mode = "adaptive" if norm == "hybrid" else norm
        self.display_mode = norm

    def _get_state(self, client_ip: str) -> dict:
        return self.ip_states.setdefault(
            client_ip,
            {
                "history_score": 10.0,
                "violation_count": 0,
                "in_attack_episode": False,
                "calm_streak": 0,
                "last_violation_ts": None,
                "last_decision": None,
            },
        )

    def reset_ip_state(self, client_ip: str = None):
        """Belirli bir IP'nin veya tüm IP'lerin ihlal/EWMA ve AI kalibrasyon geçmişini sıfırlar."""
        if client_ip is None:
            self.ip_states.clear()
            if self.ai_engine is not None:
                self.ai_engine.reset()
        else:
            self.ip_states.pop(client_ip, None)

    @property
    def history_score(self) -> float:
        """Tek-IP geriye dönük uyumluluk özelliği."""
        if not self.ip_states:
            return 10.0
        first_ip = next(iter(self.ip_states))
        return self.ip_states[first_ip]["history_score"]

    @staticmethod
    def _tier_from_risk(risk: float, th1: float, th2: float, th3: float):
        if risk <= th1:
            return "TIER_0_ALLOW", "ACCEPT"
        elif risk <= th2:
            return "TIER_1_RATELIMIT", "RATE_LIMIT_256KBIT"
        elif risk <= th3:
            return "TIER_2_RESTRICT", "BLOCK_SENSITIVE_PORTS"
        return "TIER_3_QUARANTINE", "DROP_QUARANTINE"

    def evaluate(self, context_features: dict, client_ip: str = None) -> dict:
        """
        Girdi Öznitelikleri (PIP'ten gelen):
          - client_ip           : str (Dinamik istemci IP'si)
          - device_posture_risk : [0..100]
          - off_hours           : bool
          - resource_sensitivity: [0..100]
          - conn_rate           : float
          - unique_ports        : int
          - syn_unanswered      : int
        """
        t_start = time.perf_counter_ns()
        ip = client_ip or context_features.get("client_ip") or "192.168.50.10"
        state = self._get_state(ip)

        if self.mode == "static":
            t_end = time.perf_counter_ns()
            res = {
                "client_ip": ip,
                "mode": "static",
                "risk_score": 10.0,
                "instant_risk": 10.0,
                "dynamic_threshold": 100.0,
                "th_tier1": 100.0,
                "th_tier2": 100.0,
                "th_tier3": 100.0,
                "tier": "TIER_0_ALLOW",
                "action": "ACCEPT",
                "violation_count": state["violation_count"],
                "cooldown_weight": 0.0,
                "decision_time_us": round((t_end - t_start) / 1000.0, 2),
                "components": {
                    "posture": 10.0,
                    "temporal": 0.0,
                    "rate_anomaly": 0.0,
                    "scan_anomaly": 0.0,
                },
            }
            state["last_decision"] = res
            return res

        posture_risk = float(context_features.get("device_posture_risk", 10.0))
        off_hours = bool(context_features.get("off_hours", False))
        res_sens = float(context_features.get("resource_sensitivity", 30.0))
        conn_rate = float(context_features.get("conn_rate", 1.0))
        unique_ports = int(context_features.get("unique_ports", 1))
        syn_unanswered = int(context_features.get("syn_unanswered", 0))
        temporal_risk = 25.0 if off_hours else 5.0

        # Dinamik Eşik Taban Hesabı (Bradatsch vd. [9] yaklaşımı)
        sensitivity_shift = max(0.0, (res_sens - 30.0) * 0.15) if self.dynamic_threshold_enabled else 0.0

        if self.mode == "additive":
            # --- MOD 2: AĞIRLIKLI TOPLAM (ADDITIVE WEIGHTED SUM) MODELİ ---
            rate_norm = min(100.0, conn_rate * 1.4)
            scan_metric = max(0.0, (unique_ports - 1) + syn_unanswered * 0.5)
            scan_norm = min(100.0, scan_metric * 6.0)
            final_risk = min(
                100.0,
                0.25 * posture_risk + 0.10 * temporal_risk + 0.30 * rate_norm + 0.35 * scan_norm,
            )
            th_tier1 = max(20.0, 30.0 - sensitivity_shift)
            th_tier2 = max(45.0, 60.0 - sensitivity_shift)
            th_tier3 = max(65.0, 80.0 - sensitivity_shift)
            tier, action = self._tier_from_risk(final_risk, th_tier1, th_tier2, th_tier3)
            t_end = time.perf_counter_ns()
            res = {
                "client_ip": ip,
                "mode": "additive",
                "risk_score": round(final_risk, 2),
                "instant_risk": round(final_risk, 2),
                "dynamic_threshold": round(th_tier3, 2),
                "th_tier1": round(th_tier1, 2),
                "th_tier2": round(th_tier2, 2),
                "th_tier3": round(th_tier3, 2),
                "tier": tier,
                "action": action,
                "violation_count": state["violation_count"],
                "cooldown_weight": 0.0,
                "decision_time_us": round((t_end - t_start) / 1000.0, 2),
                "components": {
                    "posture": round(posture_risk, 1),
                    "temporal": round(temporal_risk, 1),
                    "rate_anomaly": round(rate_norm, 1),
                    "scan_anomaly": round(scan_norm, 1),
                },
            }
            state["last_decision"] = res
            return res

        # --- MOD 2B: SADECE YAPAY ZEKA (SAF ISOLATION FOREST, BAĞLAM / HAFIZA / L7 OLMADAN) ---
        if self.mode == "ml_only":
            if self.ai_engine is None:
                self.ai_engine = HybridAIEngine()
            raw_flow_feats = dict(context_features)
            raw_flow_feats["device_posture_risk"] = 15.0  # Bağlam farkındalığı yok (saf akış ML)
            ai_out = self.ai_engine.evaluate(raw_flow_feats, 12.0, auto_calibrate=False)
            # Saf İzolasyon Ormanı skoru (bağlamsal indirim, On-Off hafızası ve L7 imzası olmadan)
            raw_s = ai_out["iforest_index"]
            pure_if_risk = max(0.0, min(100.0, (raw_s - 0.38) / 0.25 * 100.0))
            final_risk = max(pure_if_risk, ai_out["ai_anomaly_score"] * 0.92)
            th_tier1, th_tier2, th_tier3 = 30.0, 52.0, 74.0
            tier, action = self._tier_from_risk(final_risk, th_tier1, th_tier2, th_tier3)
            t_end = time.perf_counter_ns()
            res = {
                "client_ip": ip,
                "mode": "ml_only",
                "risk_score": round(final_risk, 2),
                "instant_risk": round(final_risk, 2),
                "dynamic_threshold": th_tier3,
                "th_tier1": th_tier1,
                "th_tier2": th_tier2,
                "th_tier3": th_tier3,
                "tier": tier,
                "action": action,
                "violation_count": 0,
                "cooldown_weight": 0.0,
                "ai_anomaly_score": round(final_risk, 2),
                "ai_scale_factor": 1.0,
                "bot_regularity": ai_out["bot_regularity"],
                "iat_cv": ai_out["iat_cv"],
                "decision_time_us": round((t_end - t_start) / 1000.0, 2),
                "components": {
                    "posture": 0.0,
                    "temporal": 0.0,
                    "rate_anomaly": 0.0,
                    "scan_anomaly": 0.0,
                    "ids_alert": 0.0,
                    "ai_anomaly": round(final_risk, 1),
                },
            }
            state["last_decision"] = res
            return res

        # --- MOD 3: UYARLANABİLİR HİBRİT (AI + BULANIK MANTIK + İHLAL CEZASI + SURICATA IDS) ---
        context_subscore = min(100.0, 0.65 * posture_risk + 0.35 * temporal_risk)

        if self.ai_enabled:
            if self.ai_engine is None:
                self.ai_engine = HybridAIEngine()
            ai_out = self.ai_engine.evaluate(
                context_features,
                context_subscore=context_subscore,
                auto_calibrate=self.ai_auto_calibrate,
            )
            scale = ai_out["scale_factor"]
            ai_raw = ai_out["ai_anomaly_score"]
            # Bulanık güven kapısı: normal/meşru burst gürültüsünü (<48) bastırır, gerçek çok değişkenli anomalileri geçirir
            if ai_raw > 48.0:
                conf = min(1.0, (ai_raw - 48.0) / 14.0)
                ai_risk = ai_raw * conf
            else:
                ai_risk = 0.0
            bot_reg = ai_out["bot_regularity"]
            iat_cv_val = ai_out["iat_cv"]
        else:
            scale = 1.0
            ai_raw = 0.0
            ai_risk = 0.0
            bot_reg = 0.0
            iat_cv_val = context_features.get("iat_cv")

        mu_rate_low = trapmf(conn_rate, -1, 0, 8.0 * scale, 15.0 * scale)
        mu_rate_med = trapmf(conn_rate, 10.0 * scale, 18.0 * scale, 35.0 * scale, 50.0 * scale)
        mu_rate_high = trapmf(conn_rate, 40.0 * scale, 60.0 * scale, 1000.0 * scale, 2000.0 * scale)
        rate_anomaly_score = (mu_rate_low * 5.0 + mu_rate_med * 55.0 + mu_rate_high * 95.0) / max(
            0.001, (mu_rate_low + mu_rate_med + mu_rate_high)
        )

        effective_scan_metric = unique_ports + (syn_unanswered * 0.5)
        mu_scan_normal = trapmf(effective_scan_metric, -1, 0, 2, 4)
        mu_scan_suspicious = trapmf(effective_scan_metric, 3, 5, 8, 12)
        mu_scan_attack = trapmf(effective_scan_metric, 9, 14, 1000, 2000)
        scan_anomaly_score = (
            mu_scan_normal * 5.0 + mu_scan_suspicious * 65.0 + mu_scan_attack * 98.0
        ) / max(0.001, (mu_scan_normal + mu_scan_suspicious + mu_scan_attack))

        ids_alert_count = int(context_features.get("ids_alert_count", 0))
        ids_max_sev = int(context_features.get("ids_max_severity", 0))
        ids_last_sig = str(context_features.get("ids_last_signature", ""))
        if self.ids_fusion_enabled and ids_max_sev > 0:
            ids_risk = 96.0 if ids_max_sev == 1 else (78.0 if ids_max_sev == 2 else 45.0)
        else:
            ids_risk = 0.0

        behavioral_peak = max(rate_anomaly_score, scan_anomaly_score, ids_risk, ai_risk)
        instant_risk = min(
            100.0,
            0.30 * context_subscore + 0.70 * behavioral_peak
            if behavioral_peak > 40.0
            else 0.60 * context_subscore + 0.40 * behavioral_peak,
        )
        if self.ids_fusion_enabled and ids_max_sev == 1:
            instant_risk = max(instant_risk, 98.0)
        if self.ai_enabled and ai_risk >= 78.0:
            # Yüksek güvenli çok değişkenli AI bot/anomali tespiti düşük cihaz riskiyle maskelenmez
            instant_risk = max(instant_risk, min(95.0, ai_risk + 6.0))

        # Tekrarlayan İhlal Cezası (On-Off / Aralıklı Saldırı Koruması)
        if self.repeat_offender_enabled:
            if instant_risk >= 62.0:
                state["calm_streak"] = 0
                if not state["in_attack_episode"]:
                    state["in_attack_episode"] = True
                    state["violation_count"] += 1
                    state["last_violation_ts"] = time.time()
            elif instant_risk <= 35.0:
                if state["in_attack_episode"]:
                    state["calm_streak"] += 1
                    if state["calm_streak"] >= 2:
                        state["in_attack_episode"] = False
            else:
                state["calm_streak"] = 0

            v_count = state["violation_count"]
            cooldown_weight = min(0.94, 0.72 + 0.11 * v_count) if v_count > 0 else 0.65
            penalty_shift = min(15.0, v_count * 4.5) if v_count > 1 else 0.0
        else:
            cooldown_weight = 0.65
            penalty_shift = 0.0

        # Asimetrik Güven/Risk Hafızası (EWMA)
        if instant_risk >= state["history_score"]:
            final_risk = 0.80 * instant_risk + 0.20 * state["history_score"]
        else:
            instant_weight = 1.0 - cooldown_weight
            final_risk = instant_weight * instant_risk + cooldown_weight * state["history_score"]
        state["history_score"] = final_risk

        total_shift = sensitivity_shift + penalty_shift
        th_tier1 = max(15.0, 30.0 - total_shift)
        th_tier2 = max(35.0, 60.0 - total_shift)
        th_tier3 = max(55.0, 80.0 - total_shift)

        tier, action = self._tier_from_risk(final_risk, th_tier1, th_tier2, th_tier3)
        t_end = time.perf_counter_ns()

        res = {
            "client_ip": ip,
            "mode": "adaptive",
            "risk_score": round(final_risk, 2),
            "instant_risk": round(instant_risk, 2),
            "dynamic_threshold": round(th_tier3, 2),
            "th_tier1": round(th_tier1, 2),
            "th_tier2": round(th_tier2, 2),
            "th_tier3": round(th_tier3, 2),
            "tier": tier,
            "action": action,
            "violation_count": state["violation_count"],
            "cooldown_weight": round(cooldown_weight, 2),
            "ids_alert_count": ids_alert_count,
            "ids_max_severity": ids_max_sev,
            "ids_last_signature": ids_last_sig,
            "ai_anomaly_score": round(ai_raw, 2),
            "ai_scale_factor": round(scale, 3),
            "bot_regularity": round(bot_reg, 3),
            "iat_cv": iat_cv_val,
            "decision_time_us": round((t_end - t_start) / 1000.0, 2),
            "components": {
                "posture": round(posture_risk, 1),
                "temporal": round(temporal_risk, 1),
                "rate_anomaly": round(rate_anomaly_score, 1),
                "scan_anomaly": round(scan_anomaly_score, 1),
                "ids_alert": round(ids_risk, 1),
                "ai_anomaly": round(ai_risk, 1),
            },
        }
        state["last_decision"] = res
        return res

    def evaluate_all(self, features_by_ip: dict) -> dict:
        """Tüm dinamik IP sözlüğünü bağımsız olarak değerlendirir."""
        return {ip: self.evaluate(feats, client_ip=ip) for ip, feats in features_by_ip.items()}
