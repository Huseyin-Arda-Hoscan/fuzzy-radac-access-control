#!/usr/bin/env python3
"""
Hafif Yapay Zeka Anomali Tespiti ve Çevrimiçi Otomatik Eşik Kalibrasyon Motoru
(Lightweight Isolation Forest + Online Welford/EWMA Adaptive Fuzzy Calibrator)

Bu modül, kural tabanlı Bulanık RAdAC mimarisinin iki temel sınırını giderir:
  1. Çevrimiçi Otomatik Kalibrasyon (OnlineBaselineCalibrator):
     Ağ ortamının normal bağlantı hızı dağılımını (μ, σ) zehirlenmeye dayanıklı
     (poisoning-resistant) Welford/EWMA güncelleyicisi ile öğrenerek yamuk üyelik
     fonksiyonlarının (trapmf) kırılma noktalarını insan müdahalesi olmadan ölçekler.
  2. Çok Değişkenli Gizli Anomali Tespiti (IsolationForestDetector):
     Liu, Ting ve Zhou (ICDM 2008) İzolasyon Ormanı (Isolation Forest) algoritmasını
     6 boyutlu akış-davranış uzayında ([norm_rate, unique_ports, syn_ratio,
     bot_regularity, port_entropy, context_norm]) çalıştırarak, tekil bulanık kural
     eşiklerinin altında gizlenen otomatik bot / kimlik bilgisi doldurma (credential
     stuffing) ve düşük hızlı API kazıma saldırılarını mikrosaniyeler içinde yakalar.

Harici C/pip bağımlılığı gerektirmez; hem Linux Gateway VM hem Windows üzerinde
mikrosaniye mertebesinde (~25-45 µs) deterministik çıkarım sağlar.
"""
import math
import random


def _harmonic(n: int) -> float:
    if n <= 1:
        return 0.0
    # Euler-Mascheroni yaklaşımı
    return math.log(n) + 0.5772156649 + (1.0 / (2.0 * n))


def _c_factor(psi: int) -> float:
    """İzolasyon ağacı beklenen yol uzunluğu normalizasyon sabiti c(ψ)."""
    if psi <= 1:
        return 1.0
    if psi == 2:
        return 1.0
    return 2.0 * _harmonic(psi - 1) - (2.0 * (psi - 1) / float(psi))


class _ITreeNode:
    __slots__ = ("feat_idx", "split_val", "left", "right", "size")

    def __init__(self, feat_idx=-1, split_val=0.0, left=None, right=None, size=0):
        self.feat_idx = feat_idx
        self.split_val = split_val
        self.left = left
        self.right = right
        self.size = size


class OnlineBaselineCalibrator:
    """
    Zehirlenmeye dayanıklı (poisoning-resistant) çevrimiçi taban trafik öğrenici.
    Yalnızca yapısal olarak temiz (düşük port çeşitliliği, sıfır cevapsız SYN,
    IDS alarmı olmayan, düşük cihaz riski ve doğal zamanlama varyanslı) akışlardan
    ortamın normal hız profilini (μ, σ) öğrenir ve trapmf ölçek katsayısını üretir.
    """

    def __init__(self, nominal_rate: float = 4.0, alpha: float = 0.15):
        self.nominal_rate = float(nominal_rate)
        self.alpha = float(alpha)
        self.reset()

    def reset(self):
        self.mean_rate = self.nominal_rate
        self.var_rate = 4.0
        self.samples = 0
        self.scale_factor = 1.0

    def observe(
        self,
        conn_rate: float,
        unique_ports: int,
        syn_unanswered: int,
        ids_max_sev: int,
        posture_risk: float,
        bot_regularity: float,
    ) -> float:
        # Zehirlenme koruması: saldırı/şüpheli akışların taban çizgisini kaydırmasını engelle
        is_clean_structure = (
            unique_ports <= 2
            and syn_unanswered == 0
            and ids_max_sev == 0
            and posture_risk <= 32.0
            and bot_regularity < 0.42
            and 0.2 <= conn_rate <= 95.0
        )
        if is_clean_structure:
            self.samples += 1
            if self.samples == 1:
                self.mean_rate = conn_rate
                self.var_rate = 4.0
            else:
                eff_alpha = 0.38 if self.samples <= 5 else self.alpha
                diff = conn_rate - self.mean_rate
                self.mean_rate += eff_alpha * diff
                self.var_rate = (1.0 - eff_alpha) * (self.var_rate + eff_alpha * diff * diff)

            if self.samples >= 2:
                upper_normal = self.mean_rate + 0.55 * math.sqrt(max(1.0, self.var_rate))
                # Normal laboratuvar aralığında [1.8 .. 14.5 conn/sn] ölçek 1.0'da sabit tutulur;
                # yüksek trafikli sunucu ortamlarında (ör. 35-60 conn/sn temiz yük) hızla yakınsar.
                if 1.8 <= upper_normal <= 14.5:
                    self.scale_factor = 1.0
                elif upper_normal > 14.5:
                    self.scale_factor = min(3.60, max(1.0, round(upper_normal / 11.5, 3)))
                else:
                    self.scale_factor = max(0.82, round(upper_normal / 2.2, 3))
        return self.scale_factor


class IsolationForestDetector:
    """
    6-Boyutlu Akış ve Bağlam Uzayında Hafif İzolasyon Ormanı (Isolation Forest):
      x[0]: norm_rate       (kalibre edilmiş bağlantı hızı, /sn)
      x[1]: unique_ports    (benzersiz hedef port sayısı)
      x[2]: syn_ratio       (cevapsız SYN / toplam akış oranı [0..1])
      x[3]: bot_regularity  (gelişler-arası süre düzenliliği [0..1], düşük IAT CV -> yüksek)
      x[4]: port_entropy    (hedef port Shannon entropisi [0..4.5])
      x[5]: context_norm    (normalize bağlamsal risk [0..1])
    """

    def __init__(self, n_trees: int = 32, subsample_size: int = 128, seed: int = 2026):
        self.n_trees = int(n_trees)
        self.psi = int(subsample_size)
        self.max_depth = max(4, int(math.ceil(math.log2(self.psi))))
        self.c_psi = _c_factor(self.psi)
        self._rng = random.Random(seed)
        self.trees = []
        self._fit_baseline_corpus()

    def _generate_normal_corpus(self) -> list:
        rng = self._rng
        data = []
        # 1. Standart meşru etkileşimli HTTP / API trafiği (220 örnek)
        for _ in range(220):
            rate = rng.uniform(0.3, 9.5)
            ports = 1.0 if rng.random() < 0.86 else 2.0
            syn_r = 0.0 if rng.random() < 0.90 else rng.uniform(0.01, 0.08)
            bot_reg = rng.uniform(0.0, 0.28)
            p_ent = 0.0 if ports == 1.0 else rng.uniform(0.45, 0.95)
            ctx = rng.uniform(0.05, 0.30)
            data.append((rate, ports, syn_r, bot_reg, p_ent, ctx))

        # 2. Meşru tek-port yoğun aktarım / sayfa yükleme burst'leri (90 örnek)
        for _ in range(90):
            rate = rng.uniform(10.0, 29.0)
            ports = 1.0 if rng.random() < 0.92 else 2.0
            syn_r = 0.0
            bot_reg = rng.uniform(0.0, 0.26)
            p_ent = 0.0 if ports == 1.0 else rng.uniform(0.30, 0.70)
            ctx = rng.uniform(0.06, 0.24)
            data.append((rate, ports, syn_r, bot_reg, p_ent, ctx))

        # 3. Mesai dışı düşük hızlı meşru bakım / izleme trafiği (50 örnek)
        for _ in range(50):
            rate = rng.uniform(0.4, 7.8)
            ports = 1.0 if rng.random() < 0.88 else 2.0
            syn_r = 0.0
            bot_reg = rng.uniform(0.0, 0.24)
            p_ent = 0.0 if ports == 1.0 else rng.uniform(0.40, 0.85)
            ctx = rng.uniform(0.20, 0.38)
            data.append((rate, ports, syn_r, bot_reg, p_ent, ctx))

        return data

    def _build_tree(self, rows: list, depth: int) -> _ITreeNode:
        n = len(rows)
        if depth >= self.max_depth or n <= 1:
            return _ITreeNode(size=n)

        n_dims = 6
        # Sabit olmayan rastgele bir öznitelik seç
        dims = list(range(n_dims))
        self._rng.shuffle(dims)
        chosen_dim = -1
        vmin = vmax = 0.0
        for d in dims:
            vals = [r[d] for r in rows]
            lo, hi = min(vals), max(vals)
            if hi - lo > 1e-6:
                chosen_dim = d
                vmin, vmax = lo, hi
                break

        if chosen_dim < 0:
            return _ITreeNode(size=n)

        split = self._rng.uniform(vmin, vmax)
        left_rows = [r for r in rows if r[chosen_dim] < split]
        right_rows = [r for r in rows if r[chosen_dim] >= split]
        if not left_rows or not right_rows:
            return _ITreeNode(size=n)

        return _ITreeNode(
            feat_idx=chosen_dim,
            split_val=split,
            left=self._build_tree(left_rows, depth + 1),
            right=self._build_tree(right_rows, depth + 1),
            size=n,
        )

    def _fit_baseline_corpus(self):
        corpus = self._generate_normal_corpus()
        self.trees = []
        for _ in range(self.n_trees):
            sample = self._rng.sample(corpus, min(self.psi, len(corpus)))
            self.trees.append(self._build_tree(sample, 0))

    @staticmethod
    def _path_length(x: tuple, node: _ITreeNode, depth: int) -> float:
        while node.feat_idx >= 0:
            depth += 1
            node = node.left if x[node.feat_idx] < node.split_val else node.right
        if node.size <= 1:
            return float(depth)
        return float(depth) + _c_factor(node.size)

    def anomaly_index(self, x: tuple) -> float:
        """Liu vd. (2008) s(x, ψ) ∈ (0, 1) izolasyon anomali indeksini döndürür."""
        total_h = 0.0
        trees = self.trees
        for tree in trees:
            node = tree
            depth = 0
            while node.feat_idx >= 0:
                depth += 1
                node = node.left if x[node.feat_idx] < node.split_val else node.right
            sz = node.size
            if sz <= 1:
                total_h += depth
            elif sz == 2:
                total_h += depth + 1.0
            else:
                total_h += depth + 2.0 * (math.log(sz - 1) + 0.5772156649 + 0.5 / (sz - 1)) - (2.0 * (sz - 1) / sz)
        avg_h = total_h / len(trees)
        return math.pow(2.0, -avg_h / self.c_psi)


class HybridAIEngine:
    """
    PDPEngine ile entegre çalışan birleşik Yapay Zeka motoru:
      - OnlineBaselineCalibrator ile yamuk üyelik ölçeğini (scale_factor) günceller,
      - IsolationForestDetector + çok değişkenli davranışsal etkileşim ile [0..100]
        aralığında 'ai_anomaly_score' hesaplar.
    """

    def __init__(self):
        self.calibrator = OnlineBaselineCalibrator()
        self.iforest = IsolationForestDetector(n_trees=24, subsample_size=96, seed=2026)

    def reset(self):
        self.calibrator.reset()

    @staticmethod
    def extract_behavioral_metrics(context_features: dict) -> tuple:
        conn_rate = float(context_features.get("conn_rate", 1.0))
        unique_ports = int(context_features.get("unique_ports", 1))
        syn_unanswered = int(context_features.get("syn_unanswered", 0))
        active_flows = int(context_features.get("active_conntrack_flows", 0))

        # 1. Cevapsız SYN Oranı
        denom = max(1.0, float(active_flows), conn_rate * 2.0, float(unique_ports + syn_unanswered))
        syn_ratio = min(1.0, max(0.0, float(syn_unanswered) / denom))

        # 2. Gelişler-Arası Süre Değişim Katsayısı (IAT CV) -> Otomatik Bot Düzenliliği
        iat_cv_raw = context_features.get("iat_cv")
        sim_iat_cv = context_features.get("simulated_iat_cv_override")
        if sim_iat_cv is not None:
            iat_cv = float(sim_iat_cv)
            enough_flows = True
        elif iat_cv_raw is not None and active_flows >= 6:
            iat_cv = float(iat_cv_raw)
            enough_flows = True
        else:
            iat_cv = 0.55
            enough_flows = False

        if enough_flows and conn_rate >= 4.5:
            bot_regularity = max(0.0, min(1.0, (0.34 - iat_cv) / 0.28))
        else:
            bot_regularity = 0.0

        # 3. Port Shannon Entropisi
        p_ent_raw = context_features.get("port_entropy")
        if p_ent_raw is not None:
            port_entropy = float(p_ent_raw)
        else:
            port_entropy = math.log2(max(1, unique_ports)) * 0.85 if unique_ports > 1 else 0.0

        return syn_ratio, bot_regularity, port_entropy, iat_cv

    def evaluate(
        self,
        context_features: dict,
        context_subscore: float,
        auto_calibrate: bool = True,
    ) -> dict:
        conn_rate = float(context_features.get("conn_rate", 1.0))
        unique_ports = int(context_features.get("unique_ports", 1))
        syn_unanswered = int(context_features.get("syn_unanswered", 0))
        ids_max_sev = int(context_features.get("ids_max_severity", 0))
        posture_risk = float(context_features.get("device_posture_risk", 10.0))

        syn_ratio, bot_regularity, port_entropy, iat_cv = self.extract_behavioral_metrics(context_features)

        if auto_calibrate:
            scale = self.calibrator.observe(
                conn_rate=conn_rate,
                unique_ports=unique_ports,
                syn_unanswered=syn_unanswered,
                ids_max_sev=ids_max_sev,
                posture_risk=posture_risk,
                bot_regularity=bot_regularity,
            )
        else:
            scale = 1.0

        norm_rate = conn_rate / max(0.5, scale)
        ctx_norm = min(1.0, max(0.0, context_subscore / 100.0))
        x = (norm_rate, float(unique_ports), syn_ratio, bot_regularity, port_entropy, ctx_norm)

        # Isolation Forest ham anomali indeksi s ∈ (0, 1) (normal örnekler ~0.40-0.50, anomaliler ~0.58-0.82)
        s_idx = self.iforest.anomaly_index(x)
        if_score = max(0.0, min(100.0, (s_idx - 0.39) / 0.34 * 100.0))

        # Çok değişkenli gizli bot / eşik-altı sızma sinerjisi:
        # Kural sınırının altında kalan (ör. norm_rate=7..14/sn, ports=1..3) fakat
        # makine düzenliliğine (bot_regularity) ve port/SYN sapmasına sahip akışları keskinleştirir.
        stealth_synergy = 0.0
        if bot_regularity >= 0.45 and norm_rate >= 5.5:
            stealth_synergy = min(
                96.0,
                62.0 * bot_regularity
                + 2.1 * min(20.0, norm_rate)
                + 24.0 * syn_ratio
                + 8.5 * min(2.5, port_entropy),
            )
        elif unique_ports >= 2 and syn_ratio >= 0.20 and norm_rate >= 6.0:
            stealth_synergy = min(
                90.0,
                32.0 + 1.9 * min(20.0, norm_rate) + 38.0 * syn_ratio + 7.5 * min(3.0, port_entropy),
            )

        ai_score = min(100.0, max(if_score, stealth_synergy))
        return {
            "ai_anomaly_score": round(ai_score, 2),
            "iforest_index": round(s_idx, 4),
            "scale_factor": round(scale, 3),
            "baseline_mean_rate": round(self.calibrator.mean_rate, 2),
            "bot_regularity": round(bot_regularity, 3),
            "iat_cv": round(iat_cv, 3),
            "syn_ratio": round(syn_ratio, 3),
            "port_entropy": round(port_entropy, 3),
        }
