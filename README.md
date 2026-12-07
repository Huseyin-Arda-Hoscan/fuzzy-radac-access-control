# AI-Assisted Fuzzy-RAdAC + Asynchronous Suricata L7 IDS: Adaptive Linux Network Firewall

> **İkili Yapay Zeka, Çevrimiçi Kalibrasyonlu Bulanık RAdAC ve Asenkron Suricata Katman-7 IDS Entegrasyonlu Uyarlanabilir Linux Ağ Güvenlik Duvarı**  
> A real-time **Risk-Adaptable Access Control (RAdAC)** Linux kernel gateway (`nf_conntrack`, `iptables`, `tc HTB`) unifying **Online-Calibrated Trapezoidal Fuzzy Logic**, **Asymmetric Repeat-Offender (`On-Off`) Memory**, a **Lightweight Dual-AI Engine (24-Tree Supervised Random Forest + Tail-Calibrated Unsupervised Isolation Forest)**, **Non-Blocking Asynchronous Suricata 6.0.4 Layer-7 IDS**, and an interactive **Desktop Security Operations & 7-Test Lab Console**.

[![Python](https://img.shields.io/badge/Python-3.10%2B-2563EB.svg)](#)
[![AI](https://img.shields.io/badge/Dual--AI-24--Tree%20RF%20%2B%20Isolation%20Forest-10B981.svg)](#tr-ai)
[![IDS](https://img.shields.io/badge/Layer--7%20IDS-Suricata%206.0.4%20Async%20EVE-6D28D9.svg)](#tr-mimari)
[![Kernel](https://img.shields.io/badge/Linux%20PEP-nf__conntrack%20%7C%20iptables%20%7C%20tc%20HTB-15803D.svg)](#tr-mimari)
[![Datasets](https://img.shields.io/badge/Validated-3--VM%20Live%20%2B%206%20Public%20Datasets%20(685k%2B%20Flows)-D97706.svg)](#tr-sonuclar)

**Dil Seçimi / Language:** [🇹🇷 Türkçe Dokümantasyon](#tr) | [🇬🇧 English Documentation](#en)

| Canlı Güvenlik Duvarı & AI/IDS Konsolu / Live Firewall & AI/IDS Console | 7 Testlik Deney Alanı & Dahili CSV Çizici / 7-Test Lab & CSV Plotter |
| :---: | :---: |
| ![Firewall Console](results/evidence_gui_firewall.png) | ![7-Test Lab](results/evidence_gui_lab.png) |

---

<a id="tr"></a>

## 🇹🇷 Türkçe Dokümantasyon

### İçindekiler
1. [Proje Özeti ve Çözdüğü Sorun](#tr-ozet)
2. [Yapay Zeka (İkili AI + Çevrimiçi Kalibrasyon) Entegrasyonu](#tr-ai)
3. [Nasıl İndirilir ve Çalıştırılır? (3 Çalışma Modu)](#tr-kurulum)
4. [Program İle Neler Yapabilirsiniz? (Özellik Rehberi)](#tr-kullanim)
5. [Sistem Mimarisi ve 4 Kademeli Yaptırım Modeli](#tr-mimari)
6. [Klasör ve Dosya Yapısı](#tr-klasor)
7. [Deneysel Sonuçlar (Canlı 3-VM Test 1–7 & 6 Gerçek Veri Seti)](#tr-sonuclar)
8. [Veri Setleri ve Akademik Kaynakça](#tr-kaynakca)

---

<a id="tr-ozet"></a>

### 1. Proje Özeti ve Çözdüğü Sorun

Geleneksel güvenlik duvarları ve statik erişim kontrol listeleri (`ACL`, `802.1X NAC`), doğrulama kararını yalnızca oturum başlangıcında bir kez verir. Oturum ortasında başlatılan **düşük hızlı (*low-and-slow*) port taramaları**, **aralıklı (*on-off*) saldırılar**, açık web portlarına yapılan **gizli bot / kimlik bilgisi doldurma (*credential stuffing*)** denemeleri ve **Katman-7 *SQL Injection / Path Traversal*** saldırıları statik kuralları kolayca atlatır. Sabit eşikli bulanık mantık modelleri farklı ağ yoğunluklarına taşındığında yüksek yanlış pozitif üretirken, derin öğrenme tabanlı ağ güvenliği yaklaşımları ise gerçek zamanlı ağ geçitlerinde yüksek gecikme maliyetine (`~83 ms`) yol açmaktadır.

Bu proje, denetim derinliği ile ağ hızını Linux çekirdeğinde tek çatı altında birleştiren uçtan uca bir **Hibrit Yapay Zeka + Bulanık RAdAC + Asenkron Suricata IDS** güvenlik duvarı platformudur:
- **Katman-3/4 Çekirdek Telemetrisi (`nf_conntrack`):** Her dinamik IP için bağlantı hızı, benzersiz hedef port sayısı, cevapsız `SYN`, hedef port Shannon entropisi ($H_{\text{port}}$) ve istekler-arası gürbüz zamanlama değişim katsayısını (`IAT_CV`) gerçek zamanlı çıkarır.
- **Çevrimiçi Kalibrasyonlu Yamuk Bulanık Mantık (`trapmf`):** Zehirlenmeye dayanıklı Welford/EWMA kalibratörü ile ağın normal bağlantı hızını öğrenip eşik sınırlarını ($\kappa$) otomatik ölçekler.
- **Tekrarlayan İhlal Cezalı *On-Off* Hafızası:** Aralıklı saldırganlarda soğuma süresini uzatır ($w_{\text{cd}}: 0{,}65 \to 0{,}94$) ve karantina eşiğini dinamik daraltır ($80{,}0 \to 58{,}25$).
- **İkili Hafif Yapay Zeka Motoru:** Bilinen/yapısal saldırılar için **24 ağaçlı denetimli Random Forest**, eğitimde görülmemiş **sıfır-gün (*zero-day*)** ve eşik-altı gizli bot anomalileri için **kuyruk kalibreli denetimsiz Isolation Forest** kullanır (`149,92 µs` tek-IP karar süresi).
- **Bloklamayan Asenkron Suricata 6.0.4 L7 IDS:** Ağ trafiğini kuyrukta bekletmeden kopya akıştan (`af-packet`) inceler; `radac-eve.json` uyarılarını arka plan iş parçacığı ile PDP’ye aktararak HTTP RTT’yi artırmadan (`3,76 ms`) Katman-7 saldırılarını karantinaya alır.
- **4 Kademeli Linux Çekirdek Yaptırımı (`iptables` + `tc HTB`):** `ALLOW`, `256 kbit/s` hız sınırlama, hassas port kısıtlama (`8080, 22, 9000`) ve tam IP karantinası (`DROP`).

---

<a id="tr-ai"></a>

### 2. Yapay Zeka (İkili AI + Çevrimiçi Kalibrasyon) Entegrasyonu

[`gateway_engine/ai_engine.py`](gateway_engine/ai_engine.py) modülü, Linux ağ geçidi sanal makinesinde **sıfır harici C/pip bağımlılığıyla** (saf Python `3.10+`) mikrosaniye hızında çalışır ve iki kritik sınırı ortadan kaldırır:

1. **Çevrimiçi Otomatik Eşik Kalibrasyonu (`OnlineBaselineCalibrator`):**  
   Port taraması, cevapsız SYN, robotik zamanlama ve IDS alarmı içermeyen normal yapılı akışlardan ortamın ortalama hızını ($\bar{r}$) ve varyansını ($\sigma_r^2$) öğrenerek yamuk bulanık eşiklerin ölçek katsayısını ($\kappa$) günceller. Yoğun meşru sunucu yükünde (`46 bağlantı/sn`) sabit kural modelinin `%100,0` yanlış kısıtlamasını **`%0,0`**’a indirir ($\kappa: 1{,}0 \to 3{,}6$).
2. **İkili Yapay Zeka Füzyonu (Denetimli 24-Ağaç Random Forest + Denetimsiz Isolation Forest):**  
   - **Denetimsiz Isolation Forest (`24` ağaç, 6 boyutlu davranış uzayı):** Eşik altında gizlenen periyodik bot / *credential stuffing* saldırılarını (`IAT_CV`) ve eğitimde hiç yer almayan sıfır-gün alt-saldırılarını (*NSL-KDD KDDTest+*) yakalar.
   - **Denetimli 24-Ağaç Random Forest (`max_depth=10`):** Çoklu gerçek veri setlerindeki düşük hızlı uygulama katmanı (*CIC-WebAttacks*), *Exploits*, *Mirai* ve *5G SlowrateDoS* gibi yapısal saldırıları akış başına `0,76–2,33 µs` sürede sınıflandırır.

---

<a id="tr-kurulum"></a>

### 3. Nasıl İndirilir ve Çalıştırılır? (3 Çalışma Modu)

#### Adım 1 — Depoyu İndirin ve Python Bağımlılıklarını Kurun

```bash
git clone https://github.com/Huseyin-Arda-Hoscan/fuzzy-radac-access-control.git
cd fuzzy-radac-access-control
pip install -r requirements.txt
```

> **Gereksinimler:** Python `3.10+` (`tkinter` standart kurulumla gelir; grafikler ve 6 veri seti kıyaslamaları için `matplotlib`, `numpy`, `pillow`, `pandas` ve `scikit-learn` `requirements.txt` ile kurulur).

#### Mod A — Sanal Makine Olmadan Anında Deneme (Yerel Emülasyon Modu)
VMware veya Vagrant olmadan tüm arayüzü, AI/IDS anahtarlarını, `L7 SQLi` / `Gizli Bot` simülasyonlarını, **7 deneyi** ve dahili CSV çiziciyi anında çalıştırabilirsiniz:

```bash
python pycharm_demo/guvenlik_merkezi_client.py
```

#### Mod B — Tam 3 Sanal Makineli Gerçek Linux Çekirdeği + Suricata Test Ortamı

```bash
# 3 Ubuntu 22.04 sanal makinesini (client, gateway, server) kurar ve başlatır
vagrant up --provider=vmware_desktop

# Masaüstü Güvenlik Merkezi İstemcisini başlatır (otomatik olarak canlı 3-VM ortamına bağlanır)
python pycharm_demo/guvenlik_merkezi_client.py
```

#### Mod C — Yapay Zeka ve 6 Gerçek Veri Seti Kıyaslama Betikleri

```bash
# Canlı 3-VM Test 7 + 150 oturum + Gateway VM 1-100 IP AI ölçeklenebilirlik kıyaslaması
python experiments/ai_benchmark.py

# 6 Bağımsız Gerçek GitHub Veri Seti (N=5 tekrar, 30.000 oturum, sıfır sızıntı)
python experiments/multi_dataset_benchmark.py
```

---

<a id="tr-kullanim"></a>

### 4. Program İle Neler Yapabilirsiniz? (Özellik Rehberi)

1. **Canlı Karar Motoru ve Modül Anahtarları:** Çalışma anında `Statik (NAC)`, `Bradatsch Additive` ve `Hibrit (Fuzzy RAdAC)` modları arasında geçiş yapabilir; **`Tekrarlayan İhlal Cezası (On-Off)`**, **`Dinamik Eşik`**, **`IDS Füzyonu (Suricata)`** ve **`AI Anomali & Kalibrasyon`** bileşenlerini ayrı ayrı açıp kapatabilirsiniz.
2. **Dinamik Çoklu-IP Güvenlik Duvarı Yönetimi:** Çalışma anında yeni IP tanımlama, manuel `DROP`, `Whitelist (ACCEPT)`, `tc HTB` hız sınırlama, port engelleme ve canlı `iptables / tc` izleme.
3. **Canlı L4 / L7 / AI Gizli Bot Simülatörü:** `Normal Trafik`, `Port Taraması`, **`L7 SQLi`** ve **`Gizli Bot`** butonlarıyla gerçek zamanlı saldırı enjekte edip risk/eşik eğrilerini anlık takip edebilirsiniz.
4. **Deney Alanı (7 Otomatik Senaryo) ve Dahili CSV Grafik Çizici:**
   - **Test 1:** Aralıklı (*On-Off*) Saldırı ve Tekrarlayan İhlal Cezası
   - **Test 2:** Üçlü Algoritma Kıyaslaması (*Statik vs. Additive vs. Hibrit Fuzzy*)
   - **Test 3:** Düşük Hızlı ve Sinsi (*Low-and-Slow*) Port Taraması
   - **Test 4:** `iperf3` Yükü Altında Çoklu Dinamik IP İzolasyonu
   - **Test 5:** Kademeli Toparlanma / Soğuma (*Cooldown*) Eğrisi
   - **Test 6:** *Sadece Fuzzy vs. Inline `NFQUEUE` IPS vs. Asenkron Suricata IDS + Fuzzy*
   - **Test 7:** *Yapay Zeka (Isolation Forest + Çevrimiçi Eşik Kalibrasyonu) Hibrit Değerlendirmesi*

---

<a id="tr-mimari"></a>

### 5. Sistem Mimarisi ve 4 Kademeli Yaptırım Modeli

```mermaid
flowchart LR
    C["VM 1: client<br/>192.168.50.10..x<br/>(HTTP, iperf3, Port Scan, L7 SQLi & Evasive Bot)"]
    subgraph GW["VM 2: gateway (Ubuntu 22.04 — REST API :9999)"]
        PIP["PIP: nf_conntrack (-E NEW, IAT_CV, H_port)<br/>+ Async Suricata 6.0.4 EVE-JSON"]
        PDP["PDP: İkili AI (RF + IForest) + Oto-Kalibre<br/>Yamuk Bulanık RAdAC + On-Off Hafızası"]
        PEP["PEP: Linux iptables<br/>+ IP Bazlı tc HTB (4 Kademe)"]
        PIP --> PDP --> PEP
    end
    S["VM 3: server<br/>192.168.60.20/24<br/>Port 80 (Web) | Port 8080 (API) | iperf3"]
    GUI["Masaüstü Güvenlik İstemcisi<br/>client_app/firewall_client_gui.py<br/>Canlı Kontrol + 7 Test + CSV Çizici"]

    C -- "eth1 (192.168.50.0/24)" --> GW
    GW -- "FORWARD + tc HTB (192.168.60.0/24)" --> S
    GUI -- "SSH / HTTP REST :9999" --> GW
```

| Risk Kademesi | Eşik Koşulu (`RS`: Risk Skoru) | Çekirdek Yaptırımı (`iptables PEP_ENFORCE` + `tc HTB`) |
| :--- | :--- | :--- |
| **`TIER_0_ALLOW`** | `RS(t) <= Th1` | Tam erişim (`ACCEPT`), hız kısıtlaması yok |
| **`TIER_1_RATELIMIT`** | `Th1 < RS(t) <= Th2` | IP bazlı `tc HTB 256 kbit/s` hız sınırlama + `15/sn` paket sınırı |
| **`TIER_2_RESTRICT`** | `Th2 < RS(t) <= Th3` | Duyarlı portları (`8080, 22, 9000`) `REJECT`; Port `80` için `128 kbit/s` |
| **`TIER_3_QUARANTINE`** | `RS(t) > Th3` (veya `IDS Sev-1`) | Kaynak IP tam karantina (`iptables DROP`) + kalıcı ihlal sayacı artışı |

---

<a id="tr-klasor"></a>

### 6. Klasör ve Dosya Yapısı

```text
.
├── pycharm_demo/
│   ├── guvenlik_merkezi_client.py      # Tek tık Masaüstü Güvenlik & Deney İstemcisi başlatıcısı
│   ├── 1_sunucu_baslat.py              # CLI Adım 1: Hedef sunucu başlatıcı
│   ├── 2_gateway_baslat.py             # CLI Adım 2: Gateway PIP-PDP-PEP terminal izleyicisi
│   └── 3_istemci_canli_demo.py         # CLI Adım 3: Otomatik terminal saldırı/savunma demosu
├── client_app/
│   ├── firewall_client_gui.py          # Tkinter + Matplotlib Konsol (AI + IDS anahtarları & 7 Test)
│   └── csv_plotter.py                  # Test 1-7 ve 6 veri seti CSV dosyalarını çizen dahili çizici
├── gateway_engine/
│   ├── ai_engine.py                    # Hafif Isolation Forest + Çevrimiçi Welford/EWMA Kalibratör
│   ├── gateway_service.py              # Çoklu-IP 0.5 sn kapalı çevrim denetleyici + Port 9999 REST API
│   ├── pip_collector.py                # nf_conntrack (-E NEW, IAT_CV, H_port) + Async Suricata EVE-JSON
│   ├── pdp_engine.py                   # Statik / Additive / ML-Only / Hibrit AI+Bulanık+On-Off+IDS PDP
│   ├── pep_enforcer.py                 # IP bazlı iptables PEP_ENFORCE + tc HTB trafik şekillendirici
│   ├── radac_ids.rules                 # Özel Katman-7 Suricata imzaları (SQLi, UNION, Traversal, cmd=)
│   ├── radac_suricata.yaml             # Düşük bellekli (autofp, 16 MB) Suricata 6.0.4 yapılandırması
│   └── controller_daemon.py            # Bağımsız CSV kaydedici gateway servisi
├── experiments/
│   ├── lab_orchestrator.py             # Paralel VM başlatıcı, VMBridge, LocalBackend ve 7 Test koşucusu
│   ├── dynamic_probe.py                # Çoklu-IP HTTP, port tarama, iperf3, L7 SQLi ve evasive-bot probu
│   ├── ai_benchmark.py                 # 150 oturum + Canlı 3-VM Test 7 + Gateway 1-100 IP AI ölçümü
│   ├── github_dataset_benchmark.py     # CIC-IDS2017 & UNSW-NB15 gerçek veri seti kıyaslama betiği
│   ├── multi_dataset_benchmark.py      # 6 bağımsız GitHub veri seti (N=5 tekrar, 30.000 oturum) betiği
│   ├── article_experiments.py          # Temel 4 istatistiksel veri seti üreticisi
│   ├── client_traffic_runner.py        # Temel Senaryo 1–3 trafik üreteci
│   └── plot_results.py                 # Temel Senaryo 1–3 grafik oluşturucusu
├── server_app/target_server.py         # Port 80 (Web) ve Port 8080 (Hassas API) hedef sunucusu
├── setup/                              # client, gateway (Suricata dahil) ve server kurulum betikleri
├── requirements.txt                    # Python bağımlılıkları
├── Vagrantfile                         # 3 sanal makineli izole ağ topolojisi tanımı
└── results/                            # Tüm deney CSV, JSON ve yüksek çözünürlüklü PNG çıktıları
```

---

<a id="tr-sonuclar"></a>

### 7. Deneysel Sonuçlar Özeti

#### A) Canlı 3-VM Linux Çekirdeği Ölçümleri (Test 1–7 & Ölçeklenebilirlik)

| Deney / Senaryo | Öne Çıkan Nicel Bulgular | Çıktı Dosyası |
| :--- | :--- | :--- |
| **Test 1–3 (Port Tarama & On-Off)** | Sızdırılan port sayısı Statik ACL’ye göre **`15,0 → 2,0` (`-%86,7`)** azaldı; *On-Off* kapsama **`%60,0 → %90,0`**’a yükseldi. | `results/test1..3_*.csv` |
| **Test 4 (Çoklu-IP `iperf3` İzolasyonu)** | Saldırgan `192.168.50.12` **`0,0 Mbps`**’e düşerken masum `192.168.50.11` **`~305,6 Mbps`** hızını kesintisiz korudu. | `results/test4_multi_ip_isolation.csv` |
| **Test 6 (Asenkron Suricata L7 IDS)** | Inline `NFQUEUE` IPS **`7,01 ms`** HTTP RTT (`16,44 ms` döngü) üretirken, **Asenkron Suricata IDS + Fuzzy** **`3,76 ms`** HTTP RTT (`13,23 ms` döngü, `44,7 MB` RAM) ile **`%75,0`** L7 karantina sağladı. | [`test6_ids_ips_hybrid.csv`](results/test6_ids_ips_hybrid.csv) |
| **Test 7 (Canlı Gizli Bot & Kalibrasyon)** | Gizli bot engelleme **`%50,0 → %89,6`** (`TIER_3_QUARANTINE`); yoğun meşru sunucu yükünde (`46 bağlantı/sn`) yanlış kısıtlama **`%100,0 → %0,0`** ($\kappa: 1{,}0 \to 3{,}6$). | [`test7_ai_hybrid_evaluation.csv`](results/test7_ai_hybrid_evaluation.csv) |
| **Gateway VM (`1 vCPU`, `705 MB RAM`) Ölçeklenebilirlik** | Tek-IP Hibrit AI+Fuzzy+IDS karar süresi **`149,92 µs` (`0,15 ms`)** (*Alayed vd., 2026 `83 ms`*’ye göre **~550 kat hızlı**). `100` eşzamanlı IP’de tam `PIP+AI-PDP` döngüsü **`46,59 ms`**, bellek tüketimi **`11,78 MB` RSS**. | [`article_ai_scalability.csv`](results/article_ai_scalability.csv) |

![Test 7 AI Hybrid Evaluation](results/test7_ai_hybrid_evaluation.png)
![AI Benchmark & 100-IP Scalability](results/makale5_ai_hybrid_benchmark.png)

#### B) 6 Bağımsız Gerçek GitHub Veri Seti Karşılaştırması (`>685.000` Akış, `N = 5` Tekrar, `30.000` Oturum)
> **Sıfır Veri Sızıntısı (*Zero-Leakage*) Protokolü:** Ezberlemeyi önlemek için tüm kimlik ve sıra sütunları (`Flow_ID`, `Src_IP`, `Dst_IP`, `Timestamp`, `Seq`, `id`) çıkarılmış; *UNSW-NB15* ve *NSL-KDD*’de resmi `Train`/`Test` ayrımı korunmuştur. 24 ağaçlı Random Forest akış başına ortalama **`0,76–2,33 µs`** sürede karar üretmektedir.  
> Sonuç dosyaları: [`github_6datasets_summary.csv`](results/github_6datasets_summary.csv) | [`github_6datasets_multiseed_runs.csv`](results/github_6datasets_multiseed_runs.csv) | [`github_6datasets_summary.json`](results/github_6datasets_summary.json)

| Mimari / Model | Makro Doğruluk (%) | Makro F1 (%) | Makro FPR (%) *(Düşük = İyi)* | Makro On-Off Koruma (%) |
| :--- | :---: | :---: | :---: | :---: |
| **1. Statik ACL** | 50.0 | 0.0 | 0.0 | 0.0 |
| **2. Bradatsch Additive (2024)** | 52.8 | 16.8 | 6.1 | 37.7 |
| **3. Sabit Kural Tabanlı Fuzzy** | 45.4 | 47.3 | 72.6 | 81.9 |
| **4. Denetimsiz IForest + Fuzzy** | 63.1 | 53.5 | 21.0 | 76.4 |
| **5. Sadece ML (24-Ağaç RF)** | 85.1 | 85.8 | 22.1 | 42.9 |
| **6. Geliştirilen Hibrit (İkili AI + Oto-Kalibre Fuzzy RAdAC)** | **87.5** | **88.0** | **18.4** | **95.7** |

| Veri Seti (Alan & Toplam Akış) | Sabit Kural Fuzzy (F1 / FPR) | Denetimsiz IForest+Fuzzy (F1 / FPR) | Sadece ML: 24-Ağaç RF (F1 / FPR / On-Off) | **Geliştirilen Hibrit AI+Fuzzy (F1 / FPR / On-Off)** |
| :--- | :---: | :---: | :---: | :---: |
| **CIC-IDS2017** *(LAN/Bulut, 56.661)* | `60.4±0.9` / `95.6%` | `57.7±2.3` / `18.1%` | `95.6±1.0` / `9.1%` / `43.8%` | **`95.6±1.4` / `9.2%` / `99.9%`** |
| **CIC-WebAttacks** *(L7 Web, 170.366)* | `43.1±1.5` / `95.5%` | `19.4±12.1` / `17.8%` | `99.8±0.2` / `0.4%` / `44.2%` | **`97.7±0.6` / `4.7%` / `99.9%`** |
| **UNSW-NB15** *(Omurga, 257.673)* | `65.5±0.4` / `94.9%` | `60.3±4.0` / `28.5%` | `76.2±0.8` / `62.5%` / `51.6%` | **`81.2±1.0` / `46.2%` / `99.3%`** |
| **NSL-KDD** *(Sıfır-Gün KDDTest+, 148.517)* | `48.5±1.0` / `49.4%` | `71.2±1.7` / `14.0%` | `63.2±2.4` / `14.5%` / `25.6%` | **`69.2±2.0` / `14.6%` / `75.3%`** |
| **IoTID20** *(Akıllı Ev/IoT, 31.289)* | `66.0±0.2` / `100.0%` | `72.8±8.2` / `25.9%` | `86.2±1.6` / `32.2%` / `46.7%` | **`87.0±1.7` / `29.8%` / `100.0%`** |
| **5G-NIDD** *(Gerçek 5G, 48.636)* | `0.0±0.0` / `0.1%` | `39.6±4.0` / `21.5%` | `93.7±2.0` / `13.6%` / `45.7%` | **`97.0±1.1` / `6.2%` / `99.8%`** |

![6 Independent Real-World Datasets Comparison](results/github_6datasets_comparison.png)

---

<a id="tr-kaynakca"></a>

### 8. Veri Setleri ve Akademik Kaynakça

#### Kullanılan Açık Veri Setleri (GitHub & Akademik Kaynaklar)
> *Not: Büyük boyutlu ham CSV dosyaları `.gitignore` ile `datasets_github/` altında depo dışında tutulmuştur; aşağıdaki bağlantılardan indirilerek `experiments/multi_dataset_benchmark.py` doğrudan yeniden çalıştırılabilir.*

| Veri Seti | Akış Sayısı | Sınıflar | GitHub Kaynağı | Akademik Referans |
| :--- | :---: | :--- | :--- | :--- |
| **CIC-IDS2017** | `56.661` | 7 sınıf (*BENIGN, DoS, PortScan, BruteForce, WebAttack, Bot, Infiltration*) | [Western-OC2-Lab/Intrusion-Detection-System-Using-Machine-Learning](https://github.com/Western-OC2-Lab/Intrusion-Detection-System-Using-Machine-Learning) | Sharafaldin vd. (ICISSP, 2018) `[14]` |
| **CIC-WebAttacks** | `170.366` | 4 sınıf (*BENIGN, Web BruteForce, XSS, SQLi*) | [RamKansal/IoT-Botnet-DDoS](https://github.com/RamKansal/IoT-Botnet-DDoS) (`Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv`) | Sharafaldin vd. (ICISSP, 2018) `[14]` |
| **UNSW-NB15** | `257.673` | 10 sınıf (*Normal + Reconnaissance, Exploits, Fuzzers, DoS, Generic, Backdoor, Analysis, Shellcode, Worms*) | [Nir-J/ML-Projects](https://github.com/Nir-J/ML-Projects) (`UNSW_NB15_training/testing-set.csv`) | Moustafa & Slay (MilCIS, 2015) `[15]` |
| **NSL-KDD** | `148.517` | *KDDTrain+* → 17 sıfır-gün alt-saldırılı *KDDTest+* | [defcom17/NSL_KDD](https://github.com/defcom17/NSL_KDD) (`KDDTrain+.txt`, `KDDTest+.txt`) | Tavallaee vd. (IEEE CISDA, 2009) `[16]` |
| **IoTID20** | `31.289` | 5 sınıf (*Normal, Mirai, DoS-SYN, Scan, MITM ARP*) | [Western-OC2-Lab/Intrusion-Detection-System-Using-Machine-Learning](https://github.com/Western-OC2-Lab/Intrusion-Detection-System-Using-Machine-Learning) (`IoT_2020_multi_0.05.csv`) | Ullah & Mahmoud (Canadian AI, 2020) `[17]` |
| **5G-NIDD** | `48.636` | 9 sınıf (*Benign, HTTP/SYN/UDP/ICMP Flood, SlowrateDoS, SYN/TCP/UDP Scan*) | [Western-OC2-Lab/AutonomousCyber-AutoML](https://github.com/Western-OC2-Lab/AutonomousCyber-AutoML-based-Autonomous-Intrusion-Detection-System) (`5G-NIDD_0.04.csv`) | Samarakoon vd. (arXiv:2212.01298, 2022) `[18]` |

#### Temel Akademik Kaynakça (`[1]–[18]`)
- **[1]** V. C. Hu et al., *"Guide to Attribute Based Access Control (ABAC) Definition and Considerations"*, NIST SP 800-162, 2014.
- **[2]** S. Rose, O. Borchert, S. Mitchell, S. Connelly, *"Zero Trust Architecture"*, NIST SP 800-207, 2020.
- **[3]** H. F. Atlam et al., *"Fuzzy Logic with Expert Judgment to Implement an Adaptive Risk-Based Access Control Model for IoT"*, Mobile Networks and Applications, 26(6), 2545–2557, 2021.
- **[4]** L. Bradatsch, O. Miroshkin, N. Trkulja, F. Kargl, *"Zero Trust Score-based Network-level Access Control in Enterprise Networks"*, arXiv:2402.08299, 2024.
- **[5]** B. Ali, M. A. Gregory, S. Li, O. A. Dib, *"Implementing zero trust security with dual fuzzy methodology for trust-aware authentication and task offloading in MEC"*, Computer Networks, 241, 110197, 2024.
- **[6]** Y. Mao et al., *"A Zero-Trust Access Control Model Based on Attribute and Dynamic Trust Evaluation for Cloud Environments"*, Symmetry, 17(12), 2059, 2025.
- **[7]** W. Alayed, H. A. Tahir, W. Ul Hassan, *"End-to-End Performance Analysis of an Intelligent Zero-Trust Framework for SDN: A Quantitative Evaluation of Latency and Overhead"*, Electronics, 15(11), 2376, 2026.
- **[8]** Y. Chae, L. C. DiPippo, Y. L. Sun, *"Trust Management for Defending On-Off Attacks"*, IEEE TPDS, 26(4), 1178–1191, 2015.
- **[9]** N. Labraoui, M. Gueroui, L. Sekhri, *"On-Off Attacks Mitigation against Trust Systems in Wireless Sensor Networks"*, CIIA 2015, Springer, 406–415, 2015.
- **[10]** A. A. E. Boukebous et al., *"A comparative analysis of Snort 3 and Suricata"*, IEEE GlobConET, 1–6, 2023.
- **[11]** F. Shahinfar, S. Miano, A. Panda, G. Antichi, *"Demystifying Performance of eBPF Network Applications"*, Proc. ACM on Networking, 3(CoNEXT3), 1–21, 2025.
- **[12]** L. Breiman, *"Random Forests"*, Machine Learning, 45(1), 5–32, 2001.
- **[13]** F. T. Liu, K. M. Ting, Z.-H. Zhou, *"Isolation Forest"*, 8th IEEE ICDM, 413–422, 2008.
- **[14]** I. Sharafaldin, A. H. Lashkari, A. A. Ghorbani, *"Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization"*, ICISSP, 108–116, 2018.
- **[15]** N. Moustafa, J. Slay, *"UNSW-NB15: a comprehensive data set for network intrusion detection systems"*, MilCIS, 1–6, 2015.
- **[16]** M. Tavallaee et al., *"A detailed analysis of the KDD CUP 99 data set"*, IEEE CISDA, 1–6, 2009.
- **[17]** I. Ullah, Q. H. Mahmoud, *"A Scheme for Generating a Dataset for Anomalous Activity Detection in IoT Networks"*, Canadian AI 2020, Springer, 508–520, 2020.
- **[18]** S. Samarakoon et al., *"5G-NIDD: A Comprehensive Network Intrusion Detection Dataset Generated over 5G Wireless Network"*, arXiv:2212.01298, 2022.

---
---

<a id="en"></a>

## 🇬🇧 English Documentation

### Table of Contents
1. [Overview & Dual-AI Integration](#en-overview)
2. [Installation & Quick Start](#en-install)
3. [Experimental Highlights (Live 3-VM Tests 1–7 & 6 Public Datasets)](#en-results)
4. [Academic Context, Public Datasets & References](#en-refs)

---

<a id="en-overview"></a>

### 1. Overview & Dual-AI Integration

Static firewalls (`ACL`, `802.1X NAC`) verify endpoints only once at session start, leaving networks exposed to post-authentication **low-and-slow scans**, **intermittent (`on-off`) attacks**, **covert credential-stuffing bots**, and **Layer-7 web intrusions**. Static-threshold fuzzy systems suffer severe false positives when deployed across shifted enterprise traffic loads, while deep-learning SDN frameworks incur high validation latency (`~83 ms`).

This repository implements an end-to-end **Linux Kernel Adaptive Firewall & RAdAC Gateway** (`nf_conntrack`, `iptables`, `tc HTB`) combining:
- **Poisoning-Resistant Online Threshold Calibration (`ai_engine.py`):** Learns normal network rate statistics $(\bar{r}, \sigma_r^2)$ from structurally clean traffic to auto-scale trapezoidal fuzzy boundaries ($\kappa$), cutting shifted high-load false restrictions from **`100.0% → 0.0%`**.
- **Lightweight Dual-AI Engine:** Fuses a **24-tree supervised Random Forest** (`max_depth=10`, `0.76–2.33 µs/flow`) for structured attacks with a **tail-calibrated unsupervised Isolation Forest** for zero-day anomalies and threshold-hugging covert bots (`IAT_CV`, `H_port`), achieving **`149.92 µs`** per-IP decision latency on a 1-vCPU Ubuntu 22.04 VM (**~550x faster** than `83 ms` deep-learning SDN models).
- **Asymmetric Repeat-Offender (`On-Off`) Memory & Asynchronous Suricata 6.0.4 L7 IDS:** Preserves `3.76 ms` HTTP RTT (vs. `7.01 ms` inline `NFQUEUE` IPS) while quarantining SQLi/Path Traversal attackers (`TIER_3_QUARANTINE`) and sustaining **`95.7%`** macro `On-Off` protection across 6 real-world datasets.

---

<a id="en-install"></a>

### 2. Installation & Quick Start

```bash
git clone https://github.com/Huseyin-Arda-Hoscan/fuzzy-radac-access-control.git
cd fuzzy-radac-access-control
pip install -r requirements.txt

# Instant Zero-VM Desktop Console (Local Emulation Mode — 7 Tests + CSV Plotter)
python pycharm_demo/guvenlik_merkezi_client.py

# Or Full 3-VM Linux Kernel + Suricata 6.0.4 Testbed
vagrant up --provider=vmware_desktop
python pycharm_demo/guvenlik_merkezi_client.py

# Reproduce Live 3-VM AI Benchmark (Test 7 + 100-IP Scalability) & 6-Dataset Benchmark
python experiments/ai_benchmark.py
python experiments/multi_dataset_benchmark.py
```

---

<a id="en-results"></a>

### 3. Experimental Highlights (Live 3-VM Tests 1–7 & 6 Public Datasets)

| Benchmark / Scenario | Key Quantitative Finding |
| :--- | :--- |
| **Live 3-VM (`N=5` Port Scan)** | Leaked ports drop **`15.0 → 2.0` (`-86.7%`)** vs. Static ACL; `On-Off` coverage rises **`60.0% → 90.0%`**. |
| **Test 4 — Multi-IP `iperf3` Isolation** | Innocent `192.168.50.11` sustains **`~305.6 Mbps`** while attacker `192.168.50.12` drops to **`0.0 Mbps`**. |
| **Test 6 — Async Suricata L7 IDS** | **`3.76 ms`** HTTP RTT (`13.23 ms` loop, `44.7 MB` RAM) vs. **`7.01 ms`** inline `NFQUEUE` IPS (`75.0%` L7 block). |
| **Test 7 — Live AI Bot & Calibration** | Covert bot blocking rises **`50.0% → 89.6%`** (`TIER_3`); shifted high-load false restriction drops **`100.0% → 0.0%`** ($\kappa: 1.0 \to 3.6$). |
| **Gateway VM Latency & 100-IP Scale** | **`149.92 µs`** per-IP AI+Fuzzy PDP; **`46.59 ms`** full `PIP+AI-PDP` loop and **`11.78 MB`** RAM at **`100` concurrent IPs**. |
| **6 Public GitHub Datasets (`30,000` Sessions, `N=5`, Zero Leakage)** | **Macro F1 `88.0%`** (vs. `47.3%` Fixed Fuzzy, `53.5%` Unsupervised IForest, `85.8%` Stateless RF), **Macro FPR `18.4%`**, **Macro `On-Off` `95.7%`** (vs. `42.9%` Stateless RF). |

#### Macro-Averaged 6-Dataset Comparison (*CIC-IDS2017, CIC-WebAttacks, UNSW-NB15, NSL-KDD, IoTID20, 5G-NIDD*)
> *Zero-leakage protocol: identifier/order columns (`Flow_ID`, `Src_IP`, `Dst_IP`, `Timestamp`, `Seq`, `id`) are removed; official train/test splits are preserved for UNSW-NB15 and NSL-KDD (`17` unseen zero-day attack subtypes in `KDDTest+`).*

| Architecture | Macro Accuracy (%) | Macro F1 (%) | Macro FPR (%) *(Lower = Better)* | Macro On-Off Protection (%) |
| :--- | :---: | :---: | :---: | :---: |
| **1. Static ACL** | 50.0 | 0.0 | 0.0 | 0.0 |
| **2. Bradatsch Additive (2024)** | 52.8 | 16.8 | 6.1 | 37.7 |
| **3. Fixed-Threshold Fuzzy** | 45.4 | 47.3 | 72.6 | 81.9 |
| **4. Unsupervised IForest + Fuzzy** | 63.1 | 53.5 | 21.0 | 76.4 |
| **5. ML-Only (24-Tree RF)** | 85.1 | 85.8 | 22.1 | 42.9 |
| **6. Proposed Hybrid (Dual-AI + Auto-Calibrated Fuzzy RAdAC)** | **87.5** | **88.0** | **18.4** | **95.7** |

---

<a id="en-refs"></a>

### 4. Academic Context, Public Datasets & References

Developed within the **Cybersecurity Master's Programme (Network Security Course)** at **İstanbul University-Cerrahpaşa, Institute of Graduate Studies**.
- **Author:** Hüseyin Arda Hoşcan
- **Course Instructor:** Assoc. Prof. Dr. Gülsüm Zeynep Gürkaş Aydın

All six benchmark datasets (*CIC-IDS2017*, *CIC-WebAttacks*, *UNSW-NB15*, *NSL-KDD*, *IoTID20*, *5G-NIDD*) and complete academic citations `[1]–[18]` are indexed in the [Datasets & References section](#tr-kaynakca) above.

---

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
## 📄 License

This project is licensed under the [MIT License](LICENSE) — see the `LICENSE` file for details.
