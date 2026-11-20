# Fuzzy-RAdAC: Context & Behavior-Aware Adaptive Network Access Control Lab

> **Uyarlanabilir (Adaptive) Ağ Erişim Kontrolü Laboratuvarı** — A 3-VM **Zero Trust / RAdAC** experimental testbed enforcing continuous, risk-driven network access control on the Linux kernel (`iptables`, `tc`, `nf_conntrack`) using Trapezoidal Fuzzy Logic, Asymmetric EWMA Risk Memory, and Dynamic Thresholding.

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](#)
[![Vagrant](https://img.shields.io/badge/Vagrant-VMware%20Desktop-orange.svg)](#)
[![Platform](https://img.shields.io/badge/Guest%20OS-Ubuntu%2022.04-green.svg)](#)

**Language / Dil:** [English](#en) | [Türkçe](#tr)

---

<a id="en"></a>

## English Documentation

### 1. Overview & Motivation

Traditional network access control mechanisms (IEEE 802.1X NAC, static ACLs, RBAC) evaluate authorization **only once** at session establishment. If an authenticated endpoint becomes compromised mid-session, suffers security posture degradation, or initiates internal reconnaissance and lateral movement, its network privileges remain static.

This project implements and evaluates a continuous **PIP → PDP → PEP** adaptive access control loop that monitors real-time connection behavior alongside device/resource context and applies **4-tier graduated enforcement** rather than a binary Allow/Block decision.

### 2. Architecture & 3-VM Topology

The laboratory provisions three isolated Ubuntu 22.04 virtual machines on VMware Workstation using Vagrant. Because the client and server reside in separate subnets, all traffic must traverse the Linux router (`gateway`) `FORWARD` chain.

```mermaid
flowchart LR
    C["VM 1: client<br/>192.168.50.10/24<br/>(Normal HTTP + Burst + Nmap)"]
    GW["VM 2: gateway<br/>192.168.50.2 | 192.168.60.2<br/>PIP -> Fuzzy PDP -> PEP (iptables + tc)"]
    S["VM 3: server<br/>192.168.60.20/24<br/>Port 80 (Intranet) | Port 8080 (Sensitive API)"]

    C -- "192.168.50.0/24<br/>via 192.168.50.2" --> GW
    GW -- "192.168.60.0/24<br/>FORWARD Chain" --> S
```

| Virtual Machine | IP Address | Role | Key Components |
| :--- | :--- | :--- | :--- |
| **`client`** | `192.168.50.10/24` | Client & Threat Generator | `experiments/client_traffic_runner.py`, `nmap`, `hping3`, `curl` |
| **`gateway`** | `192.168.50.2` / `192.168.60.2` | Router, Decision & Enforcement Node | `pip_collector.py`, `pdp_engine.py`, `pep_enforcer.py`, `controller_daemon.py` |
| **`server`** | `192.168.60.20/24` | Target Enterprise Server | `server_app/target_server.py` (Port 80 & Port 8080, JSONL access logs) |

### 3. PIP – PDP – PEP Pipeline

1. **PIP — Policy Information Point ([`pip_collector.py`](gateway_engine/pip_collector.py)):**
   - Parses `/proc/net/nf_conntrack` (or `conntrack -L`) to count distinct destination ports (`unique_ports`), half-open/unanswered connections (`syn_unanswered`), and attempts targeting sensitive ports (`8080`, `22`, `9000`).
   - Reads `iptables -L FORWARD -v -n -x` counters for packet rate estimation and merges telemetry with contextual attributes (`device_posture_risk`, `off_hours`, `resource_sensitivity`) from `context_state.json`.
2. **PDP — Policy Decision Point ([`pdp_engine.py`](gateway_engine/pdp_engine.py)):**
   - **Trapezoidal Fuzzy Membership (`trapmf`):** Smoothly scores connection rate (`conn_rate`) and scan intensity (`unique_ports + syn_unanswered * 0.5`) instead of brittle `if-else` thresholds.
   - **Asymmetric EWMA Risk Memory:** Responds rapidly as risk rises (`0.80 * instant_risk + 0.20 * history_score`) and cools down gradually after an attack stops (`0.35 * instant_risk + 0.65 * history_score`).
   - **Dynamic Thresholding:** Lowers tier thresholds automatically when sensitive services (`res_sens > 30`) are targeted.
   - Supports both `--mode static` (baseline static ACL behavior) and `--mode adaptive` (Fuzzy RAdAC).
3. **PEP — Policy Enforcement Point ([`pep_enforcer.py`](gateway_engine/pep_enforcer.py)):**
   - Applies graduated kernel rules via a dedicated `PEP_ENFORCE` chain in `iptables` (`FORWARD` position `1`) and bidirectional `tc` (Token Bucket Filter) traffic shaping, skipping redundant updates when the tier is unchanged:

| Risk Range | Tier | PEP Action (`iptables` / `tc`) |
| :--- | :--- | :--- |
| `0 – 30` | **`TIER_0_ALLOW`** | Full access (`ACCEPT`) |
| `31 – 60` | **`TIER_1_RATELIMIT`** | Bidirectional `tc tbf 256kbit` shaping + `15/sec` limit |
| `61 – 80` | **`TIER_2_RESTRICT`** | `REJECT` sensitive ports (`8080, 22, 9000`); throttle Port `80` (`128kbit`, `5/sec`) |
| `> Dynamic Threshold` | **`TIER_3_QUARANTINE`** | Full quarantine (`iptables DROP`) |

### 4. Repository Structure

```text
.
├── Vagrantfile                         # Defines 3 Ubuntu 22.04 VMs and isolated 50.x / 60.x subnets
├── run_all_experiments.ps1             # Automated PowerShell runner for Scenarios 1, 2, and 3
├── setup/
│   ├── gateway_setup.sh                # Installs networking packages, enables ip_forward=1, prepares iptables
│   ├── server_setup.sh                 # Configures return route & systemd target-services.service
│   └── client_setup.sh                 # Installs nmap/hping3/curl & forces routing via gateway
├── gateway_engine/
│   ├── pip_collector.py                # Conntrack + iptables counter + context collector (PIP)
│   ├── pdp_engine.py                   # Static & Fuzzy Logic + EWMA + Dynamic Threshold engine (PDP)
│   ├── pep_enforcer.py                 # iptables + bidirectional tc TBF enforcer (PEP)
│   ├── controller_daemon.py            # 0.5s closed-loop PIP->PDP->PEP controller & CSV logger
│   ├── live_demo_gateway.py            # Live 0.8s terminal risk/action monitor for demonstrations
│   └── context_state.json              # Context state file (device posture, off-hours, sensitivity)
├── server_app/
│   └── target_server.py                # Multi-threaded HTTP server on Port 80 (Intranet) & Port 8080 (API)
├── experiments/
│   ├── client_traffic_runner.py        # Traffic, burst, and TCP port scan generator for Scenarios 1–3
│   └── plot_results.py                 # Generates 300 DPI plots and summary JSON from experiment CSVs
├── pycharm_demo/
│   ├── 1_sunucu_baslat.py              # Step 1: Starts target server and tails live JSONL access logs
│   ├── 2_gateway_baslat.py             # Step 2: Launches live gateway PIP-PDP-PEP table
│   └── 3_istemci_canli_demo.py         # Step 3: Automated 4-stage live demo (Normal -> Limit -> Nmap -> Drop)
└── results/                            # Measured experiment CSVs, JSON summaries, and PNG plots
```

### 5. Setup & Usage

**Prerequisites:** Vagrant (2.4+), VMware Workstation (`vagrant-vmware-desktop`) or VirtualBox, and Python 3.10+ (`matplotlib`, `numpy`) on the host.

1. **Provision VMs:**
   ```powershell
   vagrant up --provider=vmware_desktop
   ```
2. **Run all experiments & generate plots:**
   ```powershell
   .\run_all_experiments.ps1
   ```
3. **Run the 3-step live demo (in separate terminals / PyCharm):**
   ```powershell
   python pycharm_demo/1_sunucu_baslat.py
   python pycharm_demo/2_gateway_baslat.py
   python pycharm_demo/3_istemci_canli_demo.py
   ```

### 6. Experimental Results

All summarized metrics are stored in [`results/experiment_summary.json`](results/experiment_summary.json):

- **Scenario 1 — Mid-Session Lateral Movement & Port Scanning:** Static NAC allowed **`87`** malicious connections/ports to reach the server, whereas Fuzzy RAdAC triggered quarantine at **`14.04` s**, cutting leaked connections to **`19`** (~**78% reduction**).
- **Scenario 2 — Graduated 4-Tier Bandwidth Control:** Throughput measured **`50,006.6 kbps`** (~50 Mbps) at Tier 0, throttled to **`216.3 kbps`** at Tier 1 (`tc 256kbit`), and dropped to **`0.0 kbps`** bulk/sensitive access at Tiers 2 and 3.
- **Scenario 3 — Decision Overhead & False-Positive Rate:** Average PDP decision latency was **`1.08 µs`** (Static) vs. **`26.16 µs`** (Adaptive Fuzzy); PEP rule application averaged **`47.99 ms`** (only on tier transitions); mean HTTP RTT was **`14.99 ms`**. Under a legitimate single-port HTTP burst (`15/15` requests), **false quarantine rate (FPR) was `0.0%`**.

*(Result plots are rendered below in the [Experimental Results](#tr-results) section.)*

---

<a id="tr"></a>

## Türkçe Dokümantasyon

### 1. Proje Amacı ve Problem Tanımı

Klasik statik ağ erişim kontrolü yaklaşımları (802.1X NAC, statik ACL, RBAC), erişim kararını yalnızca bağlantı kurulurken bir kez verir. Oturum açıldıktan sonra istemci cihaz ele geçirilse, güvenlik duruşu bozulsa veya içeride port taraması (*lateral movement / reconnaissance*) başlatsa bile sahip olduğu yetki sabit kalır.

Bu projede oturum boyunca ağ davranışını ve cihaz/kaynak bağlamını sürekli izleyen, ikili (*İzin Ver / Engelle*) karar yerine **4 kademeli** tepki uygulayan uyarlanabilir bir **PIP → PDP → PEP** mimarisi geliştirilmiş ve izole bir 3 sanal makineli laboratuvarda deneysel olarak ölçülmüştür.

### 2. Sistem Mimarisi ve Sanal Ağ Topolojisi

Test ortamı VMware Workstation üzerinde Vagrant ile ayağa kaldırılan üç adet izole Ubuntu 22.04 sanal makinesinden oluşur. İstemci ve sunucu farklı alt ağlardadır; tüm trafik zorunlu olarak ortadaki Linux yönlendirici (`gateway`) üzerinden geçer.

| Sanal Makine | IP Adresi | Rol | Temel Bileşenler |
| :--- | :--- | :--- | :--- |
| **`client`** | `192.168.50.10/24` | İstemci & Saldırı Üreticisi | `experiments/client_traffic_runner.py`, `nmap`, `hping3`, `curl` |
| **`gateway`** | `192.168.50.2` / `192.168.60.2` | Yönlendirici & Karar/Yürütme Noktası | `pip_collector.py`, `pdp_engine.py`, `pep_enforcer.py`, `controller_daemon.py` |
| **`server`** | `192.168.60.20/24` | Hedef Kurumsal Sunucu | `server_app/target_server.py` (Port 80 & Port 8080, JSONL erişim logları) |

### 3. PIP – PDP – PEP Çalışma Mantığı

#### 3.1. PIP — Politika Bilgi Noktası ([`pip_collector.py`](gateway_engine/pip_collector.py))
- Linux çekirdeğindeki `/proc/net/nf_conntrack` (veya `conntrack -L`) tablosundan aktif akışları okuyarak taranan benzersiz port sayısını (`unique_ports`), yarı-açık/yanıtsız bağlantı sayısını (`syn_unanswered`) ve hassas portların (`8080`, `22`, `9000`) hedeflenip hedeflenmediğini (`sensitive_targeted`) çıkarır.
- `iptables -L FORWARD -v -n -x` sayaçlarından paket akış hızını hesaplar ve `context_state.json` içindeki cihaz güvenlik duruşu (`device_posture_risk`), mesai dışı bilgisi (`off_hours`) ve kaynak hassasiyeti (`resource_sensitivity`) ile birleştirir.

#### 3.2. PDP — Bulanık Mantık Karar Motoru ([`pdp_engine.py`](gateway_engine/pdp_engine.py))
1. **Yamuk Bulanık Üyelik (`trapmf`):** Bağlantı hızı (`conn_rate`) ve port tarama metriği (`unique_ports + syn_unanswered * 0.5`) için keskin `if-else` sınırları yerine yumuşak geçişli yamuk üyelik fonksiyonlarıyla bulanık risk puanları hesaplanır.
2. **Asimetrik Risk Hafızası (EWMA):** Güven yavaş kazanılıp hızlı kaybedildiği için risk yükselirken `%80` anlık ağırlıkla hızla tepki verilir (`0.80 * instant_risk + 0.20 * history_score`); tehdit kesildiğinde ise `%35` ağırlıkla kademeli soğuma sağlanır.
3. **Dinamik Eşik Ayarlama:** Hedeflenen kaynağın hassasiyetine bağlı olarak (`res_sens > 30`) kademe eşikleri aşağı çekilir (`th_tier3` baz değeri `80`'den hassas port erişiminde otomatik düşürülür).
4. **Kıyaslama Modları:** `--mode static` klasik oturum boyu sabit izin (`TIER_0_ALLOW`) davranışını, `--mode adaptive` ise önerilen Fuzzy RAdAC motorunu çalıştırır.

#### 3.3. PEP — Linux Ağ Katmanı Yürütmesi ([`pep_enforcer.py`](gateway_engine/pep_enforcer.py))
Özel `PEP_ENFORCE` `iptables` zinciri (`FORWARD` sırası `1`) ve çift yönlü `tc` (*Traffic Control — Token Bucket Filter*) ile dört kademeli müdahale uygular (kademe değişmediğinde yeniden kural basmayarak işlem yükünü sıfırlar):

| Risk Aralığı | Kademe | PEP Aksiyonu (`iptables` / `tc`) |
| :--- | :--- | :--- |
| `0 – 30` | **`TIER_0_ALLOW`** | Tam erişim (`ACCEPT`) |
| `31 – 60` | **`TIER_1_RATELIMIT`** | Çift yönlü `tc tbf 256kbit` bant genişliği sınırı + `15/sec` paket limiti |
| `61 – 80` | **`TIER_2_RESTRICT`** | Hassas portlar (`8080, 22, 9000`) `REJECT`; Port `80` için `128kbit` + `5/sec` kısıtlama |
| `> Dinamik Eşik` | **`TIER_3_QUARANTINE`** | Tam karantina (`iptables DROP`) |

### 4. Kurulum ve Çalıştırma

- **Ön Koşullar:** Vagrant (2.4+), VMware Workstation (`vagrant-vmware-desktop`) veya VirtualBox, host makinede Python 3.10+ (`matplotlib`, `numpy`).
- **Makineleri Ayağa Kaldırma:** `vagrant up --provider=vmware_desktop`
- **Tüm Deneyleri Koşturma:** `.\run_all_experiments.ps1`
- **Canlı Demo Akışı (PyCharm / Terminal):** Sırasıyla `pycharm_demo/1_sunucu_baslat.py`, `2_gateway_baslat.py` ve `3_istemci_canli_demo.py` çalıştırılır.

<a id="tr-results"></a>

### 5. Deneysel Sonuçlar & Grafikler

Gerçekleştirilen ölçümler [`results/experiment_summary.json`](results/experiment_summary.json) dosyasında özetlenmiştir:

#### Senaryo 1: Oturum İçi Yanal Hareket ve Port Taraması
- **Statik NAC/ACL Sızan Bağlantı/Port:** `87`
- **Uyarlanabilir Fuzzy RAdAC Sızan Bağlantı/Port:** `19` (~**%78** azalma)
- **Karantina Tetiklenme Süresi:** Saldırı başladıktan kısa süre sonra (`14.04.` saniyede) karantina devreye girerek yeni sızıntıları tamamen durdurmuştur.

![Senaryo 1 Yanal Hareket Karşılaştırması](results/grafik1_yanal_hareket_karsilastirma.png)

#### Senaryo 2: Bağlama Göre 4 Kademeli Bant Genişliği Kontrolü
- **Kademe 0 (`Tam Erişim`):** ortalama **`50.006,6 Kbps`** (~50 Mbps)
- **Kademe 1 (`tc 256kbit Hız Kısıtlama`):** ortalama **`216,3 Kbps`**
- **Kademe 2 (`Hassas Servis Engeli`):** **`0,0 Kbps`** (bulk indirme ve Port 8080 kesilir)
- **Kademe 3 (`Tam Karantina`):** **`0,0 Kbps`** (`iptables DROP`)

![Senaryo 2 Kademeli Kısıtlama Throughput](results/grafik2_kademeli_kisitlama_throughput.png)

#### Senaryo 3: Hesaplama Maliyeti ve Yanlış Karantina (FPR) Analizi
- **Statik PDP Ortalama Karar Süresi:** `1,08 µs`
- **Uyarlanabilir Fuzzy PDP Ortalama Karar Süresi:** `26,16 µs`
- **PEP Kural Uygulama Süresi (`iptables` / `tc`):** ortalama `47,99 ms` (yalnızca kademe geçişlerinde)
- **Ortalama HTTP RTT:** `14,99 ms`
- **Meşru Yoğun Trafik (*Legitimate Burst*) Başarısı:** `15/15` istek onaylandı (**%0,0 Yanlış Karantina Oranı / FPR**)

![Senaryo 3 Performans ve Doğruluk Analizi](results/grafik3_performans_ve_false_positive.png)

---

## References / Akademik Referanslar

- **[1] NIST SP 800-162:** *Guide to Attribute Based Access Control (ABAC) Definition and Considerations* — PIP/PDP/PEP architecture.
- **[2] NIST SP 800-207:** *Zero Trust Architecture* — Continuous verification and dynamic policy enforcement.
- **[5] Atlam et al. (2018):** *Fuzzy Logic in Risk-Based Access Control* (IJCNIS) — Fuzzy risk scoring from contextual attributes.
- **[9] Bradatsch et al. (2024):** *Score-Based Network-Level Access Control* (IEEE TrustCom) — Dynamic thresholding and PDP latency evaluation.
- **[10] Lee et al. (2017):** *Situational Awareness Based RAdAC* (IoTBDS) — Situational awareness driven dynamic firewall enforcement.

---

**Author / Geliştirici:** Hüseyin Arda Hoşcan
