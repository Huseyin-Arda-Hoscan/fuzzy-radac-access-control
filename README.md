# Fuzzy-RAdAC: Context & Behavior-Aware Adaptive Firewall & GUI Client

> **Uyarlanabilir (Adaptive) Ağ Erişim Kontrolü & Güvenlik Duvarı İstemcisi** — A 3-VM **Zero Trust / RAdAC** testbed and interactive **Desktop Firewall Control Client** enforcing real-time, per-IP risk-driven access control on the Linux kernel (`nf_conntrack`, `iptables`, `tc HTB`) using Trapezoidal Fuzzy Logic, Repeat-Offender (`On-Off`) Risk Memory, and Dynamic Thresholding.

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](#)
[![GUI](https://img.shields.io/badge/Desktop%20Client-Tkinter%20%2B%20Matplotlib-0D9488.svg)](#gui-client-en)
[![Vagrant](https://img.shields.io/badge/Vagrant-VMware%20Desktop-orange.svg)](#)
[![Platform](https://img.shields.io/badge/Guest%20OS-Ubuntu%2022.04-green.svg)](#)

**Language / Dil:** [English](#en) | [Türkçe](#tr)

---

<a id="en"></a>

## English Documentation

<a id="gui-client-en"></a>

### 1. Interactive Desktop Firewall & Test Lab Client (`client_app/`)

The centerpiece of this repository is the **Adaptive Firewall & Test Lab Client** ([`pycharm_demo/0_guvenlik_merkezi_client.py`](pycharm_demo/0_guvenlik_merkezi_client.py) → [`client_app/firewall_client_gui.py`](client_app/firewall_client_gui.py)), which turns the 3-VM Linux gateway into an interactive security operations console—complete with a **Zero-VM Local Emulation fallback** (`LocalBackend`) so anyone can explore and test the client even without running VMware/Vagrant.

| Firewall & Multi-IP Control Panel | 5-Test Interactive Lab & In-App CSV Plotter |
| :---: | :---: |
| ![Firewall GUI](results/evidence_gui_firewall.png) | ![Test Lab GUI](results/evidence_gui_lab.png) |

#### Key Client Capabilities
- **Live Decision Engine Switching:** Toggle between **Static (NAC)**, **Bradatsch Additive**, and **Hybrid Fuzzy RAdAC** at runtime (`REST API :9999`), plus independently enable/disable **Repeat-Offender Penalty (`On-Off` Defense)** and **Dynamic Context Thresholding**.
- **Full Gateway Firewall Operations (Dynamic Multi-IP):** Dynamically register/manage multiple source IPs (`+ IP Ekle`), issue manual `DROP`, `Whitelist (ACCEPT)`, per-IP **`tc HTB` rate limits**, and targeted port blocks, inspect active `iptables / tc` kernel rules, and reset/flush states.
- **Live Risk & Context Simulator:** Adjust `device_posture_risk`, `resource_sensitivity`, and `off_hours` context attributes, launch normal HTTP flows or `nmap`/port scans from selected source IPs, and watch the live Matplotlib risk-vs-threshold curve.
- **Deney Alanı (5 Interactive Tests) + Built-In CSV Plotter ([`csv_plotter.py`](client_app/csv_plotter.py)):** Run any of the 5 built-in experimental scenarios (`Start / Stop`) with live log streaming, and open any `.csv` or `.png` file from `results/` via **`Sonuç / CSV Aç`** to plot experimental datasets with Matplotlib directly inside the client window (without opening external spreadsheets).
- **One-Click Safe Teardown:** Gracefully stops background traffic, test runners, remote VMs (`vagrant halt`), and closes the GUI from a single button.

---

### 2. Overview & 3-VM Architecture

Traditional network access control (IEEE 802.1X NAC, static ACLs, RBAC) evaluates trust **only once** at session setup. If an authenticated endpoint initiates mid-session port scanning, low-and-slow reconnaissance, or intermittent **On-Off** attacks, static permissions leave the network exposed.

This system implements a continuous multi-IP **PIP → PDP → PEP** closed loop across three isolated Ubuntu 22.04 VMs (`192.168.50.0/24` → `gateway` → `192.168.60.0/24`):

```mermaid
flowchart LR
    C["VM 1: client<br/>192.168.50.10..x<br/>(Multi-IP Traffic, iperf3 & Nmap)"]
    GW["VM 2: gateway (:9999 REST API)<br/>192.168.50.2 | 192.168.60.2<br/>conntrack -E NEW -> Fuzzy PDP + On-Off Memory -> tc HTB + iptables"]
    S["VM 3: server<br/>192.168.60.20/24<br/>Port 80 (Intranet) | Port 8080 (API) | iperf3"]
    GUI["Host Desktop Client<br/>client_app/firewall_client_gui.py<br/>Firewall Controls + 5-Test Lab + CSV Plotter"]

    C -- "192.168.50.0/24" --> GW
    GW -- "FORWARD Chain + tc HTB" --> S
    GUI -- "SSH / REST :9999" --> GW
```

| Risk Tier | Enforcement (`iptables PEP_ENFORCE` + Per-IP `tc HTB`) |
| :--- | :--- |
| **`TIER_0_ALLOW`** | Full access (`ACCEPT`) |
| **`TIER_1_RATELIMIT`** | Per-IP `tc HTB 256kbit` shaping + `15/sec` limit |
| **`TIER_2_RESTRICT`** | `REJECT` sensitive ports (`8080, 22, 9000`); throttle Port `80` (`128kbit`, `5/sec`) |
| **`TIER_3_QUARANTINE`** | Full source IP quarantine (`iptables DROP`) |

---

### 3. Quick Start — Launching the Client

```powershell
# 1. Install GUI & plotting dependencies
pip install -r requirements.txt

# 2. (Optional) Start the real 3-VM lab if using VMware + Vagrant
vagrant up --provider=vmware_desktop

# 3. Launch the Desktop Firewall & Test Lab Client
#    (Works with the live 3-VM gateway OR automatically falls back to Local Emulation)
python pycharm_demo/0_guvenlik_merkezi_client.py
```

---

### 4. Repository Structure

```text
.
├── pycharm_demo/
│   ├── 0_guvenlik_merkezi_client.py  # One-click Desktop GUI Client launcher (auto-detects interpreter & VMs)
│   ├── 1_sunucu_baslat.py            # CLI Step 1: Starts target server and tails live access logs
│   ├── 2_gateway_baslat.py           # CLI Step 2: Launches live gateway PIP-PDP-PEP monitor
│   └── 3_istemci_canli_demo.py       # CLI Step 3: Automated 4-stage live demo script
├── client_app/
│   ├── firewall_client_gui.py        # Tkinter + Matplotlib Firewall Console & 5-Test Lab GUI
│   └── csv_plotter.py                # In-app schema-aware Matplotlib plotter for results/*.csv
├── gateway_engine/
│   ├── gateway_service.py            # Multi-IP 0.5s closed-loop controller + Port 9999 REST API
│   ├── pip_collector.py              # Kernel nf_conntrack (-E NEW 8s window) + iptables counter PIP
│   ├── pdp_engine.py                 # Static / Bradatsch Additive / Hybrid Fuzzy + Repeat-Offender PDP
│   ├── pep_enforcer.py               # Per-IP iptables PEP_ENFORCE + tc HTB enforcement (PEP)
│   └── controller_daemon.py          # Standalone CSV-logging gateway daemon for batch experiments
├── experiments/
│   ├── lab_orchestrator.py           # VMBridge, LocalBackend & 5 interactive GUI test runners (test1..5)
│   ├── dynamic_probe.py              # Multi-IP dynamic interface & HTTP/scan/iperf3 probe helper
│   ├── article_experiments.py        # 4 statistical/kernel evaluation suites (N=5, Confusion, Ablation, 100-IP)
│   ├── client_traffic_runner.py      # Traffic & scan generator for initial Scenarios 1–3
│   └── plot_results.py               # Generates baseline figures from Scenarios 1–3
├── server_app/
│   └── target_server.py              # Multi-threaded HTTP server on Port 80 & Port 8080 (JSONL logs)
├── setup/                            # Provisioning scripts for client, gateway, and server VMs
├── requirements.txt                  # Python dependencies (matplotlib, numpy, pillow)
├── Vagrantfile                       # 3-VM VMware / VirtualBox topology definition
└── results/                          # GUI screenshots, CSV traces, kernel logs, and publication plots
```

---

### 5. Experimental Highlights (5 Interactive Tests + 4 Statistical Suites)

- **5 Client Lab Tests ([`test1..5`](results/)):**
  - **Test 1 (On-Off Repeat-Offender):** Repeat-offender memory accumulates violations (`Max Violations: 3`), narrowing the quarantine threshold (`80.0 → 58.25`) and cutting leaked ports (`9 → 8`).
  - **Test 2 (3-Way Model Race):** Static (`18` leaked) vs. Bradatsch Additive (`8` leaked) vs. Hybrid Fuzzy (`3` leaked).
  - **Test 3 (Low-and-Slow Stealth Scan):** At `2.5 conn/s`, Bradatsch Additive plateaus at `45.9` without quarantine, whereas Hybrid Fuzzy reaches `78.05` and isolates at Step `6`.
  - **Test 4 (Multi-IP `iperf3` Isolation):** Innocent `192.168.50.11` sustains `~305.6 Mbps` throughout an ongoing attack while attacker `192.168.50.12` drops immediately to `0.0 Mbps` (`TIER_3_QUARANTINE`).
  - **Test 5 (Penalty Cooldown Curve):** Recovery shifts from `1` step (`cd=0.83`) after the 1st offense to `5` steps (`cd=0.94`) after repeated offenses.
- **4 Article Statistical Datasets ([`results/article_summary.json`](results/article_summary.json)):**
  - **Dataset 1 (`N=5` Live 3-VM Runs):** Hybrid Fuzzy reduces leaked ports by **`86.7%`** (`15.0 ± 0.0` → **`2.0 ± 0.0`**) with **`20.54 ± 0.84 µs`** mean PDP latency (`6.35 ms` HTTP RTT).
  - **Dataset 2 (`100` Labeled Sessions: 50 Benign / 50 Attack):** Static (`50.0%` Acc, `0.0%` F1), Bradatsch Additive (`80.0%` Acc, `75.0%` F1, `20` missed scans), **Hybrid Fuzzy RAdAC (`100.0%` Acc, `100.0%` F1, `0.0%` FPR)**.
  - **Dataset 3 (Ablation & Sensitivity):** Repeat-offender penalty improves On-Off coverage from `60.0%` to **`90.0%`** (`+30%`) while preserving `100.0%` F1 and `0.0%` FPR (`w_cooldown = 0.72` optimal).
  - **Dataset 4 (`override=None` Natural `nf_conntrack` & 1–100 IP Scalability):** Unmocked `nmap` telemetry (`70` ports, `74–76` unanswered SYNs) raises risk `9.03 → 72.05` into `TIER_2_RESTRICT`; scaling from `1` to `100` concurrent IPs on a `1 vCPU / 768 MB RAM` Gateway VM takes only **`9.00 ms`** per cycle (`10.82 MB` RAM, `<2%` of the `500 ms` budget).

![Multi-Run Errorbar & Statistical Evaluation](results/makale1_multi_run_errorbar.png)
![100-Session Confusion Matrix](results/makale2_confusion_matrix.png)
![Ablation & Cooldown Sensitivity](results/makale3_ablation_sensitivity.png)
![Natural Conntrack & 100-IP Scalability](results/makale4_conntrack_and_scalability.png)

---

<a id="tr"></a>

## Türkçe Dokümantasyon

### 1. İnteraktif Masaüstü Güvenlik Duvarı & Deney Laboratuvarı İstemcisi (`client_app/`)

Bu projenin merkezindeki **Güvenlik Duvarı & Deney Merkezi İstemcisi** ([`pycharm_demo/0_guvenlik_merkezi_client.py`](pycharm_demo/0_guvenlik_merkezi_client.py) → [`client_app/firewall_client_gui.py`](client_app/firewall_client_gui.py)), VMware üzerindeki 3 sanal makineli ağ geçidini canlı yönetilen bir güvenlik duvarı konsoluna dönüştürür. VMware/Vagrant kurulu olmayan ortamlarda da çalışabilmesi için otomatik **Yerel Emülasyon (`LocalBackend`)** desteğine sahiptir.

#### İstemcinin Öne Çıkan Yetenekleri
- **Anlık Karar Modu & Denetim Geçişi:** Çalışma anında **Statik (NAC)**, **Bradatsch Additive** ve **Hibrit Fuzzy RAdAC** modları arasında geçiş yapılır; **Tekrarlayan İhlal Cezası (`On-Off` Koruması)** ve **Dinamik Eşik** ayrı ayrı açılıp kapatılabilir.
- **Dinamik Çoklu-IP Güvenlik Duvarı Yönetimi:** Sisteme anlık yeni kaynak IP ekleme (`+ IP Ekle`), `DROP`, `Whitelist (ACCEPT)`, IP bazlı **`tc HTB` hız sınırlama**, belirli portları engelleme ve canlı `iptables / tc` çekirdek kurallarını görüntüleme.
- **Bağlam Profili & Saldırı Simülatörü:** Cihaz duruş riski, hedef hassasiyeti ve mesai dışı parametrelerini ayarlayıp seçili IP üzerinden normal trafik veya port taraması başlatarak canlı Risk-Eşik grafiğini anlık izleme.
- **Deney Alanı (5 Test) + Program İçi CSV Çizici ([`csv_plotter.py`](client_app/csv_plotter.py)):** 5 test senaryosunu tek tuşla başlatıp durdurabilir; **`Sonuç / CSV Aç`** butonuyla `results/` altındaki `.csv` ve `.png` dosyalarını harici program açmadan doğrudan istemci içinde Matplotlib grafiği olarak çizebilirsiniz.
- **Tek Tuşla Tam Kapatma:** Sunum veya test bittiğinde arka plandaki tüm sanal makineleri, sunucuyu ve istemciyi güvenle kapatır.

### 2. Kurulum ve Hızlı Başlangıç

```powershell
# 1. Gerekli Python kütüphanelerini kurun
pip install -r requirements.txt

# 2. (Opsiyonel) Gerçek 3-VM VMware/Vagrant ortamını ayağa kaldırın
vagrant up --provider=vmware_desktop

# 3. Güvenlik Duvarı & Deney İstemcisini başlatın
python pycharm_demo/0_guvenlik_merkezi_client.py
```

### 3. Özet Bulgular
- **Çoklu Koşum (`N=5`):** Statik NAC ortalama `15.0 ± 0.0` port sızdırırken Hibrit Fuzzy RAdAC bunu **`2.0 ± 0.0`** düzeyine çekerek **`%86.7`** azaltmıştır (ort. PDP kararı `20.54 µs`).
- **`100` Etiketli Oturum:** Klasik Bradatsch Additive `%80.0` doğruluk (`%75.0` F1) elde ederken Hibrit Fuzzy RAdAC **`%100.0` Doğruluk, `%100.0` F1-Skoru ve `%0.0` Yanlış Alarm (FPR)** sağlamıştır.
- **Çoklu Dinamik IP İzolasyonu (`Test 4`):** Masum `192.168.50.11` istemcisi gerçek `iperf3` yüküyle ortalama `305.6 Mbps` hızını korurken saldıran `192.168.50.12` anında karantinaya (`0.0 Mbps`) alınmıştır.
- **Ablasyon & Ölçeklenebilirlik:** Tekrarlayan ihlal cezası `On-Off` kapsama oranını `%60`'tan **`%90`'a** çıkarmış; `1 vCPU / 768 MB RAM` ağ geçidi VM'inde **`100` eşzamanlı IP** kontrol döngüsü **`9.00 ms`** (`10.82 MB` RAM) olarak ölçülmüştür.

---

## References / Akademik Referanslar

- **[1] NIST SP 800-162:** *Guide to Attribute Based Access Control (ABAC) Definition and Considerations*
- **[2] NIST SP 800-207:** *Zero Trust Architecture*
- **[3] Atlam et al. (2018):** *Fuzzy Logic in Risk-Based Access Control* (IJCNIS)
- **[4] Bradatsch et al. (2024):** *Score-Based Network-Level Access Control* (IEEE TrustCom)
- **[5] Lee et al. (2017):** *Situational Awareness Based RAdAC* (IoTBDS)

---

**Author / Geliştirici:** Hüseyin Arda Hoşcan — İstanbul Üniversitesi-Cerrahpaşa, Siber Güvenlik YL
