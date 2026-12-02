# Fuzzy-RAdAC + Suricata L7 IDS: Context & Behavior-Aware Zero Trust Adaptive Firewall

> **Bağlam ve Davranış Duyarlı Hibrit Bulanık RAdAC + Asenkron Suricata Katman-7 IDS Ağ Geçidi ve Masaüstü Güvenlik Merkezi İstemcisi**  
> A real-time **Zero Trust / Risk-Adaptable Access Control (RAdAC)** Linux kernel gateway (`nf_conntrack`, `iptables`, `tc HTB`) unified with **Trapezoidal Fuzzy Logic**, **Asymmetric Repeat-Offender (`On-Off`) Memory**, **Non-Blocking Asynchronous Suricata 6.0.4 Layer-7 IDS Fusion**, and an interactive **Desktop Security Operations & Experiment Lab Console**.

[![Python](https://img.shields.io/badge/Python-3.10%2B-2563EB.svg)](#)
[![GUI](https://img.shields.io/badge/Desktop%20Console-Tkinter%20%2B%20Matplotlib-0D9488.svg)](#tr-kullanim)
[![IDS](https://img.shields.io/badge/Layer--7%20IDS-Suricata%206.0.4%20Async%20EVE-6D28D9.svg)](#tr-mimari)
[![Kernel](https://img.shields.io/badge/Linux%20PEP-nf__conntrack%20%7C%20iptables%20%7C%20tc%20HTB-15803D.svg)](#tr-mimari)
[![Testbed](https://img.shields.io/badge/3--VM%20Lab-Vagrant%20%2B%20VMware%20%2F%20Ubuntu%2022.04-D97706.svg)](#tr-kurulum)

**Dil Seçimi / Language:** [🇹🇷 Türkçe Dokümantasyon](#tr) | [🇬🇧 English Documentation](#en)

| Canlı Güvenlik Duvarı & IDS Kontrol Konsolu / Live Firewall & IDS Console | 6 Testlik Deney Alanı & Dahili CSV Çizici / 6-Test Lab & CSV Plotter |
| :---: | :---: |
| ![Firewall Console](results/evidence_gui_firewall.png) | ![6-Test Lab](results/evidence_gui_lab.png) |

---

<a id="tr"></a>

## 🇹🇷 Türkçe Dokümantasyon

### İçindekiler
1. [Proje Özeti ve Çözdüğü Sorun](#tr-ozet)
2. [Nasıl İndirilir ve Çalıştırılır? (2 Çalışma Modu)](#tr-kurulum)
3. [Program İle Neler Yapabilirsiniz? (Özellik Rehberi)](#tr-kullanim)
4. [Sistem Mimarisi ve 4 Kademeli Yaptırım Modeli](#tr-mimari)
5. [Klasör ve Dosya Yapısı](#tr-klasor)
6. [Deneysel Sonuçlar Özeti (Test 1–6 & 4 Veri Seti)](#tr-sonuclar)

---

<a id="tr-ozet"></a>

### 1. Proje Özeti ve Çözdüğü Sorun

Geleneksel güvenlik duvarları ve statik erişim kontrol listeleri (`ACL`, `802.1X NAC`), doğrulama kararını yalnızca oturum başlangıcında bir kez verir. Ağa kabul edilen bir istemci oturum ortasında doğu-batı (*east-west*) yönlü **düşük hızlı (*low-and-slow*) port taraması**, **aralıklı (*on-off*) saldırı** veya açık bir web portu üzerinden **Katman-7 *SQL Injection / Path Traversal*** başlattığında statik kurallar yetersiz kalır; buna karşılık klasik hat üstü (*inline `NFQUEUE`*) IPS çözümleri ise tüm meşru paketleri kullanıcı uzayına taşıyarak ağ gecikmesini şişirir.

Bu proje, denetim derinliği ile ağ hızını bilinçli bir mimari ayrıştırmayla dengeleyen uçtan uca bir **Sıfır Güven (Zero Trust) RAdAC** platformudur:
- **Katman-3/4 Akış Davranışı (`nf_conntrack`):** Bağlantı hızı, tekil hedef port yayılımı ve yarı-açık `SYN` sayılarını gerçek zamanlı izler.
- **Yamuk Bulanık Mantık (`trapmf`) + Dinamik Eşik:** Doğrusal modellerin sinsi taramalarda yaşadığı ortalama sönümlenmesini önler.
- **Tekrarlayan İhlal Cezalı *On-Off* Hafızası:** Bekleyip tekrar saldıran düğümlerde hem soğuma süresini uzatır hem de karantina eşiğini kalıcı daraltır (`80.0 → 58.25`).
- **Bloklamayan Asenkron Suricata 6.0.4 L7 IDS Füzyonu:** Ağ paketlerini kuyrukta bekletmeden kopya akıştan (`af-packet`) inceler; `radac-eve.json` uyarılarını arka plan *thread*'i ile Bulanık PDP'ye aktararak kontrol döngüsünü uzatmadan (`13.23 ms`, `3.76 ms` HTTP RTT) uygulama katmanı saldırılarını karantinaya alır.
- **4 Kademeli Linux Çekirdek Yaptırımı (`iptables` + `tc HTB`):** Keskin ikili (*izin ver / engelle*) koparma yerine kademeli hız daraltma (`256 kbit/s`), duyarlı port kısıtlama ve tam IP karantinası uygular.

---

<a id="tr-kurulum"></a>

### 2. Nasıl İndirilir ve Çalıştırılır? (2 Çalışma Modu)

Projeyi bilgisayarınıza indirdikten sonra **sanal makine kurmadan anında yerel emülasyon modunda** veya **3 sanal makineli gerçek Linux çekirdeği + Suricata ortamında** çalıştırabilirsiniz.

#### Adım 1 — Depoyu İndirin ve Python Bağımlılıklarını Kurun

```bash
git clone https://github.com/Huseyin-Arda-Hoscan/fuzzy-radac-access-control.git
cd fuzzy-radac-access-control
pip install -r requirements.txt
```

> **Gereksinimler:** Python `3.10+` (`tkinter` standart kurulumla gelir; `matplotlib`, `numpy` ve `pillow` ise `requirements.txt` ile kurulur).

#### Mod A — Sanal Makine Olmadan Anında Deneme (Yerel Emülasyon Modu)
Bilgisayarınızda VMware veya Vagrant kurulu değilse bile tüm arayüzü, karar algoritmalarını, `L7 SQLi` simülasyonunu, 6 deneyi ve CSV çiziciyi doğrudan çalıştırabilirsiniz:

```bash
python pycharm_demo/guvenlik_merkezi_client.py
```
- Uygulama açıldığında çalışan VM bulamazsa otomatik olarak **`YEREL EMÜLASYON`** moduna geçer ve tüm özellikleri masaüstünde etkileşimli olarak sunar.

#### Mod B — Tam 3 Sanal Makineli Gerçek Linux Çekirdeği + Suricata Test Ortamı
Gerçek `nf_conntrack`, `iptables`, `tc HTB`, `iperf3`, `nmap` ve `Suricata 6.0.4` üzerinde koşturmak için **Vagrant** ve **VMware Workstation/Desktop** (veya VirtualBox) kurulu olmalıdır:

```bash
# 3 Ubuntu 22.04 sanal makinesini (client, gateway, server) kurar ve başlatır
vagrant up --provider=vmware_desktop

# Masaüstü Güvenlik Merkezi İstemcisini başlatır (otomatik olarak canlı 3-VM ortamına bağlanır)
python pycharm_demo/guvenlik_merkezi_client.py
```
> **İpucu:** Sanal makineler daha önce oluşturulduysa terminalde `vagrant up` yazmanıza bile gerek yoktur; doğrudan `guvenlik_merkezi_client.py` uygulamasını açıp sağ üstteki yeşil **`▶ VM'leri Başlat / Bağlan`** butonuna tıkladığınızda 3 sanal makine arka planda paralel olarak başlatılıp otomatik bağlanır.

---

<a id="tr-kullanim"></a>

### 3. Program İle Neler Yapabilirsiniz? (Özellik Rehberi)

Masaüstü istemcisini ([`pycharm_demo/guvenlik_merkezi_client.py`](pycharm_demo/guvenlik_merkezi_client.py)) açtığınızda yapabileceğiniz tüm işlemler:

1. **Canlı Karar Motoru ve Modül Karşılaştırması (Üst Kontrol Şeridi):**
   - **Karar Modu Seçimi:** Çalışma anında `Statik (NAC)`, `Bradatsch Additive` ve `Hibrit (Fuzzy RAdAC)` algoritmaları arasında tek tıkla geçiş yapabilirsiniz.
   - **Bağımsız Denetim Anahtarları:** `Tekrarlayan İhlal Cezası (On-Off)`, `Dinamik Eşik` ve **`IDS Füzyonu (Suricata)`** onay kutularını ayrı ayrı açıp kapatarak her bir bileşenin savunmaya etkisini canlı gözlemleyebilirsiniz.
2. **Dinamik Çoklu-IP Güvenlik Duvarı Yönetimi (Sol Üst Panel):**
   - Sisteme çalışma anında yeni istemci IP adresleri tanımlayabilir (`+ IP Ekle / Oluştur`),
   - Seçili bir IP'ye veya tüm ağa manuel **`IP Engelle (DROP)`**, **`Whitelist (ACCEPT)`**, **`Hız Sınırla (tc)`** (`128 / 256 / 512 / 1024 kbit/s`) ve **`Port Engelle`** (`8080, 22` vb.) kuralları gönderebilir,
   - Sağ alt sekmelerden **Aktif `iptables / tc` Çekirdek Kurallarını** ve **Güvenlik Duvarı Olay Logunu** canlı izleyebilirsiniz.
3. **Bağlam Profili ve Canlı L4 / L7 Saldırı Simülatörü (Sol Alt Panel):**
   - İstemcinin `Cihaz Güvenlik Duruşu Riski (0–100)`, `Hedef Kaynak Hassasiyeti (0–100)` ve `Mesai Dışı Erişim` bağlamını değiştirebilir,
   - **`Normal Trafik Başlat`**, **`Port Taraması Başlat`**, **`HTTP 80 / Port 8080 Test`** ve mor **`L7 SQLi`** (*HTTP SQL Injection `1=1`, `UNION SELECT` ve Path Traversal `../../etc/passwd`*) butonlarıyla trafik üretip sağdaki **Canlı Risk & Eşik Grafiği** üzerinde IP'nin kademeli kısıtlanmasını veya `TIER_3_QUARANTINE` ile izole edilmesini izleyebilirsiniz.
4. **Deney Alanı (6 Otomatik Senaryo) ve Dahili CSV Grafik Çizici (`Deney Alanı` Sekmesi):**
   - **Test 1:** Aralıklı (*On-Off*) Saldırı ve İhlal Cezalı Hafıza Analizi
   - **Test 2:** Üçlü Algoritma Kıyaslaması (*Statik NAC vs. Bradatsch Additive vs. Hibrit Fuzzy RAdAC*)
   - **Test 3:** Düşük Hızlı ve Sinsi (*Low-and-Slow*, `2.5 bağlantı/sn`) Port Taraması Tespiti
   - **Test 4:** `iperf3` Yükü Altında Çoklu Dinamik IP İzolasyonu (*Gürültülü Komşu Testi*)
   - **Test 5:** 1. ve 2. İhlal Sonrası Kademeli Toparlanma / Soğuma (*Cooldown*) Eğrisi
   - **Test 6:** *Sadece Fuzzy vs. Senkron Inline `NFQUEUE` IPS vs. Asenkron Suricata IDS + Fuzzy* Gecikme ve L7 Yakalama Analizi
   - **`Sonuç / CSV Aç` Butonu:** `results/` klasöründeki herhangi bir `.csv` veya `.png` dosyasını seçtiğinizde harici bir programa gerek kalmadan doğrudan uygulama içi pencerede yayın kalitesinde Matplotlib grafiğine dönüştürür.
5. **Komut Satırı (CLI) Betikleri ve REST API (`:9999`):**
   - Terminal tabanlı adım adım canlı demo için `pycharm_demo/1_sunucu_baslat.py`, `2_gateway_baslat.py` ve `3_istemci_canli_demo.py` betiklerini,
   - Makale ölçeğindeki 4 istatistiksel veri setini yeniden üretmek için `python experiments/article_experiments.py` komutunu çalıştırabilirsiniz.

---

<a id="tr-mimari"></a>

### 4. Sistem Mimarisi ve 4 Kademeli Yaptırım Modeli

```mermaid
flowchart LR
    C["VM 1: client<br/>192.168.50.10..x<br/>(HTTP, iperf3, Port Scan & L7 SQLi)"]
    subgraph GW["VM 2: gateway (Ubuntu 22.04 — REST API :9999)"]
        PIP["PIP: nf_conntrack (-E NEW)<br/>+ Async Suricata 6.0.4 EVE-JSON"]
        PDP["PDP: Yamuk Bulanık Mantık<br/>+ Dinamik Eşik + On-Off Hafızası"]
        PEP["PEP: Linux iptables<br/>+ IP Bazlı tc HTB (4 Kademe)"]
        PIP --> PDP --> PEP
    end
    S["VM 3: server<br/>192.168.60.20/24<br/>Port 80 (Web) | Port 8080 (API) | iperf3"]
    GUI["Masaüstü Güvenlik İstemcisi<br/>client_app/firewall_client_gui.py<br/>Canlı Kontrol + 6 Test + CSV Çizici"]

    C -- "eth1 (192.168.50.0/24)" --> GW
    GW -- "FORWARD + tc HTB (192.168.60.0/24)" --> S
    GUI -- "SSH / HTTP REST :9999" --> GW
```

| Risk Kademesi | Tetiklenme Koşulu | Çekirdek Yaptırımı (`iptables PEP_ENFORCE` + `tc HTB`) |
| :--- | :--- | :--- |
| **`TIER_0_ALLOW`** | Düşük risk (`Risk <= th1`) | Tam erişim (`ACCEPT`), hız kısıtlaması yok |
| **`TIER_1_RATELIMIT`** | Şüpheli gri bölge (`th1 < Risk <= th2`) | IP bazlı `tc HTB 256 kbit/s` bant daraltma + `15/sn` paket sınırı |
| **`TIER_2_RESTRICT`** | Yüksek risk (`th2 < Risk <= th3`) | Duyarlı portları (`8080, 22, 9000`) `REJECT`; Port `80` için `128 kbit/s` daraltma |
| **`TIER_3_QUARANTINE`** | Kritik L4/L7 saldırısı (`Risk > th3` veya `IDS Sev-1`) | Kaynak IP tam karantina (`iptables DROP`) + kalıcı ihlal sayacı artışı |

---

<a id="tr-klasor"></a>

### 5. Klasör ve Dosya Yapısı

```text
.
├── pycharm_demo/
│   ├── guvenlik_merkezi_client.py    # Tek tık Masaüstü Güvenlik & Deney İstemcisi başlatıcısı
│   ├── 1_sunucu_baslat.py            # CLI Adım 1: Hedef sunucuyu başlatır ve erişim loglarını izler
│   ├── 2_gateway_baslat.py           # CLI Adım 2: Gateway PIP-PDP-PEP döngüsünü terminalde izler
│   └── 3_istemci_canli_demo.py       # CLI Adım 3: 4 aşamalı otomatik terminal saldırı/savunma demosu
├── client_app/
│   ├── firewall_client_gui.py        # Tkinter + Matplotlib Güvenlik Konsolu ve 6 Testlik Deney Arayüzü
│   └── csv_plotter.py                # Sonuç CSV dosyalarını otomatik tanıyan uygulama içi grafik çizici
├── gateway_engine/
│   ├── gateway_service.py            # Çoklu-IP 0.5 sn kapalı çevrim denetleyici + Port 9999 REST API
│   ├── pip_collector.py              # nf_conntrack (-E NEW) + Asenkron Suricata EVE-JSON okuyucu (PIP)
│   ├── pdp_engine.py                 # Statik / Additive / Hibrit Bulanık + On-Off + IDS Füzyonlu PDP
│   ├── pep_enforcer.py               # IP bazlı iptables PEP_ENFORCE + tc HTB trafik şekillendirici (PEP)
│   ├── radac_ids.rules               # Özel Katman-7 Suricata imzaları (SQLi, UNION, Traversal, cmd=, sqlmap)
│   ├── radac_suricata.yaml           # Düşük bellekli (autofp, 16 MB) Suricata 6.0.4 yapılandırma profili
│   └── controller_daemon.py          # Toplu deneyler için bağımsız CSV kaydedici gateway servisi
├── experiments/
│   ├── lab_orchestrator.py           # Paralel VM başlatıcı, VMBridge, LocalBackend ve 6 Test koşucusu
│   ├── dynamic_probe.py              # Çoklu-IP HTTP, port tarama, iperf3 ve L7 SQLi saldırı probu
│   ├── article_experiments.py        # 4 istatistiksel değerlendirme paketi (N=5, Confusion, Ablasyon, 100-IP)
│   ├── client_traffic_runner.py      # Temel Senaryo 1–3 trafik üreteci
│   └── plot_results.py               # Temel Senaryo 1–3 grafik oluşturucusu
├── server_app/
│   └── target_server.py              # Port 80 (Web) ve Port 8080 (Hassas API) çok iş parçacıklı sunucu
├── setup/                            # client, gateway (Suricata dahil) ve server kurulum betikleri
├── requirements.txt                  # Python bağımlılıkları (matplotlib, numpy, pillow)
├── Vagrantfile                       # 3 sanal makineli izole ağ topolojisi tanımı
└── results/                          # Tüm deney CSV verileri, çekirdek izleri ve yüksek çözünürlüklü PNG grafikler
```

---

<a id="tr-sonuclar"></a>

### 6. Deneysel Sonuçlar Özeti (Canlı 3-VM Ölçümleri)

- **Test 6 — Asenkron Suricata L7 IDS + Bulanık RAdAC Füzyonu ([`test6_ids_ips_hybrid.csv`](results/test6_ids_ips_hybrid.csv)):**
  - `Sadece Fuzzy`: Döngü `14.89 ms` | HTTP RTT `5.46 ms` | RAM `18.3 MB` | L7 SQLi Engelleme **`%0.0`**
  - `Senkron Inline IPS (NFQUEUE)`: Döngü `16.44 ms` | HTTP RTT **`7.01 ms`** (`+%28.4` gecikme artışı) | RAM `45.2 MB` | L7 Engelleme `%75.0` *(hafızasız)*
  - **`Asenkron IDS + Fuzzy (Geliştirilen)`**: Döngü **`13.23 ms`** | HTTP RTT **`3.76 ms`** | RAM **`44.7 MB`** | L7 Engelleme **`%75.0`** (**`TIER_3_QUARANTINE`, `Risk=98.0`**)
- **Çoklu Koşum ve Karar Hızı (`N=5` Canlı 3-VM — [`article_summary.json`](results/article_summary.json)):** Sızan port sayısı Statik ACL'de `15.0 ± 0.0`, Bradatsch Additive modelde `7.0 ± 0.0` iken Hibrit Bulanık RAdAC modelinde **`2.0 ± 0.0` (`-%86.7` azalma)**; tekil PDP karar süresi ortalama **`20.54 ± 0.84 µs`**.
- **Sinsi (*Low-and-Slow*) ve Aralıklı (*On-Off*) Saldırı Dayanıklılığı:** `2.5 bağlantı/sn` sinsi taramada doğrusal model `45.9` puanda kalıp karantinayı kaçırırken Hibrit model `78.05` ile karantina uygular; *On-Off* yakalama oranı **`%60.0 → %90.0`** düzeyine çıkar.
- **Çoklu-IP İzolasyonu ve 100-IP Ölçeklenebilirliği:** Saldırgan IP (`192.168.50.12`) `0.0 Mbps` karantinaya alınırken aynı ağ geçidindeki masum IP (`192.168.50.11`) **`~305.6 Mbps`** hızını korur; `100` eşzamanlı IP altında tam `PIP+PDP` döngüsü yalnızca **`9.00 ms`** sürer.

![Test 6 Suricata IDS/IPS Hybrid Plot](results/test6_ids_ips_hybrid.png)
![Multi-Run Errorbar & Statistical Evaluation](results/makale1_multi_run_errorbar.png)
![Ablation & Cooldown Sensitivity](results/makale3_ablation_sensitivity.png)

---
---

<a id="en"></a>

## 🇬🇧 English Documentation

### Table of Contents
1. [Overview & Problem Statement](#en-overview)
2. [Installation & Quick Start (2 Execution Modes)](#en-install)
3. [What Can You Do With This Platform? (Feature Guide)](#en-features)
4. [System Architecture & 4-Tier Enforcement](#en-arch)
5. [Experimental Highlights (Tests 1–6 & 4 Statistical Suites)](#en-results)
6. [Academic Context & References](#en-refs)

---

<a id="en-overview"></a>

### 1. Overview & Problem Statement

Conventional perimeter firewalls and static access control lists (`IEEE 802.1X NAC`, static `ACL`, `RBAC`) verify endpoints only once at session initiation. Once inside, a compromised host performing east-west **low-and-slow port reconnaissance**, **intermittent (*on-off*) probing**, or **Layer-7 *SQL Injection / Path Traversal*** over an allowed HTTP port bypasses static rules—while synchronous inline IPS (`NFQUEUE`) alternatives copy every packet to user space and inflate round-trip latency.

This repository provides a complete, kernel-enforced **Zero Trust Risk-Adaptable Access Control (RAdAC)** gateway and interactive desktop security console that decouples deep inspection from data-plane enforcement:
- **Layer-3/4 Kernel Telemetry (`nf_conntrack`):** Tracks connection rate, unique destination port fan-out, and unanswered half-open `SYN` bursts per source IP.
- **Trapezoidal Fuzzy Inference (`trapmf`) + Dynamic Context Thresholds:** Eliminates crisp threshold cliff effects and prevents linear weighted-sum dilution during stealthy scans.
- **Asymmetric Repeat-Offender (`On-Off`) Memory:** Slows risk recovery (`w_cooldown: 0.65 → 0.94`) and permanently narrows quarantine thresholds (`80.0 → 58.25`) across repeated attack waves.
- **Non-Blocking Asynchronous Suricata 6.0.4 L7 IDS Fusion:** Inspects HTTP payloads out-of-band (`af-packet`) and streams `radac-eve.json` alerts via a background daemon thread into the Fuzzy PDP—quarantining SQLi/Traversal attackers (`Risk = 98.0 → TIER_3_QUARANTINE`) while keeping normal HTTP RTT at **`3.76 ms`** (vs. `7.01 ms` under inline `NFQUEUE` IPS).
- **4-Tier Graduated Kernel Enforcement (`iptables` + `tc HTB`):** Smoothly transitions across *Full Allow*, *`256 kbit/s` Rate Limiting*, *Sensitive Port Restriction*, and *Full IP Quarantine* without collateral impact on innocent neighbor flows (`~305.6 Mbps` preserved).

---

<a id="en-install"></a>

### 2. Installation & Quick Start (2 Execution Modes)

#### Step 1 — Clone the Repository & Install Dependencies

```bash
git clone https://github.com/Huseyin-Arda-Hoscan/fuzzy-radac-access-control.git
cd fuzzy-radac-access-control
pip install -r requirements.txt
```

#### Mode A — Instant Zero-VM Trial (Local Emulation Mode)
No VMware or Vagrant installation is required to explore the console, switch decision engines, trigger L4/L7 attacks, run all 6 scenarios, or plot CSV results:

```bash
python pycharm_demo/guvenlik_merkezi_client.py
```
- When no running VMs are detected, the client automatically starts in **`LOCAL EMULATION`** (`LocalBackend`) mode.

#### Mode B — Full 3-VM Linux Kernel + Suricata 6.0.4 Testbed
To run live experiments over real Ubuntu 22.04 VMs (`client`, `gateway`, `server`) with Linux `nf_conntrack`, `iptables`, `tc HTB`, `iperf3`, and `Suricata 6.0.4`:

```bash
# Provision and boot the 3 Ubuntu 22.04 VMs (client, gateway, server)
vagrant up --provider=vmware_desktop

# Launch the Desktop Security & Experiment Console
python pycharm_demo/guvenlik_merkezi_client.py
```
> **Tip:** Once the VMs have been provisioned once, you can also boot all 3 VMs in parallel directly from the GUI by clicking the green **`▶ VM'leri Başlat / Bağlan`** button in the top-right header.

---

<a id="en-features"></a>

### 3. What Can You Do With This Platform? (Feature Guide)

1. **Live Decision Mode & Module Switching:** Instantly switch between **Static (NAC)**, **Bradatsch Additive**, and **Hybrid Fuzzy RAdAC**, and toggle **Repeat-Offender (`On-Off`) Penalty**, **Dynamic Threshold**, and **Suricata IDS Fusion** on/off at runtime via the Gateway REST API (`:9999`).
2. **Dynamic Multi-IP Firewall Control:** Register new client IPs on the fly (`+ IP Ekle`), enforce manual `DROP`, `Whitelist (ACCEPT)`, per-IP `tc HTB` bandwidth limits, or port blocks, and inspect live kernel `iptables` / `tc` rules and event logs.
3. **Interactive Context & L4/L7 Attack Simulator:** Tune `device_posture_risk`, `resource_sensitivity`, and `off_hours` sliders, launch normal HTTP traffic, rapid port scans, or live **`L7 SQLi`** (*SQL Injection + Path Traversal*) probes, and watch real-time risk vs. dynamic threshold curves.
4. **6 Automated Lab Scenarios + Built-In CSV Plotter ([`csv_plotter.py`](client_app/csv_plotter.py)):** Execute **Tests 1–6** directly from the *Deney Alanı (6 Test)* tab and open any `results/*.csv` trace inside an embedded Matplotlib viewer via **`Sonuç / CSV Aç`**.
5. **CLI Demo & Statistical Reproduce Scripts:** Run terminal-guided demos under `pycharm_demo/` or reproduce the 4 publication statistical datasets via `python experiments/article_experiments.py`.

---

<a id="en-arch"></a>

### 4. System Architecture & 4-Tier Enforcement

- **`client` (`192.168.50.10..x`):** Multi-IP traffic generator (`HTTP`, `iperf3`, `nmap`/SYN scans, and Layer-7 SQLi/Traversal probes via [`dynamic_probe.py`](experiments/dynamic_probe.py)).
- **`gateway` (`192.168.50.2` ↔ `192.168.60.2`, Port `9999` REST API):** Runs [`gateway_service.py`](gateway_engine/gateway_service.py), [`pip_collector.py`](gateway_engine/pip_collector.py), [`pdp_engine.py`](gateway_engine/pdp_engine.py), [`pep_enforcer.py`](gateway_engine/pep_enforcer.py), and lightweight `Suricata 6.0.4` ([`radac_suricata.yaml`](gateway_engine/radac_suricata.yaml), [`radac_ids.rules`](gateway_engine/radac_ids.rules)).
- **`server` (`192.168.60.20`):** Multi-threaded HTTP intranet (`:80`), sensitive API (`:8080`), and `iperf3` throughput sink ([`target_server.py`](server_app/target_server.py)).

---

<a id="en-results"></a>

### 5. Experimental Highlights (Tests 1–6 & 4 Statistical Suites)

| Benchmark / Scenario | Key Quantitative Finding |
| :--- | :--- |
| **Test 1 — On-Off Attack Memory** | Accumulates repeat violations (`v = 3`), tightening quarantine threshold `80.0 → 58.25`. |
| **Test 2 — 3-Way Algorithm Race** | Leaked ports: Static ACL `18` → Bradatsch Additive `8` → **Hybrid Fuzzy RAdAC `3`** (`0.0%` burst FPR). |
| **Test 3 — Low-and-Slow (`2.5 conn/s`)** | Linear Additive stalls at `45.9` (no quarantine); **Hybrid Fuzzy reaches `78.05` (`TIER_3_QUARANTINE`)**. |
| **Test 4 — Multi-IP `iperf3` Isolation** | Innocent `192.168.50.11` sustains **`~305.6 Mbps`** while attacker `192.168.50.12` drops to **`0.0 Mbps`**. |
| **Test 5 — Asymmetric Cooldown** | Recovery extends from `1` step (`w = 0.83`) after 1st offense to `5` steps (`w = 0.94`) on repeat offense. |
| **Test 6 — Async Suricata L7 Fusion** | Cuts HTTP RTT from **`7.01 ms`** (inline `NFQUEUE` IPS) to **`3.76 ms`** (`13.23 ms` loop, `44.7 MB` RAM) while quarantining SQLi (`Risk = 98.0`). |
| **Datasets 1–4 (`article_summary.json`)** | **`20.54 ± 0.84 µs`** PDP decision time; **`-86.7%`** leaked ports (`N=5`); **`90.0%`** On-Off coverage; **`9.00 ms`** full loop at **`100` concurrent IPs**. |

![100-Session Confusion Matrix](results/makale2_confusion_matrix.png)
![Natural Conntrack & 100-IP Scalability](results/makale4_conntrack_and_scalability.png)

---

<a id="en-refs"></a>

### 6. Academic Context & Selected References

Developed within the **Cybersecurity Master's Programme (Network Security Course)** at **İstanbul University-Cerrahpaşa, Institute of Graduate Studies**.
- **Author / Geliştirici:** Hüseyin Arda Hoşcan
- **Course Instructor / Ders Sorumlusu:** Assoc. Prof. Dr. Gülsüm Zeynep Gürkaş Aydın

#### Key References
1. **NIST SP 800-162 (2014) & NIST SP 800-207 (2020):** *Attribute-Based Access Control (ABAC)* & *Zero Trust Architecture*.
2. **Bradatsch, Miroshkin, Trkulja & Kargl (2024):** *Zero Trust Score-based Network-level Access Control in Enterprise Networks* (`arXiv:2402.08299`).
3. **Atlam, Walters, Wills & Daniel (2021):** *Fuzzy Logic with Expert Judgment to Implement an Adaptive Risk-Based Access Control Model for IoT* (*Mobile Networks and Applications*).
4. **Ali, Gregory, Li & Dib (2024):** *Implementing zero trust security with dual fuzzy methodology for trust-aware authentication and task offloading in MEC* (*Computer Networks*).
5. **Mao et al. (2025):** *AT-ZTAC: Attribute and Dynamic Trust Evaluation for Cloud Environments* (*Symmetry*).
6. **Alayed, Tahir & Ul Hassan (2026):** *End-to-End Performance Analysis of an Intelligent Zero-Trust Framework for SDN* (*Electronics*).
7. **Boukebous et al. (2023) & Shahinfar et al. (2025):** *Suricata Multi-Threaded DPI* (*IEEE GlobConET*) & *Performance of eBPF Network Applications* (*Proc. ACM Netw.*).


[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
## 📄 License

This project is licensed under the [MIT License](LICENSE) — see the `LICENSE` file for details.
