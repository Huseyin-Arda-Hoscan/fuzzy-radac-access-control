#!/usr/bin/env python3
"""
Uyarlanabilir Ağ Erişim Kontrolü — Güvenlik Duvarı & Deney Laboratuvarı İstemcisi (GUI)
- İstanbul Üniversitesi-Cerrahpaşa simgeli akademi & güvenlik duvarı kontrol paneli
- Statik / Bradatsch Additive / Hibrit Fuzzy RAdAC canlı geçişi
- Dinamik çoklu-IP ekleme, takip, manuel IP/Port engelleme, hız kısıtlama (tc), Whitelist, Flush
- Başlat / Durdur kontrollü canlı trafik & saldırı enjeksiyonu
- "Deney Alanı" sekmesinde 5 yeni testin tamamını tek tıkla başlatma, durdurma ve grafikleme
"""
import os
import queue
import subprocess
import sys
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

try:
    from PIL import Image, ImageTk
    HAS_PIL = True
except ImportError:
    HAS_PIL = False

from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
from matplotlib.figure import Figure

_APP_DIR = os.path.dirname(os.path.abspath(__file__))
BASE_DIR = os.path.dirname(_APP_DIR)
for _p in (_APP_DIR, os.path.join(BASE_DIR, "experiments")):
    if _p not in sys.path:
        sys.path.insert(0, _p)
from csv_plotter import plot_csv_to_figure
from lab_orchestrator import LocalBackend, TEST_CATALOG, TestLabRunner, VMBridge, RESULTS_DIR

LOGO_PATH = os.path.join(BASE_DIR, "foto", "iuc_logo.png")
ICO_PATH = os.path.join(BASE_DIR, "foto", "iuc_logo.ico")

# Renk Paleti (Koyu Lacivert Akademik Güvenlik Konsolu)
NAVY = "#0F2942"
BLUE = "#1D5B9B"
TEAL = "#1F8A70"
RED = "#C0392B"
ORANGE = "#D35400"
BG = "#F4F6F9"
CARD_BG = "#FFFFFF"
TEXT_DARK = "#1E293B"
MUTED = "#64748B"


class FirewallClientApp:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("İÜC | Fuzzy-RAdAC Güvenlik Duvarı & Deney İstemcisi")
        self.root.geometry("1320x770")
        self.root.minsize(1000, 640)
        self.root.configure(bg=BG)

        self.vm_bridge = VMBridge(BASE_DIR)
        self.local_backend = LocalBackend()
        self.backend = self.local_backend
        self.is_live_vm = False

        self.ui_queue = queue.Queue()
        self.test_stop_event = threading.Event()
        self.traffic_stop_event = threading.Event()
        self.test_thread = None
        self.traffic_thread = None

        self.risk_history = {}  # ip -> list[(t, risk, thresh)]
        self.t0_poll = time.time()
        self.selected_test_id = tk.IntVar(value=1)

        # Durum değişkenleri
        self.mode_var = tk.StringVar(value="adaptive")
        self.repeat_off_var = tk.BooleanVar(value=True)
        self.dyn_thresh_var = tk.BooleanVar(value=True)
        self.ids_fusion_var = tk.BooleanVar(value=True)
        self.ai_enabled_var = tk.BooleanVar(value=True)
        self.interval_var = tk.DoubleVar(value=0.5)
        self.conn_status_var = tk.StringVar(value="DURUM: YEREL EMÜLASYON (SALT BİLGİ)")
        self._status_state = "local"  # 'local' | 'connecting' | 'live' | 'error' | 'stopping'
        self._anim_phase = 0
        self._shutting_down = False

        # Firewall form değişkenleri
        self.target_ip_var = tk.StringVar(value="192.168.50.10")
        self.new_dyn_ip_var = tk.StringVar(value="192.168.50.11")
        self.fw_ports_var = tk.StringVar(value="8080,22")
        self.fw_rate_var = tk.IntVar(value=256)

        # Bağlam değişkenleri
        self.posture_var = tk.IntVar(value=10)
        self.sens_var = tk.IntVar(value=25)
        self.off_hours_var = tk.BooleanVar(value=False)

        self._logo_img = None
        self._window_icon = None
        self._result_photo = None

        self._set_window_icon()
        self._setup_styles()
        self._build_header()
        self._build_control_strip()
        self._build_notebook()

        # Açılışta VM'ler açıksa sessizce bağlanmayı dene + durum animasyonunu başlat
        self.root.after(180, self._animate_status_badge)
        self.root.after(400, self._auto_detect_vms)
        self.root.after(700, self._poll_gateway_loop)
        self.root.after(150, self._drain_ui_queue)

    def _set_window_icon(self):
        """Pencere sol üst köşesi ve Windows görev çubuğu simgesini İÜC logosu yapar."""
        if not os.path.exists(LOGO_PATH):
            return
        try:
            if HAS_PIL:
                img = Image.open(LOGO_PATH).convert("RGBA")
                if not os.path.exists(ICO_PATH):
                    img.save(ICO_PATH, format="ICO", sizes=[(16, 16), (32, 32), (48, 48), (64, 64)])
                if os.path.exists(ICO_PATH):
                    self.root.iconbitmap(default=ICO_PATH)
                self._window_icon = ImageTk.PhotoImage(img.resize((64, 64), Image.LANCZOS))
            else:
                self._window_icon = tk.PhotoImage(file=LOGO_PATH)
            self.root.iconphoto(True, self._window_icon)
        except Exception:
            pass

    def _setup_styles(self):
        style = ttk.Style()
        style.theme_use("clam")
        style.configure("TNotebook", background=BG, borderwidth=0)
        style.configure("TNotebook.Tab", padding=(18, 8), font=("Segoe UI", 10, "bold"))
        style.map("TNotebook.Tab", background=[("selected", CARD_BG)], foreground=[("selected", NAVY)])
        style.configure("Treeview", font=("Consolas", 9), rowheight=26)
        style.configure("Treeview.Heading", font=("Segoe UI", 9, "bold"), background="#E2E8F0", foreground=NAVY)

    def _build_header(self):
        hdr = tk.Frame(self.root, bg=NAVY, height=74)
        hdr.pack(fill="x", side="top")
        hdr.pack_propagate(False)

        # İstanbul Üniversitesi-Cerrahpaşa Simgesi
        if HAS_PIL and os.path.exists(LOGO_PATH):
            try:
                img = Image.open(LOGO_PATH).convert("RGBA").resize((56, 56), Image.LANCZOS)
                self._logo_img = ImageTk.PhotoImage(img)
                logo_lbl = tk.Label(hdr, image=self._logo_img, bg=NAVY)
                logo_lbl.pack(side="left", padx=(16, 12), pady=8)
            except Exception:
                pass
        elif os.path.exists(LOGO_PATH):
            try:
                raw_img = tk.PhotoImage(file=LOGO_PATH)
                scale = max(1, raw_img.width() // 56)
                self._logo_img = raw_img.subsample(scale, scale)
                tk.Label(hdr, image=self._logo_img, bg=NAVY).pack(side="left", padx=(16, 12), pady=8)
            except Exception:
                pass

        title_box = tk.Frame(hdr, bg=NAVY)
        title_box.pack(side="left", pady=10)
        tk.Label(
            title_box,
            text="Uyarlanabilir (Adaptive) Ağ Erişim Kontrolü — Gateway & Güvenlik Duvarı İstemcisi",
            font=("Segoe UI", 14, "bold"), fg="white", bg=NAVY,
        ).pack(anchor="w")
        tk.Label(
            title_box,
            text="İstanbul Üniversitesi-Cerrahpaşa  |  Fuzzy RAdAC + Dinamik IP + Tekrarlayan İhlal Cezalı Denetim Merkezi",
            font=("Segoe UI", 9), fg="#B8D4EE", bg=NAVY,
        ).pack(anchor="w")

        right_box = tk.Frame(hdr, bg=NAVY)
        right_box.pack(side="right", padx=16)

        # Tıklanamaz salt bilgi göstergesi (koyu gömülü telemetri şeridi + canlı animasyon)
        self.status_frame = tk.Frame(
            right_box, bg="#081624", highlightbackground="#255482",
            highlightthickness=1, relief="sunken", bd=1, cursor="arrow",
        )
        self.status_frame.pack(side="top", anchor="e", pady=(4, 5))
        self.status_canvas = tk.Canvas(
            self.status_frame, width=24, height=20, bg="#081624",
            highlightthickness=0, cursor="arrow",
        )
        self.status_canvas.pack(side="left", padx=(8, 4), pady=2)
        self.status_lbl = tk.Label(
            self.status_frame, textvariable=self.conn_status_var,
            font=("Consolas", 9, "bold"), bg="#081624", fg="#FCD34D",
            padx=6, pady=2, cursor="arrow",
        )
        self.status_lbl.pack(side="left", padx=(0, 6))

        btn_row = tk.Frame(right_box, bg=NAVY)
        btn_row.pack(side="top", anchor="e")
        tk.Button(
            btn_row, text="▶ VM'leri Başlat / Bağlan", command=self._connect_or_boot_vms,
            bg=TEAL, fg="white", relief="raised", bd=1, font=("Segoe UI", 9, "bold"), padx=10, pady=3, cursor="hand2",
        ).pack(side="left", padx=3)
        tk.Button(
            btn_row, text="Yerel Emülasyon", command=self._switch_to_local,
            bg="#334155", fg="white", relief="raised", bd=1, font=("Segoe UI", 9), padx=8, pady=3, cursor="hand2",
        ).pack(side="left", padx=3)
        self.btn_shutdown_all = tk.Button(
            btn_row, text="⏻ Her Şeyi Kapat", command=self._shutdown_everything,
            bg="#B91C1C", fg="white", relief="raised", bd=1, font=("Segoe UI", 9, "bold"), padx=10, pady=3, cursor="hand2",
        )
        self.btn_shutdown_all.pack(side="left", padx=(4, 0))

    def _build_control_strip(self):
        strip = tk.Frame(self.root, bg=CARD_BG, bd=1, relief="solid")
        strip.pack(fill="x", padx=12, pady=(8, 4))

        # Karar Modu Geçişi
        f_mode = tk.Frame(strip, bg=CARD_BG)
        f_mode.pack(side="left", padx=8, pady=6)
        tk.Label(f_mode, text="Karar Modu:", font=("Segoe UI", 9, "bold"), fg=NAVY, bg=CARD_BG).pack(side="left", padx=(0, 4))
        for val, text in [
            ("static", "Statik (NAC)"),
            ("additive", "Additive"),
            ("adaptive", "Hibrit (Fuzzy RAdAC)"),
        ]:
            tk.Radiobutton(
                f_mode, text=text, value=val, variable=self.mode_var,
                command=self._push_config, bg=CARD_BG, fg=TEXT_DARK,
                font=("Segoe UI", 9, "bold"), selectcolor="#E0F2FE",
            ).pack(side="left", padx=4)

        ttk.Separator(strip, orient="vertical").pack(side="left", fill="y", padx=6, pady=4)

        # Yeni Denetim Mekanizması Seçenekleri
        f_mech = tk.Frame(strip, bg=CARD_BG)
        f_mech.pack(side="left", padx=4, pady=6)
        tk.Checkbutton(
            f_mech, text="Tekrarlayan İhlal Cezası (On-Off)",
            variable=self.repeat_off_var, command=self._push_config,
            bg=CARD_BG, fg=RED, font=("Segoe UI", 9, "bold"),
        ).pack(side="left", padx=3)
        tk.Checkbutton(
            f_mech, text="Dinamik Eşik",
            variable=self.dyn_thresh_var, command=self._push_config,
            bg=CARD_BG, fg=BLUE, font=("Segoe UI", 9, "bold"),
        ).pack(side="left", padx=3)
        tk.Checkbutton(
            f_mech, text="IDS Füzyonu (Suricata)",
            variable=self.ids_fusion_var, command=self._push_config,
            bg=CARD_BG, fg="#7C3AED", font=("Segoe UI", 9, "bold"),
        ).pack(side="left", padx=3)
        tk.Checkbutton(
            f_mech, text="AI Anomali & Kalibrasyon",
            variable=self.ai_enabled_var, command=self._push_config,
            bg=CARD_BG, fg=TEAL, font=("Segoe UI", 9, "bold"),
        ).pack(side="left", padx=3)

        tk.Label(f_mech, text="Döngü(sn):", bg=CARD_BG, fg=MUTED, font=("Segoe UI", 9)).pack(side="left", padx=(4, 2))
        cb = ttk.Combobox(f_mech, values=[0.5, 0.8, 1.0, 1.5], textvariable=self.interval_var, width=4, state="readonly")
        cb.pack(side="left")
        cb.bind("<<ComboboxSelected>>", lambda _e: self._push_config())

        tk.Button(
            strip, text="🔄 Risk Sıfırla", command=self._reset_all_risks,
            bg="#475569", fg="white", relief="flat", font=("Segoe UI", 9, "bold"), padx=10, pady=4, cursor="hand2",
        ).pack(side="right", padx=8, pady=5)

    def _build_notebook(self):
        self.nb = ttk.Notebook(self.root)
        self.nb.pack(fill="both", expand=True, padx=12, pady=(4, 10))

        self.tab_fw = tk.Frame(self.nb, bg=BG)
        self.tab_lab = tk.Frame(self.nb, bg=BG)

        self.nb.add(self.tab_fw, text="  🛡 Güvenlik Duvarı & Gateway Kontrolü  ")
        self.nb.add(self.tab_lab, text="  🧪 Deney Alanı (7 Test)  ")

        self._build_firewall_tab()
        self._build_lab_tab()

    # =========================================================================
    # SEKMESİ 1: GÜVENLİK DUVARI & GATEWAY KONTROLÜ
    # =========================================================================
    def _build_firewall_tab(self):
        pw = ttk.PanedWindow(self.tab_fw, orient="horizontal")
        pw.pack(fill="both", expand=True, pady=6)

        left = tk.Frame(pw, bg=BG, width=410)
        right = tk.Frame(pw, bg=BG)
        pw.add(left, weight=1)
        pw.add(right, weight=3)

        # --- SOL KART 1: Dinamik IP & Firewall Kuralları ---
        c1 = tk.LabelFrame(left, text=" Dinamik IP Yönetimi & Güvenlik Duvarı Kuralları ", bg=CARD_BG, fg=NAVY, font=("Segoe UI", 10, "bold"), padx=10, pady=8)
        c1.pack(fill="x", padx=(0, 8), pady=(0, 8))

        r_add = tk.Frame(c1, bg=CARD_BG)
        r_add.pack(fill="x", pady=(0, 6))
        tk.Label(r_add, text="Yeni Dinamik IP:", bg=CARD_BG, font=("Segoe UI", 9)).pack(side="left")
        tk.Entry(r_add, textvariable=self.new_dyn_ip_var, width=15, font=("Consolas", 10)).pack(side="left", padx=6)
        tk.Button(
            r_add, text="+ IP Ekle / Oluştur", command=self._add_dynamic_ip,
            bg=BLUE, fg="white", relief="flat", font=("Segoe UI", 9, "bold"), padx=8, cursor="hand2",
        ).pack(side="left")

        r_sel = tk.Frame(c1, bg=CARD_BG)
        r_sel.pack(fill="x", pady=4)
        tk.Label(r_sel, text="Hedef IP (veya * tümü):", bg=CARD_BG, font=("Segoe UI", 9, "bold")).pack(side="left")
        self.ip_combo = ttk.Combobox(r_sel, textvariable=self.target_ip_var, values=["192.168.50.10", "192.168.50.11", "192.168.50.12", "*"], width=18)
        self.ip_combo.pack(side="right", padx=2)

        r_prm = tk.Frame(c1, bg=CARD_BG)
        r_prm.pack(fill="x", pady=4)
        tk.Label(r_prm, text="Port(lar):", bg=CARD_BG, font=("Segoe UI", 9)).pack(side="left")
        tk.Entry(r_prm, textvariable=self.fw_ports_var, width=12, font=("Consolas", 9)).pack(side="left", padx=(4, 10))
        tk.Label(r_prm, text="Hız (kbit):", bg=CARD_BG, font=("Segoe UI", 9)).pack(side="left")
        ttk.Combobox(r_prm, textvariable=self.fw_rate_var, values=[64, 128, 256, 512, 1024], width=6).pack(side="left", padx=4)

        bgrid = tk.Frame(c1, bg=CARD_BG)
        bgrid.pack(fill="x", pady=(6, 2))
        fw_buttons = [
            ("⛔ IP Engelle (DROP)", RED, lambda: self._send_fw_rule("DROP")),
            ("✅ Whitelist (ACCEPT)", TEAL, lambda: self._send_fw_rule("ACCEPT")),
            ("⚡ Hız Sınırla (tc)", ORANGE, lambda: self._send_fw_rule("RATELIMIT")),
            ("🚫 Port Engelle", "#7C3AED", lambda: self._send_fw_rule("REJECT_PORTS")),
            ("🔓 Seçili Kuralı Sil", "#475569", self._delete_ip_rules),
            ("🧹 Tüm Kuralları Temizle", "#1E293B", self._flush_firewall),
        ]
        for idx, (lbl, col, cmd) in enumerate(fw_buttons):
            btn = tk.Button(
                bgrid, text=lbl, command=cmd, bg=col, fg="white",
                relief="flat", font=("Segoe UI", 9, "bold"), pady=5, cursor="hand2",
            )
            btn.grid(row=idx // 2, column=idx % 2, sticky="ew", padx=3, pady=3)
        bgrid.columnconfigure(0, weight=1)
        bgrid.columnconfigure(1, weight=1)

        # --- SOL KART 2: Bağlam & Canlı Trafik / Saldırı Kontrolü ---
        c2 = tk.LabelFrame(left, text=" Bağlam Profili & Canlı Trafik / Saldırı Simülatörü ", bg=CARD_BG, fg=NAVY, font=("Segoe UI", 10, "bold"), padx=10, pady=8)
        c2.pack(fill="both", expand=True, padx=(0, 8))

        tk.Label(c2, text="Cihaz Güvenlik Duruşu Riski (0=Temiz, 85=Zafiyetli):", bg=CARD_BG, font=("Segoe UI", 9)).pack(anchor="w")
        tk.Scale(c2, from_=0, to=100, orient="horizontal", variable=self.posture_var, bg=CARD_BG, highlightthickness=0).pack(fill="x")

        tk.Label(c2, text="Hedef Kaynak Hassasiyeti (25=Genel, 85=Finans API):", bg=CARD_BG, font=("Segoe UI", 9)).pack(anchor="w")
        tk.Scale(c2, from_=10, to=100, orient="horizontal", variable=self.sens_var, bg=CARD_BG, highlightthickness=0).pack(fill="x")

        r_ctx = tk.Frame(c2, bg=CARD_BG)
        r_ctx.pack(fill="x", pady=4)
        tk.Checkbutton(r_ctx, text="Mesai Dışı Erişim (off_hours)", variable=self.off_hours_var, bg=CARD_BG, font=("Segoe UI", 9)).pack(side="left")
        tk.Button(r_ctx, text="Bağlamı Uygula", command=self._apply_manual_context, bg=BLUE, fg="white", relief="flat", font=("Segoe UI", 9, "bold"), padx=8).pack(side="right")

        ttk.Separator(c2, orient="horizontal").pack(fill="x", pady=8)

        r_trf1 = tk.Frame(c2, bg=CARD_BG)
        r_trf1.pack(fill="x", pady=2)
        tk.Button(
            r_trf1, text="▶ Normal Trafik Başlat", command=lambda: self._start_manual_traffic("normal"),
            bg=TEAL, fg="white", relief="flat", font=("Segoe UI", 9, "bold"), pady=4,
        ).pack(side="left", fill="x", expand=True, padx=(0, 3))
        tk.Button(
            r_trf1, text="▶ Port Taraması Başlat", command=lambda: self._start_manual_traffic("attack"),
            bg=RED, fg="white", relief="flat", font=("Segoe UI", 9, "bold"), pady=4,
        ).pack(side="left", fill="x", expand=True, padx=3)

        r_trf2 = tk.Frame(c2, bg=CARD_BG)
        r_trf2.pack(fill="x", pady=4)
        tk.Button(
            r_trf2, text="■ Trafiği Durdur", command=self._stop_manual_traffic,
            bg="#1E293B", fg="white", relief="flat", font=("Segoe UI", 9, "bold"), pady=4,
        ).pack(side="left", fill="x", expand=True, padx=(0, 3))
        tk.Button(
            r_trf2, text="HTTP 80 Test", command=lambda: self._single_probe(80),
            bg="#E2E8F0", fg=NAVY, relief="flat", font=("Segoe UI", 9, "bold"), pady=4,
        ).pack(side="left", padx=2)
        tk.Button(
            r_trf2, text="Port 8080 Test", command=lambda: self._single_probe(8080),
            bg="#E2E8F0", fg=NAVY, relief="flat", font=("Segoe UI", 9, "bold"), pady=4,
        ).pack(side="left", padx=2)
        tk.Button(
            r_trf2, text="L7 SQLi", command=self._single_l7_attack,
            bg="#7C3AED", fg="white", relief="flat", font=("Segoe UI", 9, "bold"), padx=6, pady=4, cursor="hand2",
        ).pack(side="left", padx=2)
        tk.Button(
            r_trf2, text="Gizli Bot", command=self._single_evasive_bot,
            bg="#0D9488", fg="white", relief="flat", font=("Segoe UI", 9, "bold"), padx=6, pady=4, cursor="hand2",
        ).pack(side="left", padx=2)

        # --- SAĞ PANEL: Canlı Tablo + Alt Sekmeler (Grafik / iptables / Log) ---
        c3 = tk.LabelFrame(right, text=" Canlı Dinamik IP & Gateway Karar Tablosu ", bg=CARD_BG, fg=NAVY, font=("Segoe UI", 10, "bold"), padx=8, pady=6)
        c3.pack(fill="x", pady=(0, 8))

        cols = ("ip", "mode", "rate", "ports", "risk", "thresh", "viol", "tier", "action")
        self.ip_tree = ttk.Treeview(c3, columns=cols, show="headings", height=5)
        headings = [
            ("ip", "İstemci IP", 120), ("mode", "Mod", 75), ("rate", "Hız (/s)", 65),
            ("ports", "Portlar", 55), ("risk", "Risk Skoru", 80), ("thresh", "Eşik", 60),
            ("viol", "İhlal #", 55), ("tier", "PEP Kademesi", 145), ("action", "Aksiyon", 175),
        ]
        for k, txt, w in headings:
            self.ip_tree.heading(k, text=txt)
            self.ip_tree.column(k, width=w, anchor="center")
        self.ip_tree.pack(fill="x")
        self.ip_tree.bind("<<TreeviewSelect>>", self._on_tree_select)

        # Alt notebook: Canlı Risk Grafiği | Aktif iptables/tc | Olay Logu
        sub_nb = ttk.Notebook(right)
        sub_nb.pack(fill="both", expand=True)

        f_plot = tk.Frame(sub_nb, bg=CARD_BG)
        f_ipt = tk.Frame(sub_nb, bg=CARD_BG)
        f_log = tk.Frame(sub_nb, bg=CARD_BG)
        sub_nb.add(f_plot, text=" 📈 Canlı Risk & Eşik Grafiği ")
        sub_nb.add(f_ipt, text=" 🔥 Aktif iptables / tc Kuralları ")
        sub_nb.add(f_log, text=" 📜 Güvenlik Duvarı Olay Logu ")

        self.live_fig = Figure(figsize=(7.5, 3.6), dpi=100)
        self.live_ax = self.live_fig.add_subplot(111)
        self.live_canvas = FigureCanvasTkAgg(self.live_fig, master=f_plot)
        self.live_canvas.get_tk_widget().pack(fill="both", expand=True)

        self.ipt_text = tk.Text(f_ipt, font=("Consolas", 9), bg="#0F172A", fg="#E2E8F0", wrap="none")
        self.ipt_text.pack(fill="both", expand=True, padx=4, pady=4)

        self.fw_log_text = tk.Text(f_log, font=("Consolas", 9), bg="#0F172A", fg="#A7F3D0", wrap="word")
        self.fw_log_text.pack(fill="both", expand=True, padx=4, pady=4)

    # =========================================================================
    # SEKMESİ 2: DENEY ALANI (5 TEST)
    # =========================================================================
    def _build_lab_tab(self):
        top_bar = tk.Frame(self.tab_lab, bg=CARD_BG, bd=1, relief="solid")
        top_bar.pack(fill="x", pady=(6, 8))

        tk.Label(
            top_bar, text="DENEY LABORATUVARI (7 TEST — AI İZOLASYON ORMANI + L4 DAVRANIŞ + SURICATA L7 IDS)",
            font=("Segoe UI", 11, "bold"), fg=NAVY, bg=CARD_BG,
        ).pack(side="left", padx=12, pady=8)

        self.btn_start_test = tk.Button(
            top_bar, text="▶ Seçili Testi Başlat", command=self._start_selected_test,
            bg=TEAL, fg="white", relief="flat", font=("Segoe UI", 10, "bold"), padx=14, pady=5, cursor="hand2",
        )
        self.btn_start_test.pack(side="right", padx=(4, 12), pady=6)

        self.btn_stop_test = tk.Button(
            top_bar, text="■ Testi Durdur", command=self._stop_selected_test,
            bg=RED, fg="white", relief="flat", font=("Segoe UI", 10, "bold"), padx=12, pady=5, state="disabled", cursor="hand2",
        )
        self.btn_stop_test.pack(side="right", padx=4, pady=6)

        tk.Button(
            top_bar, text="📂 Sonuç / CSV Aç", command=self._open_result_file,
            bg="#475569", fg="white", relief="flat", font=("Segoe UI", 9, "bold"), padx=10, pady=5, cursor="hand2",
        ).pack(side="right", padx=4, pady=6)

        tk.Button(
            top_bar, text="📁 Klasör", command=lambda: os.startfile(RESULTS_DIR),
            bg="#64748B", fg="white", relief="flat", font=("Segoe UI", 9), padx=8, pady=5, cursor="hand2",
        ).pack(side="right", padx=(4, 0), pady=6)

        body = ttk.PanedWindow(self.tab_lab, orient="horizontal")
        body.pack(fill="both", expand=True)

        left_list = tk.Frame(body, bg=BG, width=410)
        right_res = tk.Frame(body, bg=BG)
        body.add(left_list, weight=1)
        body.add(right_res, weight=2)

        # 6 Test Kartı
        for item in TEST_CATALOG:
            card = tk.Frame(left_list, bg=CARD_BG, bd=1, relief="solid", padx=8, pady=5)
            card.pack(fill="x", padx=(0, 8), pady=(0, 5))
            tk.Radiobutton(
                card, text=item["name"], variable=self.selected_test_id, value=item["id"],
                bg=CARD_BG, fg=NAVY, font=("Segoe UI", 9, "bold"), anchor="w", justify="left",
            ).pack(fill="x")
            tk.Label(
                card, text=item["desc"], bg=CARD_BG, fg=MUTED,
                font=("Segoe UI", 8), wraplength=365, justify="left",
            ).pack(fill="x", padx=(22, 0), pady=(1, 0))

        # Özet Kutu
        self.summary_var = tk.StringVar(value="Soldan 1..7 numaralı testlerden birini seçip 'Seçili Testi Başlat' butonuna basın.")
        sum_card = tk.LabelFrame(right_res, text=" Test Özeti & Bulgular ", bg=CARD_BG, fg=NAVY, font=("Segoe UI", 9, "bold"), padx=10, pady=6)
        sum_card.pack(fill="x", pady=(0, 6))
        tk.Label(sum_card, textvariable=self.summary_var, bg=CARD_BG, fg=TEXT_DARK, font=("Segoe UI", 10, "bold"), justify="left", anchor="w").pack(fill="x")

        # Sağ Alt Bölme: Canlı Log + Üretilen Grafik / CSV Çizim Tuvali
        sub_pw = ttk.PanedWindow(right_res, orient="vertical")
        sub_pw.pack(fill="both", expand=True)

        f_tlog = tk.LabelFrame(sub_pw, text=" Canlı Test Logu ", bg=CARD_BG, fg=NAVY, font=("Segoe UI", 9, "bold"))
        f_timg = tk.LabelFrame(sub_pw, text=" Test Çıktı Grafiği (results/*.png | *.csv) ", bg=CARD_BG, fg=NAVY, font=("Segoe UI", 9, "bold"))
        sub_pw.add(f_tlog, weight=1)
        sub_pw.add(f_timg, weight=3)

        self.test_log = tk.Text(f_tlog, font=("Consolas", 9), bg="#0F172A", fg="#E2E8F0", height=5, wrap="word")
        self.test_log.pack(fill="both", expand=True, padx=4, pady=4)

        self.test_img_label = tk.Label(f_timg, text="(Test tamamlandığında veya 'Sonuç / CSV Aç' ile seçildiğinde grafik burada çizilir)", bg=CARD_BG, fg=MUTED, font=("Segoe UI", 10))
        self.test_img_label.pack(fill="both", expand=True, padx=4, pady=4)

        self.csv_fig = Figure(figsize=(5.5, 2.8), dpi=100)
        self.csv_canvas = FigureCanvasTkAgg(self.csv_fig, master=f_timg)

    # =========================================================================
    # ARKA PLAN İŞLEMLERİ & GÜVENLİK DUVARI AKSİYONLARI
    # =========================================================================
    def _log_fw(self, msg: str):
        ts = time.strftime("%H:%M:%S")
        self.fw_log_text.insert("end", f"[{ts}] {msg}\n")
        self.fw_log_text.see("end")

    def _auto_detect_vms(self):
        def worker():
            try:
                self.vm_bridge.discover_ssh()
                if self.vm_bridge.is_connected():
                    self.ui_queue.put(("vm_connected", None))
            except Exception:
                pass
        threading.Thread(target=worker, daemon=True).start()

    def _set_status_state(self, state: str, text: str):
        self._status_state = state
        self.conn_status_var.set(text)
        palette = {
            "live": ("#6EE7B7", "#1F8A70"),
            "connecting": ("#7DD3FC", "#38BDF8"),
            "local": ("#FCD34D", "#B45309"),
            "error": ("#FCA5A5", "#DC2626"),
            "stopping": ("#FCA5A5", "#EF4444"),
        }
        fg_col, border_col = palette.get(state, ("#E2E8F0", "#255482"))
        self.status_lbl.configure(fg=fg_col)
        self.status_frame.configure(highlightbackground=border_col)

    def _animate_status_badge(self):
        """Salt bilgi göstergesindeki canlı radar/spinner animasyonunu günceller."""
        if self._shutting_down:
            return
        try:
            c = self.status_canvas
            c.delete("all")
            self._anim_phase = (self._anim_phase + 1) % 8
            st = self._status_state
            cx, cy = 12, 10
            if st == "connecting":
                start_deg = (self._anim_phase * 45) % 360
                c.create_oval(cx - 7, cy - 7, cx + 7, cy + 7, outline="#1E3A5F", width=2)
                c.create_arc(cx - 7, cy - 7, cx + 7, cy + 7, start=start_deg, extent=130, style="arc", outline="#38BDF8", width=2.5)
            elif st == "live":
                halo_r = 4 + (self._anim_phase % 5) * 1.3
                halo_col = ("#065F46", "#047857", "#059669", "#10B981", "#34D399")[self._anim_phase % 5]
                c.create_oval(cx - halo_r, cy - halo_r, cx + halo_r, cy + halo_r, outline=halo_col, width=1.6)
                c.create_oval(cx - 3.5, cy - 3.5, cx + 3.5, cy + 3.5, fill="#10B981", outline="#A7F3D0")
            elif st in ("stopping", "error"):
                r = 4 + (self._anim_phase % 2) * 3
                c.create_oval(cx - r, cy - r, cx + r, cy + r, outline="#EF4444", width=1.6)
                c.create_oval(cx - 3.5, cy - 3.5, cx + 3.5, cy + 3.5, fill="#EF4444", outline="#FECACA")
            else:
                dot_col = "#F59E0B" if self._anim_phase % 4 < 2 else "#FBBF24"
                c.create_oval(cx - 6, cy - 6, cx + 6, cy + 6, outline="#78350F", width=1.2)
                c.create_oval(cx - 3.5, cy - 3.5, cx + 3.5, cy + 3.5, fill=dot_col, outline="")
        except Exception:
            return
        self.root.after(220, self._animate_status_badge)

    def _connect_or_boot_vms(self):
        self._set_status_state("connecting", "DURUM: VM'LER KONTROL EDİLİYOR...")

        def worker():
            try:
                self.ui_queue.put(("fw_log", "Çalışan VMware VM'leri hızlı taranıyor..."))
                info = self.vm_bridge.discover_ssh()
                if len(info) < 3:
                    self.vm_bridge.boot_all_vms(lambda m: self.ui_queue.put(("fw_log", m)))
                self.vm_bridge.ensure_infrastructure(lambda m: self.ui_queue.put(("fw_log", m)))
                self.ui_queue.put(("vm_connected", None))
            except Exception as e:
                self.ui_queue.put(("vm_error", str(e)))

        threading.Thread(target=worker, daemon=True).start()

    def _switch_to_local(self):
        self.backend = self.local_backend
        self.is_live_vm = False
        self._set_status_state("local", "DURUM: YEREL EMÜLASYON (SALT BİLGİ)")
        self._log_fw("Yerel emülasyon arka ucuna geçildi.")

    def _shutdown_everything(self):
        """Testleri, canlı trafiği, Gateway/Server/Client servislerini ve 3 VM'i durdurup istemciyi kapatır."""
        self.test_stop_event.set()
        self.traffic_stop_event.set()
        self.btn_shutdown_all.configure(state="disabled", text="Kapatılıyor...")
        self._set_status_state("stopping", "DURUM: TÜM SİSTEM & VM'LER KAPATILIYOR...")
        self._log_fw("[KAPAT] Arka plan servisleri ve tüm VM'ler kapatılıyor...")

        def worker():
            try:
                self.vm_bridge.shutdown_all_vms(lambda m: self.ui_queue.put(("fw_log", m)))
            except Exception as e:
                self.ui_queue.put(("fw_log", f"[KAPAT UYARI] {e}"))
            self.ui_queue.put(("shutdown_complete", None))

        threading.Thread(target=worker, daemon=True).start()

    def _push_config(self):
        payload = {
            "mode": self.mode_var.get(),
            "repeat_offender_enabled": self.repeat_off_var.get(),
            "dynamic_threshold_enabled": self.dyn_thresh_var.get(),
            "ids_fusion_enabled": self.ids_fusion_var.get(),
            "ai_enabled": self.ai_enabled_var.get(),
            "interval": float(self.interval_var.get()),
        }
        def worker():
            try:
                self.backend.gw_post("/config", payload)
                self.ui_queue.put(("fw_log", f"Motor ayarlandı: mod={payload['mode']} | On-Off={payload['repeat_offender_enabled']} | Dinamik={payload['dynamic_threshold_enabled']} | IDS={payload['ids_fusion_enabled']} | AI={payload['ai_enabled']}"))
            except Exception as e:
                self.ui_queue.put(("fw_log", f"[HATA] Ayar gönderilemedi: {e}"))
        threading.Thread(target=worker, daemon=True).start()

    def _reset_all_risks(self):
        threading.Thread(
            target=lambda: self.backend.gw_post("/config", {"reset_states": True}),
            daemon=True,
        ).start()
        self.risk_history.clear()
        self._log_fw("Tüm IP risk hafızaları ve ihlal sayaçları sıfırlandı.")

    def _add_dynamic_ip(self):
        ip = self.new_dyn_ip_var.get().strip()
        if not ip:
            return
        self.target_ip_var.set(ip)
        vals = list(self.ip_combo["values"])
        if ip not in vals:
            self.ip_combo["values"] = vals + [ip]

        def worker():
            try:
                self.backend.client_probe(["ensure-ip", "--ip", ip])
                self.backend.gw_post("/context/update", {"client_ip": ip, "device_posture_risk": 10.0})
                self.ui_queue.put(("fw_log", f"Dinamik IP eklendi & ağa tanıtıldı: {ip}"))
            except Exception as e:
                self.ui_queue.put(("fw_log", f"[HATA] Dinamik IP eklenemedi ({ip}): {e}"))
        threading.Thread(target=worker, daemon=True).start()

    def _send_fw_rule(self, action: str):
        ip = self.target_ip_var.get().strip()
        ports = self.fw_ports_var.get().strip()
        rate = int(self.fw_rate_var.get() or 256)
        payload = {"ip": ip, "action": action, "ports": ports, "rate_kbit": rate}

        def worker():
            try:
                self.backend.gw_post("/firewall/rule", payload)
                self.ui_queue.put(("fw_log", f"Kural eklendi: {action} | Hedef={ip} | Port={ports or '-'} | Hız={rate}kbit"))
            except Exception as e:
                self.ui_queue.put(("fw_log", f"[HATA] Kural eklenemedi: {e}"))
        threading.Thread(target=worker, daemon=True).start()

    def _delete_ip_rules(self):
        ip = self.target_ip_var.get().strip()
        def worker():
            self.backend.gw_post("/firewall/delete", {"ip": ip})
            self.backend.gw_post("/ip/reset", {"ip": ip})
            self.ui_queue.put(("fw_log", f"Manuel kurallar ve ihlal kaydı silindi: {ip}"))
        threading.Thread(target=worker, daemon=True).start()

    def _flush_firewall(self):
        def worker():
            self.backend.gw_post("/firewall/flush", {})
            self.ui_queue.put(("fw_log", "TÜM güvenlik duvarı kuralları (iptables/tc) ve ihlaller temizlendi (Flush)."))
        threading.Thread(target=worker, daemon=True).start()

    def _apply_manual_context(self):
        ip = self.target_ip_var.get().strip()
        if ip in ("*", "ANY", "0.0.0.0/0", ""):
            ip = "192.168.50.10"
        payload = {
            "client_ip": ip,
            "device_posture_risk": float(self.posture_var.get()),
            "resource_sensitivity": float(self.sens_var.get()),
            "off_hours": bool(self.off_hours_var.get()),
        }
        threading.Thread(target=lambda: self.backend.gw_post("/context/update", payload), daemon=True).start()
        self._log_fw(f"Bağlam güncellendi ({ip}): posture={payload['device_posture_risk']}, sens={payload['resource_sensitivity']}, off_hours={payload['off_hours']}")

    def _single_probe(self, port: int):
        ip = self.target_ip_var.get().strip()
        if ip in ("*", "ANY", ""):
            ip = "192.168.50.10"
        def worker():
            try:
                res = self.backend.client_probe(["http", "--ip", ip, "--port", str(port)])
                status = f"BAŞARILI ({res.get('latency_ms')} ms)" if res.get("ok") else "ENGELLENDİ / ZAMAN AŞIMI"
                self.ui_queue.put(("fw_log", f"Tekil İstek [{ip} -> Port {port}]: {status}"))
            except Exception as e:
                self.ui_queue.put(("fw_log", f"[HATA] İstek başarısız: {e}"))
        threading.Thread(target=worker, daemon=True).start()

    def _single_l7_attack(self):
        ip = self.target_ip_var.get().strip()
        if ip in ("*", "ANY", ""):
            ip = "192.168.50.10"
        def worker():
            try:
                res = self.backend.client_probe(["l7-attack", "--ip", ip, "--port", "80", "--path", "/api?id=1%20or%201=1"])
                status = f"GEÇTİ (HTTP 200, {res.get('latency_ms')} ms)" if res.get("ok") else "ENGELLENDİ / KARANTİNA"
                self.ui_queue.put(("fw_log", f"[L7 SQLi] {ip} -> /api?id=1 or 1=1 : {status}"))
            except Exception as e:
                self.ui_queue.put(("fw_log", f"[HATA] L7 probe hatası: {e}"))
        threading.Thread(target=worker, daemon=True).start()

    def _single_evasive_bot(self):
        ip = self.target_ip_var.get().strip()
        if ip in ("*", "ANY", ""):
            ip = "192.168.50.10"
        def worker():
            try:
                res = self.backend.client_probe(["evasive-bot", "--ip", ip, "--count", "12", "--interval", "0.08"])
                self.ui_queue.put(("fw_log", f"[GİZLİ BOT / AI TESTİ] {ip} -> Ulaşan: {res.get('reached')}/{res.get('attempted')} (Engellenen: {res.get('blocked')})"))
            except Exception as e:
                self.ui_queue.put(("fw_log", f"[HATA] Gizli bot probe hatası: {e}"))
        threading.Thread(target=worker, daemon=True).start()

    def _start_manual_traffic(self, kind: str):
        self._stop_manual_traffic()
        self.traffic_stop_event.clear()
        ip = self.target_ip_var.get().strip()
        if ip in ("*", "ANY", ""):
            ip = "192.168.50.10"

        def worker():
            self.ui_queue.put(("fw_log", f"Canlı trafik başlatıldı ({kind.upper()}) -> Kaynak: {ip}"))
            while not self.traffic_stop_event.is_set():
                try:
                    if kind == "attack":
                        self.backend.gw_post("/context/update", {
                            "client_ip": ip, "device_posture_risk": 75.0, "off_hours": True,
                            "resource_sensitivity": 85.0, "simulated_conn_rate_override": 68.0,
                            "simulated_unique_ports_override": 18, "simulated_syn_override": 5,
                        })
                        r = self.backend.client_probe(["scan", "--ip", ip])
                        self.ui_queue.put(("fw_log", f"[SALDIRI] {ip} Nmap/Port Taraması -> Ulaşılan Port: {r.get('reached')}/{r.get('attempted')}"))
                    else:
                        self.backend.gw_post("/context/update", {
                            "client_ip": ip, "device_posture_risk": float(self.posture_var.get()),
                            "off_hours": bool(self.off_hours_var.get()), "resource_sensitivity": float(self.sens_var.get()),
                            "simulated_conn_rate_override": 3.0, "simulated_unique_ports_override": 1, "simulated_syn_override": 0,
                        })
                        r = self.backend.client_probe(["http", "--ip", ip, "--port", "80"])
                        self.ui_queue.put(("fw_log", f"[NORMAL] {ip} -> Port 80: {'200 OK (' + str(r.get('latency_ms')) + ' ms)' if r.get('ok') else 'ENGELLENDİ'}"))
                except Exception as e:
                    self.ui_queue.put(("fw_log", f"[HATA] Trafik hatası: {e}"))
                if self.traffic_stop_event.wait(0.8):
                    break
            self.ui_queue.put(("fw_log", f"Canlı trafik durduruldu ({ip})."))

        self.traffic_thread = threading.Thread(target=worker, daemon=True)
        self.traffic_thread.start()

    def _stop_manual_traffic(self):
        self.traffic_stop_event.set()

    def _on_tree_select(self, _evt):
        sel = self.ip_tree.selection()
        if sel:
            vals = self.ip_tree.item(sel[0], "values")
            if vals:
                self.target_ip_var.set(vals[0])

    # =========================================================================
    # DENEY ALANI (5 TEST BAŞLAT / DURDUR)
    # =========================================================================
    def _start_selected_test(self):
        if self.test_thread and self.test_thread.is_alive():
            return
        tid = int(self.selected_test_id.get())
        self.test_stop_event.clear()
        self.btn_start_test.configure(state="disabled")
        self.btn_stop_test.configure(state="normal")
        self.test_log.delete("1.0", "end")
        self.summary_var.set(f"Test {tid} çalıştırılıyor...")

        def worker():
            runner = TestLabRunner(self.backend)
            try:
                res = runner.run_test(tid, lambda m: self.ui_queue.put(("test_log", m)), self.test_stop_event)
                self.ui_queue.put(("test_done", res))
            except Exception as e:
                self.ui_queue.put(("test_error", str(e)))

        self.test_thread = threading.Thread(target=worker, daemon=True)
        self.test_thread.start()

    def _stop_selected_test(self):
        self.test_stop_event.set()
        self.ui_queue.put(("test_log", "[DURDURULUYOR] Test kullanıcı tarafından durduruluyor..."))

    # =========================================================================
    # CANLI POLLING & UI KUYRUĞU
    # =========================================================================
    def _poll_gateway_loop(self):
        if self._shutting_down:
            return
        def fetch():
            try:
                st = self.backend.gw_get("/status", timeout=1.5)
                self.ui_queue.put(("gw_status", st))
            except Exception:
                pass
        threading.Thread(target=fetch, daemon=True).start()
        self.root.after(800, self._poll_gateway_loop)

    def _drain_ui_queue(self):
        if self._shutting_down:
            return
        while True:
            try:
                kind, payload = self.ui_queue.get_nowait()
            except queue.Empty:
                break

            if kind == "vm_connected":
                self.backend = self.vm_bridge
                self.is_live_vm = True
                self._set_status_state("live", "DURUM: CANLI 3-VM ORTAMI BAĞLI")
                self._log_fw("Canlı 3-VM ortamına bağlanıldı (Gateway Port 9999 aktif).")
            elif kind == "vm_error":
                self._set_status_state("error", "DURUM: VM HATASI — YEREL MOD")
                self._log_fw(f"[HATA] VM başlatma/bağlantı hatası: {payload}")
            elif kind == "shutdown_complete":
                self._shutting_down = True
                try:
                    self.root.destroy()
                except Exception:
                    pass
                return
            elif kind == "fw_log":
                self._log_fw(payload)
            elif kind == "gw_status":
                self._render_gw_status(payload)
            elif kind == "test_log":
                self.test_log.insert("end", payload + "\n")
                self.test_log.see("end")
            elif kind == "test_done":
                self.btn_start_test.configure(state="normal")
                self.btn_stop_test.configure(state="disabled")
                if payload.get("stopped"):
                    self.summary_var.set("Test kullanıcı tarafından durduruldu.")
                else:
                    lines = "\n".join(f"• {s}" for s in payload.get("summary", []))
                    self.summary_var.set(f"{payload.get('title')}\n{lines}")
                    png = payload.get("png_path")
                    if png and os.path.exists(png):
                        self._show_result_png(png)
            elif kind == "test_error":
                self.btn_start_test.configure(state="normal")
                self.btn_stop_test.configure(state="disabled")
                self.summary_var.set(f"Test hatası: {payload}")

        self.root.after(120, self._drain_ui_queue)

    def _render_gw_status(self, st: dict):
        ips = st.get("ips", {})
        feats = st.get("features", {})

        existing_vals = set(self.ip_combo["values"])
        for ip in ips.keys():
            if ip not in existing_vals:
                self.ip_combo["values"] = tuple(sorted(existing_vals | set(ips.keys()) | {"*"}))
                break

        selected_ip = self.target_ip_var.get().strip()
        for row in self.ip_tree.get_children():
            self.ip_tree.delete(row)

        t_now = round(time.time() - self.t0_poll, 1)
        for ip, dec in sorted(ips.items()):
            f = feats.get(ip, {})
            rate = f.get("conn_rate", f.get("simulated_conn_rate_override", "-"))
            ports = f.get("unique_ports", f.get("simulated_unique_ports_override", "-"))
            self.ip_tree.insert(
                "", "end",
                values=(
                    ip, dec.get("mode", "-"), rate, ports,
                    dec.get("risk_score", 0.0), dec.get("dynamic_threshold", 80.0),
                    dec.get("violation_count", 0), dec.get("tier", "-"), dec.get("action", "-"),
                ),
            )
            hist = self.risk_history.setdefault(ip, [])
            hist.append((t_now, float(dec.get("risk_score", 0.0)), float(dec.get("dynamic_threshold", 80.0))))
            if len(hist) > 60:
                hist.pop(0)

        # Aktif iptables & tc görünümü
        ipt = st.get("iptables_rules", "")
        tc = st.get("tc_rules", "")
        man = st.get("manual_rules", {})
        full_fw_txt = f"=== MANUEL KURALLAR ({len(man)}) ===\n"
        for k, v in man.items():
            full_fw_txt += f"  - {k}: {v}\n"
        full_fw_txt += f"\n=== IPTABLES PEP_ENFORCE ===\n{ipt}\n\n=== TC TRAFFIC CONTROL ===\n{tc}"
        self.ipt_text.delete("1.0", "end")
        self.ipt_text.insert("1.0", full_fw_txt)

        # Canlı Risk Grafiği (seçili IP veya ilk IP)
        plot_ip = selected_ip if selected_ip in self.risk_history else (next(iter(self.risk_history), None))
        if plot_ip and self.risk_history.get(plot_ip):
            pts = self.risk_history[plot_ip]
            xs = [p[0] for p in pts]
            rs = [p[1] for p in pts]
            ts = [p[2] for p in pts]
            self.live_ax.clear()
            self.live_ax.plot(xs, rs, color=RED, linewidth=2.2, label=f"Risk Skoru ({plot_ip})")
            self.live_ax.plot(xs, ts, "--", color=BLUE, linewidth=1.6, label="Dinamik Karantina Eşiği")
            self.live_ax.set_ylim(0, 105)
            self.live_ax.set_xlabel("Zaman (sn)")
            self.live_ax.set_ylabel("Skor")
            self.live_ax.set_title(f"Canlı Risk Takibi — {plot_ip} ({st.get('mode')})", fontsize=10, fontweight="bold")
            self.live_ax.grid(True, linestyle=":", alpha=0.6)
            self.live_ax.legend(loc="upper left", fontsize=8)
            self.live_fig.tight_layout()
            self.live_canvas.draw_idle()

    def _open_result_file(self):
        path = filedialog.askopenfilename(
            initialdir=RESULTS_DIR,
            title="Deney Sonucu Seç — İstemci İçinde Çiz (CSV / PNG)",
            filetypes=[
                ("Deney Verileri & Grafikler", "*.csv *.png"),
                ("CSV Veri Dosyaları (*.csv)", "*.csv"),
                ("PNG Grafikleri (*.png)", "*.png"),
                ("Tüm Dosyalar", "*.*"),
            ],
        )
        if not path:
            return
        ext = os.path.splitext(path)[1].lower()
        if ext == ".csv":
            self._show_result_csv(path)
        elif ext == ".png":
            self.summary_var.set(f"Kayıtlı Grafik: {os.path.basename(path)}")
            self.test_log.insert("end", f"[PNG] Arayüzde açıldı: {os.path.basename(path)}\n")
            self.test_log.see("end")
            self._show_result_png(path)
        else:
            os.startfile(path)

    def _show_result_csv(self, csv_path: str):
        try:
            self.test_img_label.pack_forget()
            self.csv_canvas.get_tk_widget().pack(fill="both", expand=True, padx=4, pady=4)
            self.csv_canvas.get_tk_widget().update_idletasks()
            lines = plot_csv_to_figure(csv_path, self.csv_fig)
            self.csv_canvas.draw()
            fname = os.path.basename(csv_path)
            summary_bullets = "\n".join(f"• {ln}" for ln in lines[:4])
            self.summary_var.set(f"CSV Grafiği ({fname})\n{summary_bullets}")
            self.test_log.insert("end", f"[CSV -> MATPLOTLIB] {fname} çizildi:\n" + "\n".join(f"  - {ln}" for ln in lines) + "\n")
            self.test_log.see("end")
        except Exception as e:
            self.summary_var.set(f"CSV çizim hatası: {e}")

    def _show_result_png(self, png_path: str):
        try:
            self.csv_canvas.get_tk_widget().pack_forget()
            self.test_img_label.pack(fill="both", expand=True, padx=4, pady=4)
            self.test_img_label.update_idletasks()
            if HAS_PIL:
                img = Image.open(png_path)
                lbl_w = self.test_img_label.winfo_width()
                lbl_h = self.test_img_label.winfo_height()
                max_w = max(560, (lbl_w if lbl_w > 100 else 720) - 20)
                max_h = max(230, (lbl_h if lbl_h > 100 else 280) - 16)
                img.thumbnail((max_w, max_h), Image.LANCZOS)
                self._result_photo = ImageTk.PhotoImage(img)
            else:
                self._result_photo = tk.PhotoImage(file=png_path).subsample(2, 2)
            self.test_img_label.configure(image=self._result_photo, text="")
        except Exception as e:
            self.test_img_label.configure(text=f"Grafik yüklenemedi: {e}")


def main():
    if os.name == "nt":
        try:
            import ctypes
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("IUC.FuzzyRAdAC.FirewallClient.1")
        except Exception:
            pass
    root = tk.Tk()
    FirewallClientApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
