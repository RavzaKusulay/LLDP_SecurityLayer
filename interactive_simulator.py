import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext, filedialog, simpledialog
import threading
import time
import os
import json
import random
from datetime import datetime
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization
from pathlib import Path

try:
    from lldp_secure import LLDPSecureOrchestrator
except ImportError:
    messagebox.showerror("Error", "lldp_secure module not found. Please ensure it's in the same directory.")
    exit()


# ==================== PINK-PURPLE WARM THEME ====================
THEME = {
    "bg_dark": "#fef7fb",       # Sıcak pembe-mor arka plan
    "bg_darker": "#fdf2f8",     # Hafif pembe gölgeler
    "bg_panel": "#ffffff",      # Beyaz paneller
    "bg_light": "#ffffff",      # Aydınlık alanlar
    "accent_blue": "#7c3aed",   # Mor-mavi
    "accent_purple": "#a855f7", # Parlak mor
    "accent_red": "#ec4899",    # Pembe-kırmızı (magenta)
    "accent_orange": "#f3607b", # Turuncu yerine pembe tonu
    "accent_green": "#10b981",  # Mint yeşil (pembe ile uyumlu)
    "accent_cyan": "#06b6d4",   # Cyan (mor ile uyumlu)
    "text_primary": "#1f2937",  # Ana metin
    "text_secondary": "#6b7280",# İkincil metin
    "text_tertiary": "#9ca3af", # Üçüncül metin
    "success": "#10b981",       # Başarı
    "error": "#ec4899",         # Hata (pembe)
    "warning": "#f59e0b",       # Uyarı (sarı yerine altın)
    "info": "#7c3aed"           # Bilgi (mor)
}

# ==================== SVG ICON GENERATOR ====================
def create_device_svg(device_type, size=64):
    """SVG formatında cihaz ikonları oluştur"""
    colors = {
        "Router": "#ec4899",     # Pembe (turuncu yerine)
        "Switch": "#0085ff", 
        "PC": "#34c759",
        "Server": "#af52de"
    }
    color = colors.get(device_type, "#0085ff")
    
    svg = f"""<svg width="{size}" height="{size}" viewBox="0 0 100 100" xmlns="http://www.w3.org/2000/svg">
    <defs>
        <linearGradient id="grad" x1="0%" y1="0%" x2="100%" y2="100%">
            <stop offset="0%" style="stop-color:{color};stop-opacity:1" />
            <stop offset="100%" style="stop-color:{color}88;stop-opacity:1" />
        </linearGradient>
    </defs>
    """
    
    if device_type == "Router":
        svg += """
    <rect x="20" y="30" width="60" height="40" rx="5" fill="url(#grad)" stroke="#fff" stroke-width="2"/>
    <circle cx="30" cy="50" r="3" fill="#fff"/>
    <circle cx="50" cy="50" r="3" fill="#fff"/>
    <circle cx="70" cy="50" r="3" fill="#fff"/>
    <line x1="20" y1="60" x2="80" y2="60" stroke="#fff" stroke-width="1"/>
    <circle cx="30" cy="70" r="2" fill="#fff"/>
    <circle cx="50" cy="70" r="2" fill="#fff"/>
    <circle cx="70" cy="70" r="2" fill="#fff"/>
        """
    elif device_type == "Switch":
        svg += """
    <rect x="15" y="25" width="70" height="50" rx="8" fill="url(#grad)" stroke="#fff" stroke-width="2"/>
    <circle cx="25" cy="40" r="2.5" fill="#fff"/>
    <circle cx="40" cy="40" r="2.5" fill="#fff"/>
    <circle cx="55" cy="40" r="2.5" fill="#fff"/>
    <circle cx="75" cy="40" r="2.5" fill="#fff"/>
    <circle cx="25" cy="55" r="2.5" fill="#fff"/>
    <circle cx="40" cy="55" r="2.5" fill="#fff"/>
    <circle cx="55" cy="55" r="2.5" fill="#fff"/>
    <circle cx="75" cy="55" r="2.5" fill="#fff"/>
        """
    elif device_type == "PC":
        svg += """
    <rect x="25" y="20" width="50" height="35" rx="3" fill="url(#grad)" stroke="#fff" stroke-width="2"/>
    <rect x="20" y="58" width="60" height="4" fill="url(#grad)" stroke="#fff" stroke-width="1"/>
    <line x1="45" y1="62" x2="45" y2="75" stroke="url(#grad)" stroke-width="3"/>
    <line x1="35" y1="75" x2="55" y2="75" stroke="url(#grad)" stroke-width="3"/>
        """
    elif device_type == "Server":
        svg += """
    <rect x="20" y="20" width="60" height="15" rx="2" fill="url(#grad)" stroke="#fff" stroke-width="2"/>
    <circle cx="30" cy="27" r="2" fill="#fff"/>
    <circle cx="70" cy="27" r="2" fill="#fff"/>
    <rect x="20" y="40" width="60" height="15" rx="2" fill="url(#grad)" stroke="#fff" stroke-width="2"/>
    <circle cx="30" cy="47" r="2" fill="#fff"/>
    <circle cx="70" cy="47" r="2" fill="#fff"/>
    <rect x="20" y="60" width="60" height="15" rx="2" fill="url(#grad)" stroke="#fff" stroke-width="2"/>
    <circle cx="30" cy="67" r="2" fill="#fff"/>
    <circle cx="70" cy="67" r="2" fill="#fff"/>
        """
    
    svg += "</svg>"
    return svg

# ==================== ANAHTAR SINIFLAR ====================
def generate_ecdsa_keys():
    """ECDSA anahtarları üret"""
    priv = ec.generate_private_key(ec.SECP256R1())
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return priv_pem, pub_pem

class Node:
    def __init__(self, name, x, y, node_type="Switch"):
        self.name = name
        self.x = x
        self.y = y
        self.node_type = node_type
        self.mac = f"00:1A:2B:3C:{len(name):02X}:{(x+y)%255:02X}"
        self.ip = f"192.168.1.{random.randint(2, 254)}"
        self.hostname = f"{node_type.lower()}-{name.split('-')[-1]}"
        
        self.orchestrator = LLDPSecureOrchestrator(mode="strict")
        self.orchestrator.sequence_manager.window_size = 10000000
        self.priv_key, self.pub_key = generate_ecdsa_keys()
        self.orchestrator.set_keys(self.priv_key, self.pub_key)
        self.links = []
        self.status = "ONLINE"
        self.uptime = f"{random.randint(10, 365)} days, {random.randint(0, 23)}h {random.randint(0, 59)}m"
        self.version = "IOS v15.0" if node_type == "Router" else "CatOS v8.0" if node_type == "Switch" else "Windows 10"
        self.config_register = "0x2102"
        self.k_log_history = []  # <--- YENİ: Cihazın Saldırı Sicili

class ModernNetworkSimulator:
    def __init__(self, root):
        self.root = root
        self.root.title("🔐 LLDP-Secure Network Simulator Professional")
        self.root.geometry("1800x1000")
        self.root.configure(bg=THEME["bg_dark"])
        self.root.minsize(1600, 900)
        
        self._setup_styles()
        
        self.nodes = {}
        self.node_shapes = {}
        self.link_shapes = []
        self.mode = "SELECT"
        self.selected_node_for_link = None
        self.current_file = None
        self.project_modified = False
        
        self._setup_ui()
        self.log_message("✓ Simulator initialized", system=True)

    def _setup_styles(self):
        """Modern soft stil"""
        style = ttk.Style()
        style.theme_use('clam')
        
        # Renkler
        style.configure('TFrame', background=THEME["bg_dark"])
        style.configure('Panel.TFrame', background=THEME["bg_panel"])
        style.configure('Dark.TFrame', background=THEME["bg_dark"])
        
        # Butonlar
        style.configure('TButton', font=('Segoe UI', 10), background=THEME["bg_panel"], foreground=THEME["text_primary"])
        style.map('TButton', 
            background=[('active', THEME["accent_blue"])],
            foreground=[('active', 'white')])
        
        # Etiketler
        style.configure('TLabel', background=THEME["bg_panel"], foreground=THEME["text_primary"], font=('Segoe UI', 9))
        style.configure('Title.TLabel', font=('Segoe UI', 13, 'bold'), foreground=THEME["text_primary"])
        
        # Tab'lar
        style.configure('TNotebook', background=THEME["bg_dark"], borderwidth=0)
        style.configure('TNotebook.Tab', font=('Segoe UI', 10, 'bold'), padding=[15, 8])
        style.map('TNotebook.Tab', 
            background=[('selected', THEME["accent_blue"])],
            foreground=[('selected', 'white')])

    def _setup_ui(self):
        """Ana arayüz"""
        main_container = ttk.Frame(self.root)
        main_container.pack(fill=tk.BOTH, expand=True)
        
        self._create_menubar()
        self._create_header(main_container)
        
        content_frame = ttk.Frame(main_container)
        content_frame.pack(fill=tk.BOTH, expand=True)
        
        self._create_left_toolbar(content_frame)
        self._create_notebook(content_frame)
        self._create_right_panel(content_frame)
        
        self._create_status_bar(main_container)

    def _create_menubar(self):
        """Menü çubuğu (Packet Tracer tarzı)"""
        menubar = tk.Menu(self.root)
        self.root.config(menu=menubar)
        
        # File menüsü
        file_menu = tk.Menu(menubar, tearoff=0)
        menubar.add_cascade(label="📁 File", menu=file_menu)
        file_menu.add_command(label="New Project", command=self.new_project, accelerator="Ctrl+N")
        file_menu.add_command(label="Open Project...", command=self.open_project, accelerator="Ctrl+O")
        file_menu.add_command(label="Save Project", command=self.save_project, accelerator="Ctrl+S")
        file_menu.add_command(label="Save As...", command=self.save_as_project)
        file_menu.add_separator()
        file_menu.add_command(label="Exit", command=self.root.quit, accelerator="Alt+F4")
        
        # Edit menüsü
        edit_menu = tk.Menu(menubar, tearoff=0)
        menubar.add_cascade(label="✏️ Edit", menu=edit_menu)
        edit_menu.add_command(label="Clear Workspace", command=self.new_project)
        edit_menu.add_command(label="Select All", command=lambda: None)
        
        # View menüsü
        view_menu = tk.Menu(menubar, tearoff=0)
        menubar.add_cascade(label="👁️ View", menu=view_menu)
        view_menu.add_command(label="Zoom In", command=lambda: None)
        view_menu.add_command(label="Zoom Out", command=lambda: None)
        view_menu.add_command(label="Fit to Window", command=lambda: None)
        
        # Tools menüsü
        tools_menu = tk.Menu(menubar, tearoff=0)
        menubar.add_cascade(label="🔧 Tools", menu=tools_menu)
        tools_menu.add_command(label="Network Statistics", command=self.show_network_stats)
        tools_menu.add_command(label="Security Analysis", command=self.show_security_analysis)
        tools_menu.add_command(label="Packet Sniffer", command=lambda: messagebox.showinfo("Info", "Feature coming soon!"))
        
        # Simulation menüsü
        sim_menu = tk.Menu(menubar, tearoff=0)
        menubar.add_cascade(label="▶️ Simulation", menu=sim_menu)
        sim_menu.add_command(label="Run Attack Scenario", command=self.run_scenario)
        sim_menu.add_command(label="Stop Simulation", command=lambda: setattr(self, 'simulation_running', False))
        
        # Settings menüsü
        settings_menu = tk.Menu(menubar, tearoff=0)
        menubar.add_cascade(label="⚙️ Settings", menu=settings_menu)
        settings_menu.add_command(label="Preferences", command=self.show_preferences)
        settings_menu.add_command(label="Security Configuration", command=self.show_security_settings)
        settings_menu.add_separator()
        settings_menu.add_command(label="About", command=self.show_about)
        
        # Kısayollar
        self.root.bind('<Control-n>', lambda e: self.new_project())
        self.root.bind('<Control-o>', lambda e: self.open_project())
        self.root.bind('<Control-s>', lambda e: self.save_project())

    def _create_header(self, parent):
        """Üst header"""
        header = tk.Frame(parent, bg=THEME["bg_panel"], height=70)
        header.pack(side=tk.TOP, fill=tk.X)
        header.pack_propagate(False)
        
        # Sol taraf
        left_frame = tk.Frame(header, bg=THEME["bg_panel"])
        left_frame.pack(side=tk.LEFT, padx=20, pady=15)
        
        tk.Label(left_frame, text="🔐", font=('Arial', 28), bg=THEME["bg_panel"]).pack(side=tk.LEFT, padx=(0, 10))
        title_frame = tk.Frame(left_frame, bg=THEME["bg_panel"])
        title_frame.pack(side=tk.LEFT)
        tk.Label(title_frame, text="LLDP-Secure Network Simulator", font=('Segoe UI', 14, 'bold'),
                bg=THEME["bg_panel"], fg=THEME["text_primary"]).pack(anchor=tk.W)
        tk.Label(title_frame, text="Professional Edition", font=('Segoe UI', 9),
                bg=THEME["bg_panel"], fg=THEME["text_secondary"]).pack(anchor=tk.W)
        
        # Sağ taraf
        right_frame = tk.Frame(header, bg=THEME["bg_panel"])
        right_frame.pack(side=tk.RIGHT, padx=20, pady=15)
        
        self.project_label = tk.Label(right_frame, text="Project: Untitled", font=('Segoe UI', 10, 'bold'),
                                      bg=THEME["bg_panel"], fg=THEME["accent_blue"])
        self.project_label.pack(side=tk.LEFT, padx=(0, 20))
        
        self.time_label = tk.Label(right_frame, text="", font=('Segoe UI', 9),
                                   bg=THEME["bg_panel"], fg=THEME["text_secondary"])
        self.time_label.pack(side=tk.LEFT)
        
        self.update_time()

    def update_time(self):
        """Saati güncelle"""
        self.time_label.config(text=datetime.now().strftime("%H:%M:%S"))
        self.root.after(1000, self.update_time)

    def _create_left_toolbar(self, parent):
        """Sol toolbar"""
        left_bar = tk.Frame(parent, bg=THEME["bg_panel"], width=140)
        left_bar.pack(side=tk.LEFT, fill=tk.Y, padx=5, pady=5)
        left_bar.pack_propagate(False)
        
        # Araçlar
        tk.Label(left_bar, text="TOOLS", font=('Segoe UI', 10, 'bold'),
                bg=THEME["bg_panel"], fg=THEME["text_primary"]).pack(pady=(10, 8), padx=10, anchor=tk.W)
        
        tools = [
            ("↖️ Select", "SELECT", THEME["accent_blue"]),
            ("❌ Delete", "DELETE_NODE", THEME["error"]),
            ("🔗 Link", "ADD_LINK", THEME["accent_green"]),
        ]
        
        for label, mode, color in tools:
            btn = tk.Button(left_bar, text=label, command=lambda m=mode: self.set_mode(m),
                          bg=color, fg="white", font=('Segoe UI', 9, 'bold'),
                          relief=tk.FLAT, cursor="hand2", pady=8, activebackground=color)
            btn.pack(fill=tk.X, padx=5, pady=3)
        
        # Cihazlar
        tk.Label(left_bar, text="DEVICES", font=('Segoe UI', 11, 'bold'),
                bg=THEME["bg_panel"], fg=THEME["text_primary"]).pack(pady=(15, 8), padx=10, anchor=tk.W)
        
        devices = [
            ("🔀 Router", "ADD_ROUTER", THEME["accent_orange"]),
            ("🌐 Switch", "ADD_SWITCH", THEME["accent_blue"]),
            ("💻 PC", "ADD_PC", THEME["accent_green"]),
            ("🖥️ Server", "ADD_SERVER", THEME["accent_purple"]),
        ]
        
        for label, mode, color in devices:
            btn = tk.Button(left_bar, text=label, command=lambda m=mode: self.set_mode(m),
                          bg=color, fg="white", font=('Segoe UI', 8, 'bold'),
                          relief=tk.FLAT, cursor="hand2", pady=6, activebackground=color)
            btn.pack(fill=tk.X, padx=5, pady=2)
        
        # Bağlantılar
        tk.Label(left_bar, text="CONNECTIONS", font=('Segoe UI', 11, 'bold'),
                bg=THEME["bg_panel"], fg=THEME["text_primary"]).pack(pady=(15, 8), padx=10, anchor=tk.W)
        
        btn = tk.Button(left_bar, text="🔌 Ethernet", command=lambda: self.set_mode("ADD_LINK"),
                      bg=THEME["accent_cyan"], fg="white", font=('Segoe UI', 9, 'bold'),
                      relief=tk.FLAT, cursor="hand2", pady=8, activebackground=THEME["accent_cyan"])
        btn.pack(fill=tk.X, padx=5, pady=3)

    def _create_notebook(self, parent):
        """Tab sistemi"""
        self.notebook = ttk.Notebook(parent)
        self.notebook.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        # Design tab
        self.design_tab = ttk.Frame(self.notebook)
        self.notebook.add(self.design_tab, text="🎨 Design Workspace")
        
        self.canvas = tk.Canvas(self.design_tab, bg=THEME["bg_dark"], highlightthickness=0, cursor="cross")
        self.canvas.pack(fill=tk.BOTH, expand=True)
        self._draw_grid()
        self.canvas.bind("<Button-1>", self.on_canvas_click)
        
        # Topology tab
        self.topology_tab = ttk.Frame(self.notebook)
        self.notebook.add(self.topology_tab, text="📊 Topology View")
        self._create_topology_view(self.topology_tab)
        
        # Reports tab
        self.reports_tab = ttk.Frame(self.notebook)
        self.notebook.add(self.reports_tab, text="📈 Reports & Analytics")
        self._create_reports_view(self.reports_tab)

        # 🚨 YENİ: K-LOG SIEM Merkezi
        self.klog_tab = ttk.Frame(self.notebook)
        self.notebook.add(self.klog_tab, text="🚨 K-LOG (SIEM)")
        tk.Label(self.klog_tab, text="K-LOG THREAT INTELLIGENCE DASHBOARD", bg=THEME["bg_dark"], fg=THEME["accent_red"], font=('Segoe UI', 14, 'bold')).pack(anchor=tk.W, padx=20, pady=(20, 10))
        
        self.klog_text = scrolledtext.ScrolledText(self.klog_tab, bg="#0d0d0d", fg="#00ff00", font=('Consolas', 11), relief=tk.FLAT)
        self.klog_text.pack(fill=tk.BOTH, expand=True, padx=20, pady=(0, 20))
        self.klog_text.tag_config("alert", foreground=THEME["error"], font=('Consolas', 11, 'bold'))
        self.klog_text.tag_config("info", foreground=THEME["accent_cyan"])
        self.klog_text.insert(tk.END, ">>> K-LOG GÜVENLİK SİSTEMİ AKTİF. AĞ İZLENİYOR...\n\n", "info")
        self.klog_text.config(state=tk.DISABLED)

    def _create_topology_view(self, parent):
        """Topoloji görünümü"""
        frame = tk.Frame(parent, bg=THEME["bg_dark"])
        frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        stats_frame = tk.Frame(frame, bg=THEME["bg_panel"], relief=tk.FLAT, bd=0)
        stats_frame.pack(fill=tk.X, pady=(0, 10))
        
        self.stats_text = tk.Label(stats_frame, bg=THEME["bg_panel"], fg=THEME["text_primary"],
                                   justify=tk.LEFT, font=('Consolas', 10))
        self.stats_text.pack(padx=15, pady=15, anchor=tk.W)
        
        list_frame = tk.Frame(frame, bg=THEME["bg_panel"], relief=tk.FLAT, bd=0)
        list_frame.pack(fill=tk.BOTH, expand=True)
        
        tk.Label(list_frame, text="Network Devices (Double-click for details)", font=('Segoe UI', 12, 'bold'),
                bg=THEME["bg_panel"], fg=THEME["text_primary"]).pack(anchor=tk.W, padx=15, pady=(15, 10))
        
        self.device_listbox = tk.Listbox(list_frame, bg=THEME["bg_panel"], fg=THEME["text_primary"],
                                         relief=tk.FLAT, font=('Segoe UI', 10), height=15)
        self.device_listbox.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        self.device_listbox.bind('<<ListboxSelect>>', self.on_device_select)
        self.device_listbox.bind('<Double-Button-1>', self.on_device_double_click)

    def _create_reports_view(self, parent):
        """Raporlar"""
        frame = tk.Frame(parent, bg=THEME["bg_dark"])
        frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        tk.Label(frame, text="Security Analysis & Attack Report", font=('Segoe UI', 12, 'bold'),
                bg=THEME["bg_dark"], fg=THEME["text_primary"]).pack(anchor=tk.W, pady=(0, 10))
        
        self.report_text = scrolledtext.ScrolledText(frame, bg=THEME["bg_panel"],
                                                     fg=THEME["text_primary"], font=('Consolas', 9), relief=tk.FLAT)
        self.report_text.pack(fill=tk.BOTH, expand=True)
        
        # Tag'lar
        self.report_text.tag_config("header", font=('Consolas', 10, 'bold'), foreground=THEME["accent_blue"])
        self.report_text.tag_config("success", foreground=THEME["success"])
        self.report_text.tag_config("error", foreground=THEME["error"])
        self.report_text.tag_config("warning", foreground=THEME["warning"])

    def _create_right_panel(self, parent):
        """Sağ kontrol paneli"""
        right_panel = tk.Frame(parent, bg=THEME["bg_panel"], width=360)
        right_panel.pack(side=tk.RIGHT, fill=tk.Y, padx=5, pady=5)
        right_panel.pack_propagate(False)
        
        # Header
        header = tk.Label(right_panel, text="⚡ ATTACK SIMULATOR", font=('Segoe UI', 12, 'bold'),
                         bg=THEME["bg_panel"], fg=THEME["accent_red"], pady=12)
        header.pack(fill=tk.X, padx=10)
        
        # Seçim alanı
        form_frame = tk.Frame(right_panel, bg=THEME["bg_panel"])
        form_frame.pack(fill=tk.X, padx=10, pady=10)
        
        tk.Label(form_frame, text="Source Device:", bg=THEME["bg_panel"],
                fg=THEME["text_primary"], font=('Segoe UI', 10, 'bold')).pack(anchor=tk.W, pady=(0, 5))
        self.sender_cb = ttk.Combobox(form_frame, state="readonly", font=('Segoe UI', 10))
        self.sender_cb.pack(fill=tk.X, pady=(0, 12))
        
        tk.Label(form_frame, text="Destination Device:", bg=THEME["bg_panel"],
                fg=THEME["text_primary"], font=('Segoe UI', 10, 'bold')).pack(anchor=tk.W, pady=(0, 5))
        self.receiver_cb = ttk.Combobox(form_frame, state="readonly", font=('Segoe UI', 10))
        self.receiver_cb.pack(fill=tk.X, pady=(0, 15))
        
        tk.Label(form_frame, text="Attack Scenario:", bg=THEME["bg_panel"],
                fg=THEME["text_primary"], font=('Segoe UI', 10, 'bold')).pack(anchor=tk.W, pady=(0, 8))
        
        self.scenario_var = tk.StringVar(value="NORMAL")
        scenarios = [
            ("✅ Valid LLDP Packet", "NORMAL", THEME["success"]),
            ("⚠️ Header Tampering (MITM)", "HEADER_TAMPER", THEME["warning"]),
            ("❌ Signature Spoofing", "SIG_TAMPER", THEME["error"]),
            ("🔄 Replay Attack (x3)", "REPLAY", THEME["accent_purple"]),
        ]
        
        for text, val, color in scenarios:
            rb = tk.Radiobutton(form_frame, text=text, variable=self.scenario_var, value=val,
                              bg=THEME["bg_panel"], fg=color, font=('Segoe UI', 10),
                              selectcolor=THEME["bg_dark"], activebackground=THEME["bg_panel"],
                              activeforeground=color)
            rb.pack(anchor=tk.W, pady=3)
        
        send_btn = tk.Button(form_frame, text="▶ SEND & ANALYZE", command=self.run_scenario,
                           bg=THEME["accent_red"], fg="white", font=('Segoe UI', 11, 'bold'),
                           relief=tk.FLAT, cursor="hand2", pady=12, activebackground=THEME["error"])
        send_btn.pack(fill=tk.X, pady=20)
        
        # Log
        tk.Label(right_panel, text="📋 Real-Time Logs", bg=THEME["bg_panel"],
                fg=THEME["text_primary"], font=('Segoe UI', 10, 'bold'), pady=10).pack(fill=tk.X, padx=10)
        
        self.log_text = scrolledtext.ScrolledText(right_panel, bg=THEME["bg_panel"],
                                                 fg=THEME["text_primary"], font=('Consolas', 8), relief=tk.FLAT)
        self.log_text.pack(fill=tk.BOTH, expand=True, padx=10, pady=(0, 10))
        
        # Log tags
        self.log_text.tag_config("sys", foreground=THEME["info"], font=('Consolas', 8, 'bold'))
        self.log_text.tag_config("accept", foreground=THEME["success"], font=('Consolas', 8, 'bold'))
        self.log_text.tag_config("reject", foreground=THEME["error"], font=('Consolas', 8, 'bold'))
        self.log_text.tag_config("warn", foreground=THEME["warning"], font=('Consolas', 8, 'bold'))
        self.log_text.tag_config("info", foreground=THEME["text_secondary"])

    def _create_status_bar(self, parent):
        """Status bar"""
        status_bar = tk.Frame(parent, bg=THEME["bg_panel"], height=40)
        status_bar.pack(side=tk.BOTTOM, fill=tk.X)
        status_bar.pack_propagate(False)
        
        left_status = tk.Frame(status_bar, bg=THEME["bg_panel"])
        left_status.pack(side=tk.LEFT, padx=15, pady=8)
        
        self.status_label = tk.Label(left_status, text="● Ready", fg=THEME["success"],
                                    bg=THEME["bg_panel"], font=('Segoe UI', 10, 'bold'))
        self.status_label.pack(side=tk.LEFT, padx=(0, 20))
        
        self.mode_label = tk.Label(left_status, text="Mode: SELECT", fg=THEME["text_secondary"],
                                  bg=THEME["bg_panel"], font=('Segoe UI', 9))
        self.mode_label.pack(side=tk.LEFT)
        
        right_status = tk.Frame(status_bar, bg=THEME["bg_panel"])
        right_status.pack(side=tk.RIGHT, padx=15, pady=8)
        
        self.stat_label = tk.Label(right_status, text="Devices: 0 | Links: 0 | Status: Ready",
                                  fg=THEME["text_secondary"], bg=THEME["bg_panel"], font=('Segoe UI', 9))
        self.stat_label.pack(side=tk.RIGHT)

    def _draw_grid(self):
        """Grid çiz"""
        for i in range(0, 3000, 50):
            self.canvas.create_line(i, 0, i, 3000, fill="#e8e8ec", width=0.5)
            self.canvas.create_line(0, i, 3000, i, fill="#e8e8ec", width=0.5)

    # ==================== YENİ: Kayan Bildirim (Toast) ====================
    def show_toast(self, title, message, alert_type="error"):
        toast = tk.Toplevel(self.root)
        toast.overrideredirect(True)
        toast.attributes("-alpha", 0.0) 
        
        bg_color = THEME["error"] if alert_type == "error" else THEME["warning"]
        icon = "🛑" if alert_type == "error" else "⚠️"
        
        frame = tk.Frame(toast, bg=bg_color, bd=2, relief=tk.RAISED)
        frame.pack(fill=tk.BOTH, expand=True)
        
        tk.Label(frame, text=f"{icon} {title}", bg=bg_color, fg="white", font=('Segoe UI', 12, 'bold')).pack(anchor=tk.W, padx=15, pady=(10, 0))
        tk.Label(frame, text=message, bg=bg_color, fg="white", font=('Segoe UI', 10), justify=tk.LEFT).pack(anchor=tk.W, padx=15, pady=(5, 15))
        
        x = self.root.winfo_x() + self.root.winfo_width() - 360
        y = self.root.winfo_y() + self.root.winfo_height() - 150 
        toast.geometry(f"340x85+{x}+{y}")
        
        def fade_in(alpha=0.0):
            if alpha < 0.95:
                alpha += 0.1
                toast.attributes("-alpha", alpha)
                self.root.after(20, fade_in, alpha)
            else:
                self.root.after(3500, fade_out, 0.95) 

        def fade_out(alpha):
            if alpha > 0.0:
                alpha -= 0.1
                toast.attributes("-alpha", alpha)
                self.root.after(20, fade_out, alpha)
            else:
                toast.destroy()

        fade_in()

    def on_canvas_click(self, event):
        """Canvas tıklaması"""
        x, y = event.x, event.y
        clicked_node = self.get_node_at(x, y)

        if "ADD_" in self.mode and self.mode != "ADD_LINK":
            raw_type = self.mode.replace("ADD_", "")
            type_map = {"ROUTER": "Router", "SWITCH": "Switch", "PC": "PC", "SERVER": "Server"}
            node_type = type_map.get(raw_type, raw_type.capitalize())
            name = f"{node_type}-{len(self.nodes)+1}"
            self.create_node(name, x, y, node_type)
        elif self.mode == "ADD_LINK":
            if clicked_node:
                if not self.selected_node_for_link:
                    self.selected_node_for_link = clicked_node
                    self.highlight_node(clicked_node, True)
                else:
                    if self.selected_node_for_link != clicked_node:
                        self.create_link(self.selected_node_for_link, clicked_node)
                    self.highlight_node(self.selected_node_for_link, False)
                    self.selected_node_for_link = None
        elif self.mode == "DELETE_NODE":
            if clicked_node:
                self.delete_node(clicked_node)
        elif self.mode == "SELECT":
            if clicked_node:
                self.show_device_details(clicked_node)

    def show_device_details(self, node_name):
        """Cihaz detayları penceresi (Packet Tracer tarzı + K-LOG)"""
        node = self.nodes.get(node_name)
        if not node:
            return

        win = tk.Toplevel(self.root)
        win.title(f"Device Details: {node.name}")
        win.geometry("650x750")
        win.configure(bg=THEME["bg_dark"])
        win.transient(self.root)
        
        # Header Color (Kırmızıysa Karantina)
        header_color = THEME["error"] if node.status == "COMPROMISED" else THEME["accent_blue"]
        header = tk.Frame(win, bg=header_color, height=50)
        header.pack(fill=tk.X)
        header.pack_propagate(False)
        
        tk.Label(header, text=f"🔧 {node.name} - {node.node_type}", font=('Segoe UI', 14, 'bold'),
                fg="white", bg=header_color).pack(pady=10)
        
        # Notebook
        nb = ttk.Notebook(win)
        nb.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        # ===== CONFIG TAB =====
        config_tab = tk.Frame(nb, bg=THEME["bg_panel"])
        nb.add(config_tab, text="⚙️ Config")
        
        configs = [
            ("Device Name", node.name),
            ("Device Type", node.node_type),
            ("Hostname", node.hostname),
            ("IP Address", node.ip),
            ("MAC Address", node.mac),
            ("Status", node.status),
            ("Uptime", node.uptime),
            ("IOS Version", node.version),
            ("Config Register", node.config_register),
        ]
        
        for i, (label, value) in enumerate(configs):
            tk.Label(config_tab, text=f"{label}:", bg=THEME["bg_panel"], fg=THEME["text_primary"],
                    font=('Segoe UI', 10, 'bold')).grid(row=i, column=0, sticky="w", padx=15, pady=10)
            tk.Label(config_tab, text=str(value), bg=THEME["bg_panel"], fg=header_color,
                    font=('Consolas', 10, 'bold')).grid(row=i, column=1, sticky="w", padx=10, pady=10)
        
        # ===== SECURITY TAB =====
        sec_tab = tk.Frame(nb, bg=THEME["bg_panel"])
        nb.add(sec_tab, text="🔐 Security")
        
        tk.Label(sec_tab, text="ECDSA Encryption Configuration", bg=THEME["bg_panel"],
                fg=THEME["text_primary"], font=('Segoe UI', 11, 'bold')).pack(anchor=tk.W, padx=15, pady=(15, 10))
        
        info_frame = tk.Frame(sec_tab, bg=THEME["bg_darker"], relief=tk.FLAT)
        info_frame.pack(fill=tk.X, padx=15, pady=10)
        
        info_text = f"""Orchestrator Mode: {node.orchestrator.mode.upper()}
Algorithm: ECDSA P-256 (SECP256R1)
Signature Type: ECDSA-SHA256
Sequence Window: {node.orchestrator.sequence_manager.window_size}
Anti-Replay Protection: ENABLED
Hash Algorithm: SHA-256
Key Exchange: ECDHE"""
        
        tk.Label(info_frame, text=info_text, bg=THEME["bg_darker"], fg=THEME["text_primary"],
                font=('Consolas', 9), justify=tk.LEFT).pack(padx=10, pady=10, anchor=tk.W)
        
        tk.Label(sec_tab, text="Public Key (PEM):", bg=THEME["bg_panel"],
                fg=THEME["accent_purple"], font=('Segoe UI', 10, 'bold')).pack(anchor=tk.W, padx=15, pady=(10, 5))
        
        key_text = scrolledtext.ScrolledText(sec_tab, bg=THEME["bg_darker"], fg=THEME["text_primary"],
                                            height=8, font=('Consolas', 8), relief=tk.FLAT)
        key_text.pack(fill=tk.BOTH, expand=True, padx=15, pady=(0, 15))
        key_text.insert(tk.END, node.pub_key.decode('utf-8'))
        key_text.config(state=tk.DISABLED)
        
        # ===== INTERFACES TAB =====
        int_tab = tk.Frame(nb, bg=THEME["bg_panel"])
        nb.add(int_tab, text="🔌 Interfaces")
        
        tk.Label(int_tab, text="Network Interfaces", bg=THEME["bg_panel"],
                fg=THEME["text_primary"], font=('Segoe UI', 11, 'bold')).pack(anchor=tk.W, padx=15, pady=(15, 10))
        
        int_list = tk.Listbox(int_tab, bg=THEME["bg_darker"], fg=THEME["text_primary"],
                             font=('Consolas', 10), relief=tk.FLAT, height=10)
        int_list.pack(fill=tk.BOTH, expand=True, padx=15, pady=10)
        
        if not node.links:
            int_list.insert(tk.END, " No active connections")
            int_list.config(fg=THEME["text_secondary"])
        else:
            for i, link in enumerate(node.links):
                neighbor = self.nodes.get(link)
                if neighbor:
                    status = "UP" if neighbor.status != "OFFLINE" else "DOWN"
                    int_list.insert(tk.END, f" Fa0/{i}  ⟷ {link} ({neighbor.ip}) [{status}]")
        
        # ===== CLI TAB =====
        cli_tab = tk.Frame(nb, bg=THEME["bg_panel"])
        nb.add(cli_tab, text="🖥️ CLI")
        
        tk.Label(cli_tab, text="Command Line Interface", bg=THEME["bg_panel"],
                fg=THEME["text_primary"], font=('Segoe UI', 11, 'bold')).pack(anchor=tk.W, padx=15, pady=(15, 10))
        
        cli_text = scrolledtext.ScrolledText(cli_tab, bg=THEME["bg_darker"], fg=THEME["accent_green"],
                                            font=('Consolas', 9), relief=tk.FLAT)
        cli_text.pack(fill=tk.BOTH, expand=True, padx=15, pady=10)
        
        cli_content = f"""{node.hostname}#show version
IOS Version: {node.version}
Uptime: {node.uptime}
Config Register: {node.config_register}

{node.hostname}#show interfaces
IP Address: {node.ip}
MAC Address: {node.mac}
MTU: 1500 bytes
Status: {node.status}

{node.hostname}#show running-config
<output>
"""
        cli_text.insert(tk.END, cli_content)
        cli_text.config(state=tk.DISABLED)

        # 🚨 YENİ: K-LOG SİCİL TAB'I 🚨
        klog_tab = tk.Frame(nb, bg="#1e1e1e")
        nb.add(klog_tab, text="🚨 K-LOG Sicili")

        tk.Label(klog_tab, text=f"K-LOG Threat History - {node.name}", bg="#1e1e1e",
                fg=THEME["error"], font=('Segoe UI', 11, 'bold')).pack(anchor=tk.W, padx=15, pady=(15, 10))

        sicil_text = scrolledtext.ScrolledText(klog_tab, bg="#0d0d0d", fg="white",
                                            font=('Consolas', 9), relief=tk.FLAT)
        sicil_text.pack(fill=tk.BOTH, expand=True, padx=15, pady=10)

        if not node.k_log_history:
            sicil_text.insert(tk.END, "✓ No suspicious activity detected.\nDevice is CLEAN.")
            sicil_text.config(fg=THEME["success"])
        else:
            for log in node.k_log_history:
                sicil_text.insert(tk.END, log + "\n\n")
        sicil_text.config(state=tk.DISABLED)
        
        # Kapatma
        tk.Button(win, text="Close", command=win.destroy, bg=THEME["accent_blue"],
                 fg="white", font=('Segoe UI', 10, 'bold'), relief=tk.FLAT, pady=10).pack(fill=tk.X, padx=15, pady=10)

    def on_device_double_click(self, event):
        """Çift tıklama - detayları aç"""
        if self.device_listbox.curselection():
            idx = self.device_listbox.curselection()[0]
            device = list(self.nodes.keys())[idx]
            self.show_device_details(device)

    def create_node(self, name, x, y, node_type):
        """Cihaz oluştur"""
        colors = {"Switch": THEME["accent_blue"], "Router": THEME["accent_orange"],
                 "Server": THEME["accent_purple"], "PC": THEME["accent_green"]}
        icons = {"Switch": "🌐", "Router": "🔀", "Server": "🖥️", "PC": "💻"}
        color = colors.get(node_type, THEME["accent_blue"])
        
        # Şekil çiz
        shape = self.canvas.create_rectangle(x-30, y-25, x+30, y+25, fill=color,
                                            outline=THEME["bg_dark"], width=2, tags=name)
        self.canvas.create_text(x, y-10, text=icons.get(node_type, "?"), font=('Arial', 16), tags=name)
        self.canvas.create_text(x, y+15, text=name, font=('Segoe UI', 8, 'bold'),
                               fill="white", tags=name)
        
        self.nodes[name] = Node(name, x, y, node_type)
        self.node_shapes[name] = shape
        self.project_modified = True
        self.update_comboboxes()
        self.update_device_list()
        self.update_statistics()
        self.log_message(f"Created {node_type} '{name}' (IP: {self.nodes[name].ip})", system=True)

    def highlight_node(self, node_name, highlight=True):
        """Cihazı vurgula"""
        if node_name in self.node_shapes:
            color = THEME["accent_blue"] if highlight else THEME["bg_dark"]
            width = 4 if highlight else 2
            self.canvas.itemconfig(self.node_shapes[node_name], outline=color, width=width)

    def delete_node(self, node_name):
        """Cihazı sil"""
        lines_to_keep = []
        for n1, n2, line_id in self.link_shapes:
            if n1 == node_name or n2 == node_name:
                self.canvas.delete(line_id)
                neighbor = n2 if n1 == node_name else n1
                if neighbor in self.nodes and node_name in self.nodes[neighbor].links:
                    self.nodes[neighbor].links.remove(node_name)
            else:
                lines_to_keep.append((n1, n2, line_id))
        
        self.link_shapes = lines_to_keep
        self.canvas.delete(node_name)
        del self.nodes[node_name]
        del self.node_shapes[node_name]
        self.project_modified = True
        self.update_comboboxes()
        self.update_device_list()
        self.update_statistics()
        self.log_message(f"Deleted device '{node_name}'", system=True)

    def get_node_at(self, x, y):
        """Koordinatlarda cihaz ara"""
        items = self.canvas.find_overlapping(x-20, y-20, x+20, y+20)
        for item in items:
            tags = self.canvas.gettags(item)
            if tags and tags[0] in self.nodes:
                return tags[0]
        return None

    def create_link(self, n1, n2):
        """Bağlantı oluştur"""
        n1_obj, n2_obj = self.nodes[n1], self.nodes[n2]
        if n2 not in n1_obj.links:
            n1_obj.links.append(n2)
            n2_obj.links.append(n1)
            line = self.canvas.create_line(n1_obj.x, n1_obj.y, n2_obj.x, n2_obj.y,
                                          fill=THEME["text_tertiary"], width=2)
            self.link_shapes.append((n1, n2, line))
            self.canvas.tag_lower(line)
            self.project_modified = True
            self.update_statistics()
            self.log_message(f"Link created: {n1} ⟷ {n2}", system=True)
        else:
            messagebox.showwarning("Warning", "These devices are already connected!")

    def update_comboboxes(self):
        """Combobox'ları güncelle"""
        names = list(self.nodes.keys())
        self.sender_cb['values'] = names
        self.receiver_cb['values'] = names

    def update_device_list(self):
        """Cihaz listesini güncelle"""
        if hasattr(self, 'device_listbox'):
            self.device_listbox.delete(0, tk.END)
            for name, node in sorted(self.nodes.items()):
                self.device_listbox.insert(tk.END, 
                    f"{node.node_type:8} {name:15} {node.ip:15} {node.mac:20} {node.status}")

    def update_statistics(self):
        """İstatistikleri güncelle"""
        device_count = len(self.nodes)
        link_count = len(self.link_shapes)
        
        if hasattr(self, 'stat_label'):
            self.stat_label.config(text=f"Devices: {device_count} | Links: {link_count} | Status: Ready")
        
        if hasattr(self, 'stats_text'):
            stats = f"""Network Statistics
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Total Devices:  {device_count}
Active Links:   {link_count}
Mode:           {self.mode}

Topology Details:"""
            
            for node_name in sorted(self.nodes.keys()):
                node = self.nodes[node_name]
                stats += f"\n  • {node_name}"
                stats += f"\n    Type: {node.node_type} | IP: {node.ip}"
                stats += f"\n    MAC: {node.mac} | Status: {node.status}"
                if node.links:
                    stats += f"\n    Connected to: {', '.join(node.links)}"
            
            self.stats_text.config(text=stats)
        
        if hasattr(self, 'report_text'):
            self.report_text.config(state=tk.NORMAL)
            self.report_text.delete(1.0, tk.END)
            
            report = f"""╔════════════════════════════════════════════╗
║     LLDP-SECURE NETWORK ANALYSIS REPORT    ║
╚════════════════════════════════════════════╝

📊 NETWORK OVERVIEW
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  Total Devices:         {device_count}
  Active Links:          {link_count}
  Network Status:        {'OPERATIONAL' if device_count > 0 else 'IDLE'}
  Security Level:        STRICT (ECDSA P-256)

🔐 SECURITY CONFIGURATION
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  Protocol:              LLDP-Secure
  Encryption:            ECDSA (Elliptic Curve)
  Hash Algorithm:        SHA-256
  Anti-Replay:           ENABLED
  Sequence Window:       10000000
  Validation Mode:       STRICT

📈 DEVICE COMPOSITION
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"""
            
            types = {"Router": 0, "Switch": 0, "PC": 0, "Server": 0}
            for node in self.nodes.values():
                if node.node_type in types:
                    types[node.node_type] += 1
            
            for device_type, count in types.items():
                if count > 0:
                    report += f"\n  {device_type}s:     {count}"
            
            report += f"""

🎯 SIMULATION STATUS
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  Packets Sent:          0
  Packets Received:      0
  Attacks Detected:      0
  Success Rate:          N/A

Ready for attack simulation and security analysis.
Double-click devices in Topology View for details."""
            
            self.report_text.insert(tk.END, report, "header")
            self.report_text.config(state=tk.DISABLED)

    def on_device_select(self, event):
        """Cihaz seçimi"""
        if self.device_listbox.curselection():
            idx = self.device_listbox.curselection()[0]
            device = list(self.nodes.keys())[idx]
            self.log_message(f"Selected: {device}", system=True)

    def set_mode(self, mode):
        """Modu değiştir"""
        self.mode = mode
        self.selected_node_for_link = None
        
        mode_text = {
            "SELECT": "Selection Tool",
            "DELETE_NODE": "Delete Device",
            "ADD_LINK": "Add Link",
            "ADD_ROUTER": "Add Router",
            "ADD_SWITCH": "Add Switch",
            "ADD_PC": "Add PC",
            "ADD_SERVER": "Add Server"
        }
        
        self.mode_label.config(text=f"Mode: {mode_text.get(mode, mode)}")
        self.log_message(f"Mode: {mode_text.get(mode, mode)}", system=True)

    def log_message(self, msg, system=False, tag="sys"):
        """Log mesajı ekle"""
        if hasattr(self, 'log_text'):
            timestamp = datetime.now().strftime("%H:%M:%S")
            self.log_text.config(state=tk.NORMAL)
            self.log_text.insert(tk.END, f"[{timestamp}] {msg}\n", tag)
            self.log_text.see(tk.END)
            self.log_text.config(state=tk.DISABLED)

    def run_scenario(self):
        """Saldırı senaryosu çalıştır"""
        s, r = self.sender_cb.get(), self.receiver_cb.get()
        
        if not s or not r:
            messagebox.showwarning("⚠️ Warning", "Please select both source and destination devices!")
            self.log_message("ERROR: Source or destination device not selected", tag="warn")
            return
        
        if r not in self.nodes[s].links:
            messagebox.showwarning("⚠️ Warning", "Devices must be connected with a cable!\n\nUse Link Tool to connect them first.")
            self.log_message(f"ERROR: No connection between {s} and {r}", tag="warn")
            return
        
        self.status_label.config(text="● Simulating", fg=THEME["warning"])
        self.simulation_running = True
        threading.Thread(target=self._execute_sim, args=(s, r, self.scenario_var.get()), daemon=True).start()

    def _execute_sim(self, sender_name, receiver_name, scenario):
        """Simülasyonu çalıştır"""
        sender, receiver = self.nodes[sender_name], self.nodes[receiver_name]
        
        self.log_message(f"Initiating {scenario} attack from {sender_name} → {receiver_name}", system=True)
        time.sleep(0.3)
        
        frame = sender.orchestrator.create_lldp_frame(sender.mac.encode(), b'Fa0/1', 120)
        raw = frame.serialize()
        
        if scenario == "HEADER_TAMPER":
            raw = bytes([raw[0] ^ 0xFF]) + raw[1:]
            self.log_message("⚠️ Tampering with packet header (MITM Attack)...", tag="warn")
        elif scenario == "SIG_TAMPER":
            raw = raw[:-3] + bytes([raw[-3] ^ 0xAA]) + raw[-2:]
            self.log_message("❌ Forging digital signature (Spoofing Attack)...", tag="warn")
        elif scenario == "REPLAY":
            self.log_message("🔄 Preparing replay attack (3x packets)...", tag="warn")
        else:
            self.log_message("✅ Sending valid LLDP-Secure packet...", system=True)
        
        time.sleep(0.5)
        receiver.orchestrator.set_keys(receiver.priv_key, sender.pub_key)
        
        if scenario == "REPLAY":
            for i in range(3):
                self.log_message(f"   Replay #{i+1}/3...", system=True)
                self._animate(sender, receiver, raw, scenario)
                time.sleep(0.8)
        else:
            self._animate(sender, receiver, raw, scenario)
        
        self.simulation_running = False
        self.status_label.config(text="● Ready", fg=THEME["success"])
        self.log_message("Simulation complete", system=True)

    def _animate(self, sender, receiver, raw, scenario):
        """YENİ MANTIK: Paket animasyonu, K-LOG ve Karantina"""
        report = receiver.orchestrator.process_lldp_frame(raw, sender.mac)
        verdict = report.get("verdict", "UNKNOWN")
        
        color = THEME["success"] if verdict == "ACCEPT" else THEME["error"]
        
        # Paket animasyonu
        p = self.canvas.create_oval(sender.x-8, sender.y-8, sender.x+8, sender.y+8,
                                   fill=color, outline="white", width=2)
        
        steps = 30
        for i in range(steps):
            self.canvas.move(p, (receiver.x-sender.x)/steps, (receiver.y-sender.y)/steps)
            self.root.update()
            time.sleep(0.01)
        
        self.canvas.delete(p)
        
        # ==========================================
        # 🚨 K-LOG ve KARANTİNA (COMPROMISED) MANTIĞI
        # ==========================================
        if verdict != "ACCEPT":
            # 1. Toast Bildirimi
            alert_msg = f"{receiver.name} blocked malicious\n({scenario}) packet from {sender.name}!"
            self.show_toast("GÜVENLİK İHLALİ", alert_msg, "error")
            
            # 2. Saldıran Cihazı Kırmızıya Boya (Karantina)
            sender.status = "COMPROMISED"
            self.canvas.itemconfig(self.node_shapes[sender.name], fill=THEME["error"])
            self.update_device_list()
            
            # 3. Cihazın K-LOG Siciline İşle
            log_entry = f"[{datetime.now().strftime('%H:%M:%S')}] 🚨 THREAT BLOCKED!\n"
            log_entry += f"Source IP: {sender.ip} ({sender.name})\n"
            log_entry += f"Attack Vector: {scenario}\n"
            log_entry += f"Reason: {report.get('steps', [('', 'Unknown')])[-1][1]}"
            sender.k_log_history.append(log_entry)
            
            # 4. Merkezi K-LOG SIEM Sekmesini Güncelle
            if hasattr(self, 'klog_text'):
                self.klog_text.config(state=tk.NORMAL)
                self.klog_text.insert(tk.END, "--------------------------------------------------\n")
                self.klog_text.insert(tk.END, f"⚠️ CRITICAL INCIDENT - {datetime.now().strftime('%H:%M:%S')}\n", "alert")
                self.klog_text.insert(tk.END, f"Attacker: {sender.name} ({sender.ip})\nTarget: {receiver.name}\nType: {scenario}\nStatus: BLOCKED\n\n")
                self.klog_text.see(tk.END)
                self.klog_text.config(state=tk.DISABLED)

            self.log_message(f"❌ VERDICT: PACKET REJECTED", tag="reject")
            eff = self.canvas.create_oval(receiver.x-35, receiver.y-35, receiver.x+35, receiver.y+35, outline=color, width=3)
            
            # YENİ EKLENEN UYARI PENCERESİ (POPUP)
            reason = report.get('steps', [('', 'Unknown')])[-1][1]
            popup_msg = (f"Hedef: {receiver.name}\n"
                         f"Saldırgan: {sender.name} ({sender.ip})\n"
                         f"Saldırı Tipi: {scenario}\n"
                         f"Tespit Nedeni: {reason}\n\n"
                         f"Sistem saldırıyı engelledi ve kaynağı karantinaya aldı.")
            self.root.after(0, lambda: messagebox.showerror("🚨 Güvenlik İhlali Tespit Edildi", popup_msg))

        else:
            self.log_message(f"✅ VERDICT: PACKET ACCEPTED", tag="accept")
            eff = self.canvas.create_oval(receiver.x-35, receiver.y-35, receiver.x+35, receiver.y+35, outline=color, width=3)

        # Detaylar
        for step in report.get("steps", []):
            self.log_message(f"   └─ {step[0]}: {step[1]}", tag="info")
        
        self.root.update()
        time.sleep(0.3)
        self.canvas.delete(eff)

    def new_project(self):
        """Yeni proje"""
        if self.project_modified:
            result = messagebox.askyesnocancel("Unsaved Changes",
                "Do you want to save the current project before creating a new one?")
            if result is True:
                self.save_project()
            elif result is None:
                return
        
        self.canvas.delete("all")
        self._draw_grid()
        self.nodes.clear()
        self.node_shapes.clear()
        self.link_shapes.clear()
        self.current_file = None
        self.project_modified = False
        self.update_comboboxes()
        self.update_device_list()
        self.update_statistics()
        self.project_label.config(text="Project: Untitled")
        self.log_message("New project created", system=True)

    def save_project(self):
        """Projeyi kaydet"""
        if self.current_file:
            self._save_to_file(self.current_file)
        else:
            self.save_as_project()

    def save_as_project(self):
        """Farklı kaydet"""
        filename = filedialog.asksaveasfilename(
            defaultextension=".lldp",
            filetypes=[("LLDP Projects", "*.lldp"), ("JSON Files", "*.json"), ("All Files", "*.*")]
        )
        
        if filename:
            self._save_to_file(filename)

    def _save_to_file(self, filename):
        """Dosyaya kaydet"""
        try:
            data = {
                "project_name": Path(filename).stem,
                "timestamp": datetime.now().isoformat(),
                "nodes": {name: {
                    "x": node.x,
                    "y": node.y,
                    "type": node.node_type,
                    "ip": node.ip,
                    "mac": node.mac
                } for name, node in self.nodes.items()},
                "links": [(n1, n2) for n1, n2, _ in self.link_shapes]
            }
            
            with open(filename, 'w') as f:
                json.dump(data, f, indent=2)
            
            self.current_file = filename
            self.project_modified = False
            self.project_label.config(text=f"Project: {Path(filename).stem}")
            messagebox.showinfo("✅ Success", f"Project saved successfully!\n\n{filename}")
            self.log_message(f"Project saved to {filename}", system=True)
        except Exception as e:
            messagebox.showerror("❌ Error", f"Failed to save project:\n{str(e)}")
            self.log_message(f"ERROR: Save failed - {str(e)}", tag="warn")

    def open_project(self):
        """Projeyi aç"""
        filename = filedialog.askopenfilename(
            filetypes=[("LLDP Projects", "*.lldp"), ("JSON Files", "*.json"), ("All Files", "*.*")]
        )
        
        if filename:
            try:
                with open(filename, 'r') as f:
                    data = json.load(f)
                
                self.canvas.delete("all")
                self._draw_grid()
                self.nodes.clear()
                self.node_shapes.clear()
                self.link_shapes.clear()
                
                # Cihazları yükle
                for name, info in data.get("nodes", {}).items():
                    self.create_node(name, info["x"], info["y"], info["type"])
                
                # Bağlantıları yükle
                for n1, n2 in data.get("links", []):
                    if n1 in self.nodes and n2 in self.nodes:
                        self.create_link(n1, n2)
                
                self.current_file = filename
                self.project_modified = False
                self.project_label.config(text=f"Project: {data.get('project_name', 'Loaded')}")
                messagebox.showinfo("✅ Success", f"Project loaded successfully!\n\n{filename}")
                self.log_message(f"Project loaded from {filename}", system=True)
            except Exception as e:
                messagebox.showerror("❌ Error", f"Failed to load project:\n{str(e)}")
                self.log_message(f"ERROR: Load failed - {str(e)}", tag="warn")

    def show_network_stats(self):
        """Ağ istatistikleri"""
        device_count = len(self.nodes)
        link_count = len(self.link_shapes)
        
        stats_text = f"""NETWORK STATISTICS REPORT
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

📊 Overall:
   • Total Devices: {device_count}
   • Total Links: {link_count}
   • Network Density: {(link_count / max(device_count * (device_count-1) / 2, 1) * 100):.1f}%

🔀 Routers: {sum(1 for n in self.nodes.values() if n.node_type == 'Router')}
🌐 Switches: {sum(1 for n in self.nodes.values() if n.node_type == 'Switch')}
💻 PCs: {sum(1 for n in self.nodes.values() if n.node_type == 'PC')}
🖥️ Servers: {sum(1 for n in self.nodes.values() if n.node_type == 'Server')}

🔗 Topology:
{chr(10).join([f"   • {name}: {len(node.links)} connections" for name, node in self.nodes.items()])}
"""
        messagebox.showinfo("📊 Network Statistics", stats_text)

    def show_security_analysis(self):
        """Güvenlik analizi"""
        analysis = """SECURITY ANALYSIS
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

🔐 Protocol Status: LLDP-Secure ACTIVE
📊 Total Devices Protected: """ + str(len(self.nodes)) + """
✅ Anti-Replay Protection: ENABLED
🔑 Encryption Standard: ECDSA P-256
🛡️ Hash Algorithm: SHA-256

Threats Tested:
   ✓ Header Tampering (MITM)
   ✓ Digital Signature Spoofing
   ✓ Packet Replay Attacks
   ✓ Sequence Number Validation

Verdict: All tested devices are properly configured.
"""
        messagebox.showinfo("🔐 Security Analysis", analysis)

    def show_preferences(self):
        """Tercihler"""
        pref_win = tk.Toplevel(self.root)
        pref_win.title("Preferences")
        pref_win.geometry("500x400")
        pref_win.configure(bg=THEME["bg_dark"])
        pref_win.transient(self.root)
        
        tk.Label(pref_win, text="Simulator Preferences", font=('Segoe UI', 14, 'bold'),
                bg=THEME["bg_dark"], fg=THEME["text_primary"]).pack(pady=20)
        
        settings = tk.Frame(pref_win, bg=THEME["bg_panel"])
        settings.pack(fill=tk.BOTH, expand=True, padx=15, pady=15)
        
        settings_list = [
            ("Auto-save Projects", "ON"),
            ("Show Grid", "ON"),
            ("Animate Packets", "ON"),
            ("Log Details", "VERBOSE"),
            ("Theme", "Light"),
            ("Default Save Location", "~/Documents"),
        ]
        
        for i, (setting, value) in enumerate(settings_list):
            tk.Label(settings, text=f"{setting}:", bg=THEME["bg_panel"],
                    fg=THEME["text_primary"], font=('Segoe UI', 10)).grid(row=i, column=0, sticky="w", padx=15, pady=10)
            tk.Label(settings, text=value, bg=THEME["bg_panel"], fg=THEME["accent_blue"],
                    font=('Segoe UI', 10, 'bold')).grid(row=i, column=1, sticky="w", padx=10, pady=10)
        
        tk.Button(pref_win, text="Close", command=pref_win.destroy, bg=THEME["accent_blue"],
                 fg="white", font=('Segoe UI', 10, 'bold'), relief=tk.FLAT, pady=8).pack(fill=tk.X, padx=15, pady=10)

    def show_security_settings(self):
        """Güvenlik ayarları"""
        sec_win = tk.Toplevel(self.root)
        sec_win.title("Security Configuration")
        sec_win.geometry("600x500")
        sec_win.configure(bg=THEME["bg_dark"])
        sec_win.transient(self.root)
        
        tk.Label(sec_win, text="LLDP-Secure Configuration", font=('Segoe UI', 14, 'bold'),
                bg=THEME["bg_dark"], fg=THEME["text_primary"]).pack(pady=20)
        
        config = tk.Frame(sec_win, bg=THEME["bg_panel"])
        config.pack(fill=tk.BOTH, expand=True, padx=15, pady=15)
        
        settings = [
            ("Security Mode", "STRICT", ["STRICT", "PERMISSIVE"]),
            ("Encryption Algorithm", "ECDSA P-256", ["ECDSA P-256", "RSA-2048"]),
            ("Hash Algorithm", "SHA-256", ["SHA-256", "SHA-512"]),
            ("Anti-Replay Window Size", "10000000", ["1000000", "10000000", "100000000"]),
            ("Sequence Number Timeout", "30s", ["10s", "30s", "60s"]),
        ]
        
        for i, (setting, current, options) in enumerate(settings):
            tk.Label(config, text=f"{setting}:", bg=THEME["bg_panel"],
                    fg=THEME["text_primary"], font=('Segoe UI', 10, 'bold')).grid(row=i, column=0, sticky="w", padx=15, pady=12)
            
            cb = ttk.Combobox(config, values=options, state="readonly", font=('Segoe UI', 10), width=20)
            cb.set(current)
            cb.grid(row=i, column=1, sticky="w", padx=10, pady=12)
        
        tk.Button(config, text="🔄 Reset to Defaults", bg=THEME["accent_red"],
                 fg="white", font=('Segoe UI', 10), relief=tk.FLAT, pady=6).grid(row=len(settings), columnspan=2, sticky="ew", padx=15, pady=20)
        
        tk.Button(sec_win, text="Save & Apply", command=sec_win.destroy, bg=THEME["accent_green"],
                 fg="white", font=('Segoe UI', 11, 'bold'), relief=tk.FLAT, pady=10).pack(fill=tk.X, padx=15, pady=10)

    def show_about(self):
        """Hakkında"""
        about_text = """🔐 LLDP-Secure Network Simulator
Professional Edition v2.0

Advanced network security simulator featuring:
  • ECDSA P-256 Encryption
  • LLDP Protocol with Security Extensions
  • Multi-attack Scenario Testing
  • Real-time Packet Visualization
  • Comprehensive Topology Management

Based on cryptography library
Packet Tracer inspired design

© 2026 Security Research Lab
All rights reserved."""
        
        messagebox.showinfo("About LLDP-Secure Simulator", about_text)

if __name__ == "__main__":
    root = tk.Tk()
    app = ModernNetworkSimulator(root)
    root.mainloop()