#!/usr/bin/env python3
"""
ForensicDD — Uzak Adli İmaj Alma Aracı Tool
==========================================
A professional desktop application for performing remote forensic disk
imaging over SSH.  This module contains the main GUI skeleton built with
CustomTkinter.
"""

import os
import sys
import time
import socket
import hashlib
import logging
import threading
import datetime
import webbrowser
from html import escape as html_escape
from pathlib import Path
from tkinter import filedialog, messagebox

import customtkinter as ctk
import typing
import paramiko
import tarfile
import shutil
import platform

# ---------------------------------------------------------------------------
#  Logging Configuration
# ---------------------------------------------------------------------------

_SESSION_TS = datetime.datetime.now().strftime("%Y%m%d_%H%M")
LOG_FILE = Path(__file__).parent / f"forensic_session_{_SESSION_TS}.log"

logger = logging.getLogger("ForensicDD")
logger.setLevel(logging.DEBUG)

# File handler — write mode so each session starts with a clean file
_file_handler = logging.FileHandler(LOG_FILE, mode="w", encoding="utf-8")
_file_handler.setLevel(logging.INFO)
_file_formatter = logging.Formatter(
    fmt="%(asctime)s  [%(levelname)-8s]  %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
_file_handler.setFormatter(_file_formatter)
logger.addHandler(_file_handler)

# Console handler — useful during development
_console_handler = logging.StreamHandler(sys.stdout)
_console_handler.setLevel(logging.DEBUG)
_console_handler.setFormatter(_file_formatter)
logger.addHandler(_console_handler)


# ---------------------------------------------------------------------------
#  Theme & Appearance Constants
# ---------------------------------------------------------------------------

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")

FONT_FAMILY      = "Consolas"
FONT_HEADING      = (FONT_FAMILY, 18, "bold")
FONT_SUBHEADING   = (FONT_FAMILY, 14, "bold")
FONT_BODY         = (FONT_FAMILY, 13)
FONT_MONO         = ("Cascadia Mono", 12)

COLOR_ACCENT      = "#1F6AA5"
COLOR_BG_DARK     = "#1a1a2e"
COLOR_BG_CARD     = "#16213e"
COLOR_BORDER      = "#0f3460"
COLOR_SUCCESS     = "#2ecc71"
COLOR_WARNING     = "#f39c12"
COLOR_ERROR       = "#e74c3c"
COLOR_TEXT        = "#e0e0e0"
COLOR_TEXT_DIM    = "#7f8c8d"


# ╔═════════════════════════════════════════════════════════════════════════╗
# ║  Main Application Window                                              ║
# ╚═════════════════════════════════════════════════════════════════════════╝

class ForensicApp(ctk.CTk):
    """Root window for ForensicDD."""

    APP_TITLE   = "ForensicDD — Uzak Adli İmaj Alma Aracı"
    APP_WIDTH   = 1100
    APP_HEIGHT  = 700

    LOG_POLL_MS = 2000  # milliseconds between log-viewer refreshes

    def __init__(self) -> None:
        super().__init__()

        # --- SSH state (accessible by all tabs) --------------------------
        self.ssh_client: paramiko.SSHClient | None = None
        self._ssh_lock = threading.Lock()  # guards ssh_client access
        self._last_triage_dir: str | None = None  # set by Quick Triage
        # --- State for imaging & acquisitions ----------------------------
        self._imaging_mode_var = ctk.StringVar(value="disk")
        self._img_format_var   = ctk.StringVar(value="Raw Image (.dd)")
        self._active_ssh       = None
        self._active_sftp      = None
        self._acq_cancel       = threading.Event()
        self._target_ext_var   = ctk.StringVar(value="")

        # --- Window setup ------------------------------------------------
        self.title(self.APP_TITLE)
        self.geometry(f"{self.APP_WIDTH}x{self.APP_HEIGHT}")
        self.minsize(900, 550)
        self.configure(fg_color=COLOR_BG_DARK)

        logger.info("Application starting — ForensicDD v1.0.0")

        # --- Header bar --------------------------------------------------
        self._build_header()

        # --- Tabbed interface --------------------------------------------
        self.tabview = ctk.CTkTabview(
            self,
            corner_radius=10,
            border_width=2,
            border_color=COLOR_BORDER,
            segmented_button_fg_color=COLOR_BG_CARD,
            segmented_button_selected_color=COLOR_ACCENT,
            segmented_button_unselected_color=COLOR_BG_CARD,
            fg_color=COLOR_BG_CARD,
        )
        self.tabview.pack(fill="both", expand=True, padx=16, pady=(4, 16))

        self.tab_connection = self.tabview.add("  \U0001f517  Bağlantı  ")
        self.tab_imaging    = self.tabview.add("  \U0001f4be  İmaj Alma  ")
        self.tab_hash       = self.tabview.add("  \U0001f512  Hash Doğrula  ")
        self.tab_log        = self.tabview.add("  \U0001f4cb  Log İzleyici  ")

        # Build each tab's content
        self._build_connection_tab()
        self._build_imaging_tab()
        self._build_hash_tab()
        self._build_log_viewer_tab()

        # --- Durum (Status) bar --------------------------------------------------
        self._build_status_bar()

        # --- Begin log polling -------------------------------------------
        self._log_last_pos: int = 0
        self._poll_log_file()

        logger.info("GUI initialised — all tabs ready")

    # ------------------------------------------------------------------
    #  Header
    # ------------------------------------------------------------------
    def _build_header(self) -> None:
        header = ctk.CTkFrame(self, fg_color=COLOR_BG_CARD, corner_radius=0, height=52)
        header.pack(fill="x", padx=0, pady=(0, 4))
        header.pack_propagate(False)

        ctk.CTkLabel(
            header,
            text="🛡️  ForensicDD",
            font=(FONT_FAMILY, 22, "bold"),
            text_color="#ffffff",
        ).pack(side="left", padx=20)

        ctk.CTkLabel(
            header,
            text="Uzak Adli Bilişim İmaj Yakalama Platformu",
            font=(FONT_FAMILY, 13),
            text_color=COLOR_TEXT_DIM,
        ).pack(side="left", padx=(0, 20))

        # Version badge
        ctk.CTkLabel(
            header,
            text=" v0.1.0 ",
            font=(FONT_FAMILY, 11),
            text_color=COLOR_TEXT_DIM,
            fg_color=COLOR_BORDER,
            corner_radius=6,
        ).pack(side="right", padx=20)

    # ------------------------------------------------------------------
    #  Durum (Status) Bar
    # ------------------------------------------------------------------
    def _build_status_bar(self) -> None:
        bar = ctk.CTkFrame(self, fg_color=COLOR_BG_CARD, corner_radius=0, height=28)
        bar.pack(fill="x", side="bottom")
        bar.pack_propagate(False)

        self.status_label = ctk.CTkLabel(
            bar,
            text="● Boşta",
            font=(FONT_FAMILY, 11),
            text_color=COLOR_SUCCESS,
        )
        self.status_label.pack(side="left", padx=16)

        ctk.CTkLabel(
            bar,
            text=f"Log: {LOG_FILE.name}",
            font=(FONT_FAMILY, 11),
            text_color=COLOR_TEXT_DIM,
        ).pack(side="right", padx=16)

    # ══════════════════════════════════════════════════════════════════
    #  TAB 1 — Connection
    # ══════════════════════════════════════════════════════════════════
    def _build_connection_tab(self) -> None:
        tab = self.tab_connection

        # --- Section title -----------------------------------------------
        ctk.CTkLabel(
            tab, text="SSH Bağlantısı", font=FONT_HEADING, text_color="#ffffff"
        ).pack(anchor="w", padx=20, pady=(20, 4))
        ctk.CTkLabel(
            tab,
            text="Adli imaj işlemi için hedef sunucu kimlik bilgilerini ayarlayın.",
            font=FONT_BODY,
            text_color=COLOR_TEXT_DIM,
        ).pack(anchor="w", padx=20, pady=(0, 16))

        # --- Form card ---------------------------------------------------
        card = ctk.CTkFrame(tab, fg_color=COLOR_BG_DARK, corner_radius=12, border_width=1, border_color=COLOR_BORDER)
        card.pack(fill="x", padx=20, pady=(0, 12))

        self._conn_entries: dict[str, ctk.CTkEntry] = {}

        # Host / IP
        row = ctk.CTkFrame(card, fg_color="transparent")
        row.pack(fill="x", padx=20, pady=8)
        ctk.CTkLabel(row, text="Hedef IP Adresi", font=FONT_BODY, text_color=COLOR_TEXT, width=180, anchor="w").pack(side="left")
        entry = ctk.CTkEntry(row, placeholder_text="e.g. 192.168.1.100", font=FONT_BODY, width=360, border_color=COLOR_BORDER)
        entry.pack(side="left", padx=(8, 0))
        self._conn_entries["host"] = entry

        # Port (default 22)
        row = ctk.CTkFrame(card, fg_color="transparent")
        row.pack(fill="x", padx=20, pady=8)
        ctk.CTkLabel(row, text="Port", font=FONT_BODY, text_color=COLOR_TEXT, width=180, anchor="w").pack(side="left")
        entry = ctk.CTkEntry(row, font=FONT_BODY, width=100, border_color=COLOR_BORDER)
        entry.insert(0, "22")
        entry.pack(side="left", padx=(8, 0))
        self._conn_entries["port"] = entry

        # Username
        row = ctk.CTkFrame(card, fg_color="transparent")
        row.pack(fill="x", padx=20, pady=8)
        ctk.CTkLabel(row, text="Kullanıcı Adı", font=FONT_BODY, text_color=COLOR_TEXT, width=180, anchor="w").pack(side="left")
        entry = ctk.CTkEntry(row, placeholder_text="örn. root", font=FONT_BODY, width=360, border_color=COLOR_BORDER)
        entry.pack(side="left", padx=(8, 0))
        self._conn_entries["username"] = entry

        # Password (masked)
        row = ctk.CTkFrame(card, fg_color="transparent")
        row.pack(fill="x", padx=20, pady=8)
        ctk.CTkLabel(row, text="Şifre", font=FONT_BODY, text_color=COLOR_TEXT, width=180, anchor="w").pack(side="left")
        self._conn_password = ctk.CTkEntry(
            row, placeholder_text="••••••••", font=FONT_BODY,
            width=360, show="•", border_color=COLOR_BORDER,
        )
        self._conn_password.pack(side="left", padx=(8, 0))

        # SSH key file with Browse button
        row = ctk.CTkFrame(card, fg_color="transparent")
        row.pack(fill="x", padx=20, pady=(8, 16))
        ctk.CTkLabel(row, text="SSH Anahtar Yolu", font=FONT_BODY, text_color=COLOR_TEXT, width=180, anchor="w").pack(side="left")
        self._conn_keyfile = ctk.CTkEntry(
            row, placeholder_text="(isteğe bağlı) gizli anahtar yolu",
            font=FONT_BODY, width=280, border_color=COLOR_BORDER,
        )
        self._conn_keyfile.pack(side="left", padx=(8, 0))
        ctk.CTkButton(
            row, text="Gözat…", width=70, font=FONT_BODY,
            fg_color=COLOR_BORDER, hover_color=COLOR_ACCENT,
            command=self._browse_ssh_key,
        ).pack(side="left", padx=(8, 0))

        # --- Buttons -----------------------------------------------------
        btn_row = ctk.CTkFrame(tab, fg_color="transparent")
        btn_row.pack(fill="x", padx=20, pady=(4, 8))

        self._btn_connect = ctk.CTkButton(
            btn_row,
            text="🔌  Bağlan",
            font=FONT_SUBHEADING,
            fg_color=COLOR_ACCENT,
            hover_color="#1a5276",
            height=42,
            width=180,
            command=self._on_connect,
        )
        self._btn_connect.pack(side="left")

        self._btn_disconnect = ctk.CTkButton(
            btn_row,
            text="Bağlantıyı Kes",
            font=FONT_BODY,
            fg_color=COLOR_ERROR,
            hover_color="#c0392b",
            height=42,
            width=140,
            state="disabled",
            command=self._on_disconnect,
        )
        self._btn_disconnect.pack(side="left", padx=(12, 0))

        # --- Connection status indicator ---------------------------------
        status_frame = ctk.CTkFrame(tab, fg_color="transparent")
        status_frame.pack(fill="x", padx=20, pady=(4, 0))

        self._conn_status_dot = ctk.CTkLabel(
            status_frame, text="⬤", font=(FONT_FAMILY, 14),
            text_color=COLOR_TEXT_DIM, width=20,
        )
        self._conn_status_dot.pack(side="left", padx=(4, 4))

        self._conn_status = ctk.CTkLabel(
            status_frame, text="Bağlı Değil",
            font=FONT_BODY, text_color=COLOR_TEXT_DIM,
        )
        self._conn_status.pack(side="left")

        # --- Remote host info (shown after successful connect) -----------
        self._conn_info_card = ctk.CTkFrame(
            tab, fg_color=COLOR_BG_DARK, corner_radius=12,
            border_width=1, border_color=COLOR_BORDER,
        )
        # Not packed yet — shown only when connected
        self._conn_info_label = ctk.CTkLabel(
            self._conn_info_card, text="", font=FONT_MONO,
            text_color=COLOR_TEXT, justify="left",
        )
        self._conn_info_label.pack(padx=20, pady=12, anchor="w")

    # ------------------------------------------------------------------
    #  SSH Key browse dialog
    # ------------------------------------------------------------------
    def _browse_ssh_key(self) -> None:
        """Open a file dialog to select an SSH private key file."""
        path = filedialog.askopenfilename(
            title="Select SSH Private Key",
            filetypes=[
                ("PEM files",     "*.pem"),
                ("Public keys",   "*.pub"),
                ("OpenSSH keys",  "id_*"),
                ("PPK files",     "*.ppk"),
                ("All files",     "*.*"),
            ],
        )
        if path:
            self._conn_keyfile.delete(0, "end")
            self._conn_keyfile.insert(0, path)
            logger.info("SSH key file selected: %s", path)

    # ------------------------------------------------------------------
    #  Connect / Disconnect
    # ------------------------------------------------------------------
    def _on_connect(self) -> None:
        """Validate inputs and kick off a threaded SSH connection."""
        host     = self._conn_entries["host"].get().strip()
        port_str = self._conn_entries["port"].get().strip()
        username = self._conn_entries["username"].get().strip()
        password = self._conn_password.get()
        key_path = self._conn_keyfile.get().strip()

        # --- Input validation --------------------------------------------
        if not host:
            logger.warning("Connection aborted — no host specified")
            self._update_conn_status("error", "Lütfen hedef sunucu IP adresi giriniz")
            return
        if not username:
            logger.warning("Connection aborted — no username specified")
            self._update_conn_status("error", "Lütfen kullanıcı adı giriniz")
            return
        try:
            port = int(port_str)
            if not (1 <= port <= 65535):
                raise ValueHata
        except ValueHata:
            logger.warning("Connection aborted — invalid port: %s", port_str)
            self._update_conn_status("error", f"Invalid port: {port_str}")
            return
        if not password and not key_path:
            logger.warning("Connection aborted — no password or key file provided")
            self._update_conn_status("error", "Lütfen şifre veya SSH anahtarı giriniz")
            return

        # --- UI → "connecting" state ------------------------------------
        self._set_ui_connecting_state(True)
        self._update_conn_status("connecting", f"Connecting to {host}:{port}…")
        logger.info("Initiating SSH connection to %s@%s:%d", username, host, port)

        # --- Run in a background thread to keep the GUI responsive ------
        thread = threading.Thread(
            target=self._ssh_connect_thread,
            args=(host, port, username, password, key_path),
            daemon=True,
        )
        thread.start()

    def _ssh_connect_thread(
        self, host: str, port: int, username: str, password: str, key_path: str
    ) -> None:
        """Perform the blocking SSH handshake in a worker thread."""
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

        try:
            connect_kwargs: dict = {
                "hostname": host,
                "port":     port,
                "username": username,
                "timeout":  10,           # seconds
                "banner_timeout": 15,
                "auth_timeout": 15,
            }

            # Prefer key-based auth if a path was provided
            if key_path:
                key_path_resolved = os.path.expanduser(key_path)
                if not os.path.isfile(key_path_resolved):
                    raise FileNotFoundHata(f"SSH key file not found: {key_path}")
                connect_kwargs["key_filename"] = key_path_resolved
                logger.info("Using SSH key authentication: %s", key_path_resolved)
            if password:
                connect_kwargs["password"] = password
                if not key_path:
                    logger.info("Using password authentication")

            client.connect(**connect_kwargs)

            # Grab basic remote info for the info card
            transport = client.get_transport()
            remote_version = transport.remote_version if transport else "unknown"
            _, stdout, _ = client.exec_command("hostname", timeout=5)
            remote_hostname = stdout.read().decode().strip() or "unknown"

            # --- Success — update state on main thread --------------------
            with self._ssh_lock:
                # Close any stale client
                if self.ssh_client is not None:
                    try:
                        self.ssh_client.close()
                    except Exception:
                        pass
                self.ssh_client = client

            info_text = (
                f"Host:     {host}:{port}\n"
                f"User:     {username}\n"
                f"Sistem Adı: {remote_hostname}\n"
                f"Server:   {remote_version}"
            )
            logger.info(
                "SSH connection established — %s@%s:%d (remote: %s)",
                username, host, port, remote_hostname,
            )

            # Schedule GUI updates on the main thread
            self.after(0, self._on_connect_success, info_text)

        except paramiko.AuthenticationException as exc:
            logger.error("SSH authentication failed for %s@%s:%d — %s", username, host, port, exc)
            self.after(0, self._on_connect_failure, f"Authentication failed: {exc}")

        except paramiko.SSHException as exc:
            logger.error("SSH protocol error connecting to %s:%d — %s", host, port, exc)
            self.after(0, self._on_connect_failure, f"SSH error: {exc}")

        except socket.timeout:
            logger.error("SSH connection timed out to %s:%d", host, port)
            self.after(0, self._on_connect_failure, f"Connection timed out ({host}:{port})")

        except socket.gaierror as exc:
            logger.error("DNS resolution failed for '%s' — %s", host, exc)
            self.after(0, self._on_connect_failure, f"Cannot resolve host: {host}")

        except FileNotFoundHata as exc:
            logger.error("%s", exc)
            self.after(0, self._on_connect_failure, str(exc))

        except Exception as exc:
            logger.error("Unexpected error connecting to %s:%d — %s", host, port, exc)
            self.after(0, self._on_connect_failure, f"Hata: {exc}")

    # --- GUI callbacks (always run on the main thread) -----------------

    def _on_connect_success(self, info_text: str) -> None:
        self._set_ui_connecting_state(False)
        self._update_conn_status("connected", "Connected")
        self.status_label.configure(text="● Bağlandı", text_color=COLOR_SUCCESS)
        self._conn_info_label.configure(text=info_text)
        self._conn_info_card.pack(fill="x", padx=20, pady=(8, 0))
        self._btn_disconnect.configure(state="normal")

    def _on_connect_failure(self, message: str) -> None:
        self._set_ui_connecting_state(False)
        self._update_conn_status("error", message)
        self.status_label.configure(text="● Connection Failed", text_color=COLOR_ERROR)

    def _on_disconnect(self) -> None:
        """Close the active SSH session."""
        with self._ssh_lock:
            if self.ssh_client is not None:
                try:
                    self.ssh_client.close()
                    logger.info("SSH connection closed by user")
                except Exception as exc:
                    logger.warning("Hata closing SSH session: %s", exc)
                finally:
                    self.ssh_client = None

        self._update_conn_status("disconnected", "Disconnected")
        self.status_label.configure(text="● Boşta", text_color=COLOR_SUCCESS)
        self._conn_info_card.pack_forget()
        self._btn_connect.configure(state="normal")
        self._btn_disconnect.configure(state="disabled")

    # ------------------------------------------------------------------
    #  Connection status / UI helpers
    # ------------------------------------------------------------------
    def _update_conn_status(self, state: str, message: str) -> None:
        """Update the connection indicator dot + label."""
        color_map = {
            "connected":    COLOR_SUCCESS,
            "connecting":   COLOR_WARNING,
            "disconnected": COLOR_TEXT_DIM,
            "error":        COLOR_ERROR,
        }
        color = color_map.get(state, COLOR_TEXT_DIM)
        self._conn_status_dot.configure(text_color=color)
        self._conn_status.configure(text=message, text_color=color)

    def _set_ui_connecting_state(self, connecting: bool) -> None:
        """Toggle form interactivity while a connection attempt is in progress."""
        new_state = "disabled" if connecting else "normal"
        self._btn_connect.configure(state=new_state)
        self._btn_disconnect.configure(state="disabled")  # always disabled during attempt
        for entry in self._conn_entries.values():
            entry.configure(state=new_state)
        self._conn_password.configure(state=new_state)
        self._conn_keyfile.configure(state=new_state)

    # ══════════════════════════════════════════════════════════════════
    #  TAB 2 — Imaging
    # ══════════════════════════════════════════════════════════════════
    def _build_imaging_tab(self) -> None:
        tab = self.tab_imaging

        # Scrollable container — this tab has a lot of content
        scroll = ctk.CTkScrollableFrame(
            tab, fg_color="transparent", corner_radius=0,
        )
        scroll.pack(fill="both", expand=True, padx=0, pady=0)

        ctk.CTkLabel(
            scroll, text="Adli İmaj Alma", font=FONT_HEADING, text_color="#ffffff"
        ).pack(anchor="w", padx=20, pady=(16, 4))
        ctk.CTkLabel(
            scroll,
            text="Hedef diskin SSH üzerinden birebir bit imajını alın.",
            font=FONT_BODY,
            text_color=COLOR_TEXT_DIM,
        ).pack(anchor="w", padx=20, pady=(0, 12))

        # ── SECTION 0: Mode Selection ──────────────────────────────
        sec0 = ctk.CTkFrame(scroll, fg_color=COLOR_BG_DARK, corner_radius=12,
                            border_width=1, border_color=COLOR_BORDER)
        sec0.pack(fill="x", padx=20, pady=(0, 10))

        ctk.CTkLabel(sec0, text="İmaj Alma Modu",
                     font=FONT_SUBHEADING, text_color="#ffffff").pack(
            anchor="w", padx=16, pady=(12, 6))

        mode_row = ctk.CTkFrame(sec0, fg_color="transparent")
        mode_row.pack(fill="x", padx=16, pady=(0, 12))

        self._rb_disk_mode = ctk.CTkRadioButton(
            mode_row, text="Tam Disk İmajı", variable=self._imaging_mode_var,
            value="disk", font=FONT_BODY, command=self._on_imaging_mode_changed,
            fg_color=COLOR_ACCENT, hover_color="#1a5276", border_color=COLOR_BORDER
        )
        self._rb_disk_mode.pack(side="left", padx=(0, 20))

        self._rb_ram_mode = ctk.CTkRadioButton(
            mode_row, text="RAM İmajı (RAM Acquisition)", variable=self._imaging_mode_var,
            value="ram", font=FONT_BODY, command=self._on_imaging_mode_changed,
            fg_color=COLOR_ACCENT, hover_color="#1a5276", border_color=COLOR_BORDER
        )
        self._rb_ram_mode.pack(side="left")

        # ── SECTION 1: Target Selection ──────────────────────────────
        sec1 = ctk.CTkFrame(scroll, fg_color=COLOR_BG_DARK, corner_radius=12,
                            border_width=1, border_color=COLOR_BORDER)
        sec1.pack(fill="x", padx=20, pady=(0, 10))

        ctk.CTkLabel(sec1, text="Hedef Seçimi",
                     font=FONT_SUBHEADING, text_color="#ffffff").pack(
            anchor="w", padx=16, pady=(12, 6))

        # Fetch Disks row (Disk Mode only)
        fetch_row = ctk.CTkFrame(sec1, fg_color="transparent")
        fetch_row.pack(fill="x", padx=16, pady=(0, 6))

        self._btn_fetch_disks = ctk.CTkButton(
            fetch_row, text="🔄  Diskleri Getir", font=FONT_BODY,
            fg_color=COLOR_ACCENT, hover_color="#1a5276",
            height=34, width=150, command=self._on_fetch_disks,
        )
        self._btn_fetch_disks.pack(side="left")

        self._img_disk_dropdown = ctk.CTkOptionMenu(
            fetch_row,
            values=["— önce bağlanın ve diskleri getirin —"],
            font=FONT_BODY, width=380,
            fg_color=COLOR_BORDER, button_color=COLOR_ACCENT,
            dynamic_resizing=False,
        )
        self._img_disk_dropdown.pack(side="left", padx=(10, 0))

        self._img_fetch_status = ctk.CTkLabel(
            sec1, text="", font=(FONT_FAMILY, 11), text_color=COLOR_TEXT_DIM,
        )
        self._img_fetch_status.pack(anchor="w", padx=16, pady=(0, 4))

        # --- Selective Acquisition ---
        sep = ctk.CTkFrame(sec1, height=2, fg_color=COLOR_BORDER)
        sep.pack(fill="x", padx=16, pady=8)

        ext_row = ctk.CTkFrame(sec1, fg_color="transparent")
        ext_row.pack(fill="x", padx=16, pady=(0, 12))

        ctk.CTkLabel(ext_row, text="Hedef Uzantılar", font=FONT_BODY,
                     text_color=COLOR_TEXT, width=150, anchor="w").pack(side="left")
        
        self._entry_target_ext = ctk.CTkEntry(
            ext_row, textvariable=self._target_ext_var, font=FONT_BODY,
            width=300, border_color=COLOR_BORDER,
            placeholder_text=".log, .pdf, .txt (tümü için boş bırakın)"
        )
        self._entry_target_ext.pack(side="left", padx=(10, 0))

        ctk.CTkLabel(ext_row, text="(virgülle ayrılmış)",
                     font=(FONT_FAMILY, 11), text_color=COLOR_TEXT_DIM).pack(
            side="left", padx=(10, 0))

        # ── SECTION 2: Output Configuration ──────────────────────────
        sec2 = ctk.CTkFrame(scroll, fg_color=COLOR_BG_DARK, corner_radius=12,
                            border_width=1, border_color=COLOR_BORDER)
        sec2.pack(fill="x", padx=20, pady=(0, 10))

        ctk.CTkLabel(sec2, text="Çıktı Yapılandırması",
                     font=FONT_SUBHEADING, text_color="#ffffff").pack(
            anchor="w", padx=16, pady=(12, 6))

        self._img_entries: dict[str, ctk.CTkEntry] = {}

        # Block Size
        row = ctk.CTkFrame(sec2, fg_color="transparent")
        row.pack(fill="x", padx=16, pady=6)
        ctk.CTkLabel(row, text="Blok Boyutu (Block Size)", font=FONT_BODY,
                     text_color=COLOR_TEXT, width=160, anchor="w").pack(side="left")
        entry = ctk.CTkEntry(row, font=FONT_BODY, width=120,
                             border_color=COLOR_BORDER)
        entry.insert(0, "4M")
        entry.pack(side="left", padx=(8, 0))
        self._img_entries["block_size"] = entry
        ctk.CTkLabel(row, text="(e.g. 512, 4K, 1M, 4M)",
                     font=(FONT_FAMILY, 11), text_color=COLOR_TEXT_DIM).pack(
            side="left", padx=(10, 0))

        # Image İmaj Formatı
        row = ctk.CTkFrame(sec2, fg_color="transparent")
        row.pack(fill="x", padx=16, pady=6)
        ctk.CTkLabel(row, text="İmaj Formatı", font=FONT_BODY,
                     text_color=COLOR_TEXT, width=160, anchor="w").pack(side="left")
        self._img_format_dropdown = ctk.CTkOptionMenu(
            row,
            variable=self._img_format_var,
            values=["Raw İmaj (.dd)", "Sıkıştırılmış İmaj (.dd.gz)"],
            font=FONT_BODY, width=260,
            fg_color=COLOR_BG_CARD, button_color=COLOR_ACCENT,
            button_hover_color="#1a5276",
        )
        self._img_format_dropdown.pack(side="left", padx=(8, 0))

        # Output Filename
        row = ctk.CTkFrame(sec2, fg_color="transparent")
        row.pack(fill="x", padx=16, pady=6)
        ctk.CTkLabel(row, text="Çıktı Dosya Adı", font=FONT_BODY,
                     text_color=COLOR_TEXT, width=160, anchor="w").pack(side="left")
        entry = ctk.CTkEntry(row, placeholder_text="örn. evidence_sda.dd",
                             font=FONT_BODY, width=320, border_color=COLOR_BORDER)
        entry.pack(side="left", padx=(8, 0))
        self._img_entries["filename"] = entry

        # Output Directory
        row = ctk.CTkFrame(sec2, fg_color="transparent")
        row.pack(fill="x", padx=16, pady=(6, 12))
        ctk.CTkLabel(row, text="Çıktı Dizini", font=FONT_BODY,
                     text_color=COLOR_TEXT, width=160, anchor="w").pack(side="left")
        entry = ctk.CTkEntry(row, placeholder_text="Çıktı klasörü seç...",
                             font=FONT_BODY, width=280, border_color=COLOR_BORDER)
        entry.pack(side="left", padx=(8, 0))
        self._img_entries["output_dir"] = entry
        ctk.CTkButton(
            row, text="Gözat…", width=70, font=FONT_BODY,
            fg_color=COLOR_BORDER, hover_color=COLOR_ACCENT,
            command=self._browse_output_dir,
        ).pack(side="left", padx=(8, 0))

        # ── SECTION 3: Case Metadata ─────────────────────────────────
        sec3 = ctk.CTkFrame(scroll, fg_color=COLOR_BG_DARK, corner_radius=12,
                            border_width=1, border_color=COLOR_BORDER)
        sec3.pack(fill="x", padx=20, pady=(0, 10))

        ctk.CTkLabel(sec3, text="Vaka Meta Verisi (İsteğe Bağlı)",
                     font=FONT_SUBHEADING, text_color="#ffffff").pack(
            anchor="w", padx=16, pady=(12, 6))

        for key, label, placeholder in [
            ("investigator", "İnceleyen Kişi", "örn. Adli Bilişim Uzmanı"),
            ("case_number",  "Vaka Numarası",       "örn. VAKA-2026-0042"),
        ]:
            row = ctk.CTkFrame(sec3, fg_color="transparent")
            row.pack(fill="x", padx=16, pady=6)
            ctk.CTkLabel(row, text=label, font=FONT_BODY,
                         text_color=COLOR_TEXT, width=160, anchor="w").pack(side="left")
            entry = ctk.CTkEntry(row, placeholder_text=placeholder,
                                 font=FONT_BODY, width=320, border_color=COLOR_BORDER)
            entry.pack(side="left", padx=(8, 0))
            self._img_entries[key] = entry

        # Notes text area
        ctk.CTkLabel(sec3, text="Notlar", font=FONT_BODY,
                     text_color=COLOR_TEXT).pack(anchor="w", padx=16, pady=(6, 2))
        self._img_notes = ctk.CTkTextbox(
            sec3, height=70, font=FONT_MONO, fg_color=COLOR_BG_CARD,
            text_color=COLOR_TEXT, border_width=1, border_color=COLOR_BORDER,
        )
        self._img_notes.pack(fill="x", padx=16, pady=(0, 12))

        # ── SECTION 4: Progress ──────────────────────────────────────
        sec4 = ctk.CTkFrame(scroll, fg_color=COLOR_BG_DARK, corner_radius=12,
                            border_width=1, border_color=COLOR_BORDER)
        sec4.pack(fill="x", padx=20, pady=(0, 10))

        ctk.CTkLabel(sec4, text="İmaj Alma İlerlemesi",
                     font=FONT_SUBHEADING, text_color=COLOR_TEXT).pack(
            anchor="w", padx=16, pady=(12, 4))

        self._img_progress = ctk.CTkProgressBar(
            sec4, height=18, progress_color=COLOR_ACCENT, fg_color=COLOR_BORDER,
        )
        self._img_progress.pack(fill="x", padx=16, pady=(0, 4))
        self._img_progress.set(0)

        self._img_status = ctk.CTkLabel(
            sec4, text="Başlamak için bekleniyor…", font=FONT_BODY,
            text_color=COLOR_TEXT_DIM,
        )
        self._img_status.pack(anchor="w", padx=16, pady=(0, 4))

        # Transfer metrics row
        metrics_row = ctk.CTkFrame(sec4, fg_color="transparent")
        metrics_row.pack(fill="x", padx=16, pady=(0, 12))

        self._img_speed_label = ctk.CTkLabel(
            metrics_row, text="", font=FONT_MONO,
            text_color=COLOR_TEXT_DIM, anchor="w",
        )
        self._img_speed_label.pack(side="left")

        self._img_eta_label = ctk.CTkLabel(
            metrics_row, text="", font=FONT_MONO,
            text_color=COLOR_TEXT_DIM, anchor="w",
        )
        self._img_eta_label.pack(side="left", padx=(24, 0))

        # ── Action Buttons ───────────────────────────────────────────
        btn_row = ctk.CTkFrame(scroll, fg_color="transparent")
        btn_row.pack(fill="x", padx=20, pady=(2, 6))

        self._btn_start_acq = ctk.CTkButton(
            btn_row,
            text="▶  İmaj Almayı Başlat",
            font=(FONT_FAMILY, 16, "bold"),
            fg_color=COLOR_SUCCESS,
            hover_color="#27ae60",
            height=50,
            command=self._on_start_imaging,
        )
        self._btn_start_acq.pack(side="left", fill="x", expand=True, padx=(0, 10))

        self._btn_abort_acq = ctk.CTkButton(
            btn_row,
            text="🛑  İptal Et",
            font=(FONT_FAMILY, 16, "bold"),
            fg_color=COLOR_ERROR,
            hover_color="#c0392b",
            height=50,
            state="disabled",
            command=self._on_abort_imaging,
        )
        self._btn_abort_acq.pack(side="left", fill="x", expand=True)

        self._btn_quick_triage = ctk.CTkButton(
            scroll,
            text="📊  Run Quick Triage",
            font=(FONT_FAMILY, 14, "bold"),
            fg_color=COLOR_ACCENT,
            hover_color="#1a5276",
            height=42,
            command=self._on_quick_triage,
        )
        self._btn_quick_triage.pack(fill="x", padx=20, pady=(0, 8))

        self._btn_selective_sync = ctk.CTkButton(
            scroll,
            text="☁️  Start Selective Sync",
            font=(FONT_FAMILY, 14, "bold"),
            fg_color="#8e44ad",
            hover_color="#7d3c98",
            height=42,
            command=self._on_start_selective_sync,
        )
        self._btn_selective_sync.pack(fill="x", padx=20, pady=(0, 16))

    # ------------------------------------------------------------------
    #  Imaging UI state management
    # ------------------------------------------------------------------
    def _set_imaging_ui_state(self, state: str) -> None:
        """Enable or disable all imaging input widgets."""
        is_normal = (state == "normal")
        mode = self._imaging_mode_var.get()

        self._rb_disk_mode.configure(state=state)
        self._rb_ram_mode.configure(state=state)

        if mode == "disk":
            self._btn_fetch_disks.configure(state=state)
            self._img_disk_dropdown.configure(state=state)
            self._img_format_dropdown.configure(state=state)
        else:
            # RAM Mode
            self._btn_fetch_disks.configure(state="disabled")
            self._img_disk_dropdown.configure(state="disabled")
            self._img_format_dropdown.configure(state="disabled")

        self._img_notes.configure(state="normal" if is_normal else "disabled")
        
        for entry in self._img_entries.values():
            entry.configure(state=state)
            
        self._btn_quick_triage.configure(state=state)
        self._btn_selective_sync.configure(state=state)
        self._entry_target_ext.configure(state=state)
        
        if is_normal:
            self._btn_start_acq.configure(state="normal", text="▶  İmaj Almayı Başlat")
            self._btn_abort_acq.configure(state="disabled", text="⏹  Abort Acquisition")
            
            # Re-apply mode-specific constraints
            self._on_imaging_mode_changed()
        else:
            self._btn_start_acq.configure(state="disabled", text="⏳  Acquiring…")
            self._btn_abort_acq.configure(state="normal")

    def _on_imaging_mode_changed(self) -> None:
        """Update UI based on the selected mode (Disk vs RAM)."""
        mode = self._imaging_mode_var.get()
        if mode == "disk":
            self._btn_fetch_disks.configure(state="normal")
            self._img_disk_dropdown.configure(state="normal")
            self._img_format_dropdown.configure(state="normal")
            self._img_status.configure(text="Ready for Full Disk Imaging", text_color=COLOR_TEXT)
        else:
            # RAM Mode
            self._btn_fetch_disks.configure(state="disabled")
            self._img_disk_dropdown.configure(state="disabled")
            self._img_format_dropdown.configure(state="disabled")
            self._img_status.configure(text="Ready for RAM Acquisition", text_color=COLOR_TEXT)

    # ------------------------------------------------------------------
    #  Imaging helpers
    # ------------------------------------------------------------------
    def _browse_output_dir(self) -> None:
        """Open a folder dialog for the output directory."""
        path = filedialog.askdirectory(title="Select Output Directory")
        if path:
            self._img_entries["output_dir"].delete(0, "end")
            self._img_entries["output_dir"].insert(0, path)
            logger.info("Output directory selected: %s", path)

    # ------------------------------------------------------------------
    #  Quick Triage (volatile data collection)
    # ------------------------------------------------------------------
    _TRIAGE_COMMANDS: list[tuple[str, str]] = [
        ("ss -tulnp",                              "network_connections.txt"),
        ("ps aux",                                  "processes.txt"),
        ("ip route",                                "routing_table.txt"),
        ("cat /etc/passwd",                         "user_list.txt"),
        ("cat /var/log/auth.log | tail -n 500",     "auth_log.txt"),
        ("cat ~/.bash_history",                     "bash_history.txt"),
    ]

    def _on_quick_triage(self) -> None:
        """Validate inputs and launch the triage collection thread."""
        with self._ssh_lock:
            if self.ssh_client is None:
                logger.warning("Quick triage aborted — no SSH connection")
                self._img_status.configure(
                    text="⚠  SSH bağlantısı yok — connect first",
                    text_color=COLOR_WARNING,
                )
                return

        outdir = self._img_entries["output_dir"].get().strip()
        if not outdir:
            logger.warning("Quick triage aborted — no output directory")
            self._img_status.configure(
                text="⚠  Çıktı klasörü seçin first",
                text_color=COLOR_WARNING,
            )
            return

        self._btn_quick_triage.configure(state="disabled", text="⏳  Triage running…")
        self._img_progress.set(0)
        self._img_status.configure(text="Starting quick triage…", text_color=COLOR_WARNING)
        self.status_label.configure(text="● Triage", text_color=COLOR_WARNING)
        logger.info("Quick triage started — output=%s", outdir)

        thread = threading.Thread(
            target=self._quick_triage_thread,
            args=(outdir,),
            daemon=True,
        )
        thread.start()

    def _quick_triage_thread(self, outdir: str) -> None:
        """Collect volatile forensic data from the remote host using forensic packaging."""
        ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        local_triage_dir = os.path.join(outdir, f"Triage_{ts}")
        os.makedirs(local_triage_dir, exist_ok=True)
        self._last_triage_dir = local_triage_dir
        
        remote_triage_dir = f"/tmp/triage_{ts}"
        remote_tar = "/tmp/triage.tar.gz"
        
        total = len(self._TRIAGE_COMMANDS)
        triage_results = []
        acq_log = []

        def log_step(task, status="OK"):
            acq_log.append({"time": datetime.datetime.now().strftime("%H:%M:%S"), "task": task, "status": status})
        
        with self._ssh_lock:
            client = self.ssh_client
        if client is None:
            logger.error("Quick triage aborted — SSH connection lost")
            self.after(0, self._triage_done, "SSH connection lost", False)
            return

        remote_info = self._get_remote_system_info(client)
        log_step(f"Bağlanıldı: {remote_info.get('hostname')}")

        try:
            # 1. Create remote temporary directory
            log_step(f"Creating remote triage directory: {remote_triage_dir}")
            client.exec_command(f"mkdir -p {remote_triage_dir}")
            
            # 2. Execute commands and redirect output on remote
            for idx, (cmd, filename) in enumerate(self._TRIAGE_COMMANDS, 1):
                self.after(
                    0, self._update_imaging_ui, (idx-1)/total,
                    f"[{idx}/{total}] Collecting: {filename}",
                )
                logger.info("Triage [%d/%d]: %s", idx, total, cmd)
                
                # Use shell redirection on the remote side
                full_cmd = f"{cmd} > {remote_triage_dir}/{filename} 2>&1"
                try:
                    _, stdout, stderr = client.exec_command(full_cmd, timeout=30)
                    exit_code = stdout.channel.recv_exit_status()
                    status_str = "Success" if exit_code == 0 else "Failed"
                    triage_results.append({
                        "command": cmd,
                        "filename": filename,
                        "success": (exit_code == 0),
                        "status": status_str
                    })
                    log_step(f"Executed: {cmd}", status="OK" if exit_code == 0 else "FAIL")
                except Exception as e:
                    logger.error("Command failed: %s - %s", cmd, e)
                    triage_results.append({
                        "command": cmd,
                        "filename": filename,
                        "success": False,
                        "status": f"Hata: {str(e)}"
                    })
                    log_step(f"Command failed: {cmd}", status="FAIL")

            # 3. Create compressed archive on remote
            self.after(0, self._update_imaging_ui, 0.9, "Archiving forensic data...")
            log_step("Creating remote tarball")
            _, stdout, stderr = client.exec_command(f"sudo tar -czf {remote_tar} -C {remote_triage_dir} .")
            if stdout.channel.recv_exit_status() != 0:
                log_step("Tar archiving failed", status="FAIL")
            
            # 4. Download the single archive
            self.after(0, self._update_imaging_ui, 0.95, "Downloading triage.tar.gz...")
            local_tar = os.path.join(outdir, f"triage_{ts}.tar.gz")
            log_step(f"Downloading archive to {os.path.basename(local_tar)}")
            sftp = client.open_sftp()
            sftp.get(remote_tar, local_tar)
            sftp.close()
            
            # 5. Extract locally and cleanup
            log_step("Extracting triage data locally")
            with tarfile.open(local_tar, "r:gz") as tar:
                tar.extractall(path=local_triage_dir)
            if os.path.exists(local_tar):
                os.remove(local_tar)
            
            # Remote cleanup
            client.exec_command(f"rm -rf {remote_triage_dir} {remote_tar}")
            log_step("Remote cleanup completed")
            
            # 6. Generate Triage results for report
            inv_name = self._img_entries["investigator"].get().strip()
            case_num = self._img_entries["case_number"].get().strip()
            notes = self._img_notes.get("1.0", "end").strip()
            host = self._conn_entries["host"].get().strip()

            log_step("Adli bilişim imaj raporu oluşturuluyor")
            self._generate_report(
                [], outdir, inv_name, case_num, notes, ts,
                host=host, remote_info=remote_info,
                triage_results=triage_results,
                acquisition_log=acq_log
            )

            summary = f"Triage complete — {local_triage_dir}"
            logger.info(summary)
            self.after(100, self._triage_done, summary, True)

        except Exception as exc:
            logger.error("Quick triage failed: %s", exc)
            log_step(f"Critical error: {exc}", status="FAIL")
            self.after(0, self._triage_done, f"Triage failed: {exc}", False)

    def _triage_done(self, summary: str, all_ok: bool) -> None:
        """Reset UI after triage completes and open folder."""
        self._btn_quick_triage.configure(state="normal", text="📊  Run Quick Triage")
        self._img_progress.set(1.0)
        color = COLOR_SUCCESS if all_ok else COLOR_WARNING
        self._img_status.configure(text=summary, text_color=color)
        self.status_label.configure(text="● Boşta", text_color=COLOR_SUCCESS)
        self._update_transfer_metrics(0.0, "")
        
        # UI Integration: Open the triage folder in Windows Explorer
        if all_ok and hasattr(self, "_last_triage_dir") and os.path.isdir(self._last_triage_dir):
            try:
                os.startfile(os.path.abspath(self._last_triage_dir))
            except Exception as e:
                logger.error("Failed to open folder: %s", e)

    def _on_fetch_disks(self) -> None:
        """Fetch remote disk information over the active SSH connection."""
        with self._ssh_lock:
            if self.ssh_client is None:
                logger.warning("Fetch Disks — no active SSH connection")
                self._img_fetch_status.configure(
                    text="⚠  SSH bağlantısı yok — connect first",
                    text_color=COLOR_WARNING,
                )
                return

        self._btn_fetch_disks.configure(state="disabled")
        self._img_fetch_status.configure(
            text="Fetching disk information…", text_color=COLOR_WARNING,
        )
        logger.info("Fetching remote disk information…")

        thread = threading.Thread(target=self._fetch_disks_thread, daemon=True)
        thread.start()

    def _fetch_disks_thread(self) -> None:
        """Run lsblk and df over SSH and parse the results."""
        disks: list[str] = []
        raw_output_parts: list[str] = []

        try:
            with self._ssh_lock:
                client = self.ssh_client
            if client is None:
                raise RuntimeHata("SSH connection lost")

            # --- lsblk -f ---------------------------------------------------
            try:
                _, stdout, stderr = client.exec_command("lsblk -f -p -n -o NAME,FSTYPE,SIZE,MOUNTPOINT", timeout=10)
                lsblk_out = stdout.read().decode(errors="replace").strip()
                lsblk_err = stderr.read().decode(errors="replace").strip()
                if lsblk_out:
                    raw_output_parts.append(f"[lsblk]\n{lsblk_out}")
                    for line in lsblk_out.splitlines():
                        parts = line.split()
                        if parts:
                            dev = parts[0].strip("├─└─│ ")
                            if dev.startswith("/dev/"):
                                info = " ".join(parts[1:]) if len(parts) > 1 else ""
                                disks.append(f"{dev}  {info}".strip())
                if lsblk_err:
                    logger.debug("lsblk stderr: %s", lsblk_err)
            except Exception as exc:
                logger.debug("lsblk failed: %s", exc)

            # --- df -h -------------------------------------------------------
            try:
                _, stdout, stderr = client.exec_command("df -h", timeout=10)
                df_out = stdout.read().decode(errors="replace").strip()
                if df_out:
                    raw_output_parts.append(f"[df -h]\n{df_out}")
                    for line in df_out.splitlines()[1:]:       # skip header
                        parts = line.split()
                        if parts and parts[0].startswith("/dev/"):
                            label = f"{parts[0]}  Size:{parts[1]}  Used:{parts[2]}  Avail:{parts[3]}  Mount:{parts[5] if len(parts) > 5 else '?'}"
                            if label not in disks and parts[0] not in [d.split()[0] for d in disks]:
                                disks.append(label)
            except Exception as exc:
                logger.debug("df -h failed: %s", exc)

            if raw_output_parts:
                logger.info("Remote disk info:\n%s", "\n".join(raw_output_parts))

            if disks:
                logger.info("Found %d disk(s)/partition(s)", len(disks))
                self.after(0, self._populate_disk_dropdown, disks, "")
            else:
                logger.warning("No disks detected on remote host")
                self.after(0, self._populate_disk_dropdown, [],
                           "⚠  No disks found — check remote permissions")

        except Exception as exc:
            logger.error("Failed to fetch disk info: %s", exc)
            self.after(0, self._populate_disk_dropdown, [],
                       f"✗  Hata: {exc}")

    def _on_start_selective_sync(self) -> None:
        """Validate inputs and launch the selective sync thread."""
        with self._ssh_lock:
            if self.ssh_client is None:
                logger.warning("Selective Sync aborted — no SSH connection")
                self._img_status.configure(
                    text="⚠  SSH bağlantısı yok — connect first",
                    text_color=COLOR_WARNING,
                )
                return

        extensions = self._target_ext_var.get().strip()
        outdir = self._img_entries["output_dir"].get().strip()

        if not extensions:
            extensions = "*.*"
            logger.info("No extensions specified — defaulting to wildcard (*.*) for all files")

        if not outdir:
            logger.warning("Selective Sync aborted — no output directory")
            self._img_status.configure(
                text="⚠  Çıktı klasörü seçin first",
                text_color=COLOR_WARNING,
            )
            return

        self._set_imaging_ui_state("disabled")
        self._btn_selective_sync.configure(text="⏳  Syncing…")
        self._img_progress.set(0)
        self._img_status.configure(text="Initializing selective sync…", text_color=COLOR_WARNING)
        self.status_label.configure(text="● Syncing", text_color=COLOR_WARNING)
        logger.info("Selective sync started — ext=%s, outdir=%s", extensions, outdir)

        thread = threading.Thread(
            target=self._selective_sync_thread,
            args=(extensions, outdir),
            daemon=True,
        )
        thread.start()

    def _selective_sync_thread(self, extensions_str: str, outdir: str) -> None:
        """Locate, archive, and download specific files from remote host."""
        ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        remote_file_list = f"/tmp/file_list_{ts}.txt"
        remote_archive = f"/tmp/selective_evidence_{ts}.tar.gz"
        local_archive = os.path.join(outdir, f"selective_evidence_{ts}.tar.gz")

        acq_log = []
        def log_step(task, status="OK"):
            acq_log.append({"time": datetime.datetime.now().strftime("%H:%M:%S"), "task": task, "status": status})

        # Parse extensions: ".log, pdf" -> ["*.log", "*.pdf"]
        ext_list = [e.strip() for e in extensions_str.split(",") if e.strip()]
        name_parts = []
        for e in ext_list:
            pattern = e if e.startswith("*") else f"*{e}"
            name_parts.append(f'-name "{pattern}"')
        
        name_clause = "\\( " + " -o ".join(name_parts) + " \\)"
        exclude_clause = '-not -path "/proc/*" -not -path "/sys/*" -not -path "/dev/*" -not -path "/run/*"'
        
        find_cmd = f"sudo find / -type f {name_clause} {exclude_clause} 2>/dev/null > {remote_file_list}"

        with self._ssh_lock:
            client = self.ssh_client
        if client is None:
            logger.error("Selective Sync aborted — SSH connection lost")
            self.after(0, self._sync_done, "SSH connection lost", False)
            return

        remote_info = self._get_remote_system_info(client)
        log_step(f"Bağlanıldı: {remote_info.get('hostname')}")

        try:
            # 1. Finding files
            self.after(0, self._update_imaging_ui, 0.1, "Finding files matches on remote server…")
            log_step(f"Searching for files: {extensions_str}")
            logger.info("Executing find: %s", find_cmd)
            _, stdout, stderr = client.exec_command(find_cmd)
            stdout.channel.recv_exit_status()

            # 2. Archiving on server
            self.after(0, self._update_imaging_ui, 0.4, "Archiving matches to tarball…")
            log_step("Creating remote archive of targeted files")
            tar_cmd = f"sudo tar -czf {remote_archive} -T {remote_file_list}"
            logger.info("Executing tar: %s", tar_cmd)
            _, stdout, stderr = client.exec_command(tar_cmd)
            exit_code = stdout.channel.recv_exit_status()
            
            if exit_code != 0:
                err_msg = stderr.read().decode(errors="replace").strip()
                logger.error("Tar command failed (code %d): %s", exit_code, err_msg)
                # Some files might have changed or been permission denied, but if archive is empty/failed:
                if "empty" in err_msg.lower():
                    log_step("No files found", status="FAIL")
                    self.after(0, self._sync_done, "No files found matching those extensions.", False)
                    client.exec_command(f"rm -f {remote_file_list}")
                    return
                log_step("Tar archiving partially failed or warned", status="FAIL")

            # 3. Downloading
            self.after(0, self._update_imaging_ui, 0.7, "Downloading archive via SFTP…")
            log_step(f"Downloading archive: {os.path.basename(local_archive)}")
            logger.info("Downloading %s to %s", remote_archive, local_archive)

            sftp = client.open_sftp()
            
            # Use callback for progress bar
            def _progress_cb(transferred, total):
                if total > 0:
                    prog = 0.7 + (transferred / total) * 0.3
                    self.after(0, self._update_imaging_ui, prog, f"Downloading: {transferred}/{total} bayt")

            sftp.get(remote_archive, local_archive, callback=_progress_cb)
            sftp.close()

            # 4. Cleanup
            client.exec_command(f"sudo rm -f {remote_file_list} {remote_archive}")
            log_step("Cleanup completed on remote host")

            # 5. Report
            inv_name = self._img_entries["investigator"].get().strip()
            case_num = self._img_entries["case_number"].get().strip()
            notes = self._img_notes.get("1.0", "end").strip()
            host = self._conn_entries["host"].get().strip()
            
            log_step("Adli bilişim imaj raporu oluşturuluyor")
            self._generate_report(
                [], outdir, inv_name, case_num, notes, ts,
                host=host, remote_info=remote_info,
                selective_sync=True,
                acquisition_log=acq_log
            )

            summary = f"Selective sync complete — saved to {os.path.basename(local_archive)}"
            logger.info("Selective sync finished successfully: %s", local_archive)
            self.after(100, self._sync_done, summary, True)

        except Exception as exc:
            logger.error("Selective sync failed: %s", exc)
            log_step(f"Critical failure: {exc}", status="FAIL")
            self.after(0, self._sync_done, f"Sync failed: {exc}", False)

    def _sync_done(self, summary: str, all_ok: bool) -> None:
        """Reset UI after sync completes."""
        self._set_imaging_ui_state("normal")
        self._btn_selective_sync.configure(text="☁️  Start Selective Sync")
        self._img_progress.set(1.0 if all_ok else 0.0)
        color = COLOR_SUCCESS if all_ok else COLOR_ERROR
        self._img_status.configure(text=summary, text_color=color)
        self.status_label.configure(text="● Boşta", text_color=COLOR_SUCCESS)

    def _populate_disk_dropdown(self, disks: list[str], error: str) -> None:
        """Update the disk dropdown on the main thread."""
        self._btn_fetch_disks.configure(state="normal")
        if disks:
            self._img_disk_dropdown.configure(values=disks)
            self._img_disk_dropdown.set(disks[0])
            self._img_fetch_status.configure(
                text=f"✓  {len(disks)} device(s) found",
                text_color=COLOR_SUCCESS,
            )
        else:
            self._img_disk_dropdown.configure(values=["— disk bulunamadı —"])
            self._img_disk_dropdown.set("— disk bulunamadı —")
            self._img_fetch_status.configure(
                text=error or "No disks found",
                text_color=COLOR_ERROR,
            )

    def _on_start_imaging(self) -> None:
        """Dispatch acquisition to the correct mode-specific handler."""
        mode = self._imaging_mode_var.get()
        if mode == "disk":
            self._run_disk_imaging()
        else:
            self._run_ram_acquisition()

    def _run_disk_imaging(self) -> None:
        """Validate disk inputs and start disk imaging thread."""
        disk_selection = self._img_disk_dropdown.get()
        bs       = self._img_entries["block_size"].get().strip() or "4M"
        fname    = self._img_entries["filename"].get().strip()
        outdir   = self._img_entries["output_dir"].get().strip()
        inv_name = self._img_entries["investigator"].get().strip()
        case_num = self._img_entries["case_number"].get().strip()
        notes    = self._img_notes.get("1.0", "end").strip()
        
        # Validation
        with self._ssh_lock:
            if self.ssh_client is None:
                self._img_status.configure(text="⚠  SSH bağlantısı yok", text_color=COLOR_WARNING)
                return

        if not disk_selection or disk_selection.startswith("—"):
            self._img_status.configure(text="⚠  Bir hedef disk seçin", text_color=COLOR_WARNING)
            return

        if not outdir:
            self._img_status.configure(text="⚠  Çıktı klasörü seçin", text_color=COLOR_WARNING)
            return

        os.makedirs(outdir, exist_ok=True)
        ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        img_format = self._img_format_var.get()
        use_compression = "Compressed" in img_format or "Sıkıştırılmış" in img_format
        disk_ext = ".dd.gz" if use_compression else ".dd"
        
        dev = disk_selection.split()[0]
        safe = dev.replace("/", "_").strip("_")
        local_name = fname if fname else f"full_physical_image_{ts}{disk_ext}"
        if not (local_name.lower().endswith(".dd") or local_name.lower().endswith(".dd.gz")):
             local_name += disk_ext

        target = {
            "type": "disk", "label": dev, "device": dev, "bs": bs,
            "compressed": use_compression,
            "remote_out": f"/tmp/forensicdd_{ts}_{safe}{disk_ext}",
            "local_name": local_name,
        }

        logger.info("Disk imajı alma işlemi başladı: %s", local_name)
        self._set_imaging_ui_state("disabled")
        self._img_progress.set(0)
        self._img_status.configure(text="Disk İmajı Başlatılıyor…", text_color=COLOR_WARNING)
        self.status_label.configure(text="● Disk İmajı Alınıyor", text_color=COLOR_WARNING)

        self._acq_cancel = threading.Event()
        threading.Thread(
            target=self._disk_imaging_thread,
            args=(target, outdir, inv_name, case_num, notes, ts),
            daemon=True
        ).start()

    def _run_ram_acquisition(self) -> None:
        """Validate RAM inputs and start RAM acquisition thread."""
        fname    = self._img_entries["filename"].get().strip()
        outdir   = self._img_entries["output_dir"].get().strip()
        inv_name = self._img_entries["investigator"].get().strip()
        case_num = self._img_entries["case_number"].get().strip()
        notes    = self._img_notes.get("1.0", "end").strip()
        
        # Validation
        with self._ssh_lock:
            if self.ssh_client is None:
                self._img_status.configure(text="⚠  SSH bağlantısı yok", text_color=COLOR_WARNING)
                return

        if not outdir:
            self._img_status.configure(text="⚠  Çıktı klasörü seçin", text_color=COLOR_WARNING)
            return

        os.makedirs(outdir, exist_ok=True)
        ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        
        local_name = fname if fname else f"ram_{ts}.mem"
        if not local_name.lower().endswith(".mem"):
            local_name += ".mem"

        target = {
            "type": "ram", "label": "RAM Image",
            "remote_out": f"/tmp/forensicdd_{ts}_ram.mem",
            "local_name": local_name,
        }

        logger.info("RAM imajı alma işlemi başladı: %s", local_name)
        self._set_imaging_ui_state("disabled")
        self._img_progress.set(0)
        self._img_status.configure(text="RAM İmajı Başlatılıyor…", text_color=COLOR_WARNING)
        self.status_label.configure(text="● RAM İmajı Alınıyor", text_color=COLOR_WARNING)

        self._acq_cancel = threading.Event()
        threading.Thread(
            target=self._ram_acquisition_thread,
            args=(target, outdir, inv_name, case_num, notes, ts),
            daemon=True
        ).start()

    def _on_abort_imaging(self) -> None:
        """Handle user clicking the Abort button."""
        if hasattr(self, "_acq_cancel"):
            logger.warning("Kullanıcı imaj almayı iptal etti")
            self._acq_cancel.set()
            self._btn_abort_acq.configure(state="disabled", text="⏳  İptal Ediliyor…")
            self._img_status.configure(text="İşlem iptal ediliyor…", text_color=COLOR_ERROR)
            
            # Redundant UI Reset: Unlock the UI after 500ms even if the thread hangs
            # This ensures the user can try again or check the logs.
            self.after(500, self._force_abort_ui_reset)

    def _force_abort_ui_reset(self) -> None:
        """Redundant UI unlock to ensure the app never stays stuck in 'Aborting...' state."""
        # Only reset if we are actually in an aborting state
        if self._btn_abort_acq.cget("text") == "⏳  Aborting…":
            logger.info("Triggering REDUNDANT UI reset (Nuclear Reset).")
            self._set_imaging_ui_state("normal")
            self._img_status.configure(text="⚠  İşlem İptal Edildi (Sistem Sıfırlandı)", text_color=COLOR_ERROR)
            self.status_label.configure(text="● Boşta", text_color=COLOR_SUCCESS)
            self._update_transfer_metrics(0.0, "")

    def _disk_imaging_thread(
        self, target: dict, outdir: str, investigator: str,
        case_number: str, notes: str, timestamp: str
    ) -> None:
        """Standalone thread for Disk Imaging."""
        result = {
            "label": target["label"],
            "remote_path": target["remote_out"],
            "local_path": os.path.join(outdir, target["local_name"]),
            "remote_hash": "N/A (streamed)",
            "local_hash": None,
            "match": False,
            "error": None,
            "bayt_received": 0,
            "started": datetime.datetime.now().isoformat(),
        }
        
        acq_log = []
        def log_step(task, status="OK"):
            acq_log.append({"time": datetime.datetime.now().strftime("%H:%M:%S"), "task": task, "status": status})

        report_path = None
        all_ok = False
        summary = "Disk imaj işlemi tamamlandı"
        remote_info = {}   # Thread-safe default; overwritten on success
        host = ""

        try:
            with self._ssh_lock:
                self._active_ssh = self.ssh_client
            if self._active_ssh is None:
                raise RuntimeHata("SSH connection lost")

            host = self._conn_entries["host"].get().strip()
            remote_info = self._get_remote_system_info(self._active_ssh)
            log_step(f"Bağlanıldı: {remote_info.get('hostname')}")

            # Uzun süren imaj alma işleminden önce kaynak cihazın (remote) hash'ini al
            self._update_imaging_ui(0.0, f"Hedef {target['label']} için uzak hash (SHA-256) hesaplanıyor…")
            log_step(f"Uzak hedef için Hash (SHA-256) hesaplanıyor: {target['label']}")
            try:
                cmd = f"sudo sha256sum {target['device']} | awk '{{print $1}}'"
                _, stdout, stderr = self._active_ssh.exec_command(cmd)
                stdout_data = stdout.read().decode().strip()
                if stdout_data and len(stdout_data.split()[0]) == 64:
                    result["remote_hash"] = stdout_data.split()[0]
                    log_step(f"Remote hash: {result['remote_hash']}")
                else:
                    err_msg = stderr.read().decode().strip()
                    log_step(f"Remote hash calculation failed: {err_msg}", status="WARN")
            except Exception as e:
                log_step(f"Uzak sunucuda hash hatası: {e}", status="WARN")

            self._update_imaging_ui(0.0, f"Streaming {target['label']}…")
            log_step(f"Birebir imaj kopyalaması başladı: {target['label']} (Compressed: {target.get('compressed')})")
            
            self._stream_disk_image(
                self._active_ssh, target["device"], target["bs"],
                str(result["local_path"]), 1, 1,
                compressed=target.get("compressed", True),
            )
            
            log_step(f"Alınan yerel imajın hash bütünlüğü doğrulanıyor (SHA-256)")
            def _hash_prog(p, t):
                self._update_imaging_ui(0.9 + 0.08 * p, t)
            
            result["local_hash"] = self._local_sha256(str(result["local_path"]), callback=_hash_prog)
            
            # Hash Karşılaştırması
            if result["remote_hash"] and result["remote_hash"] != "N/A (streamed)":
                result["match"] = (result["remote_hash"] == result["local_hash"])
            else:
                result["match"] = result["local_hash"] is not None
                
            log_step("Bütünlük doğrulama (Hash) işlemi tamamlandı", status="OK" if result["match"] else "FAIL")
            all_ok = result["match"]

        except Exception as exc:
            if "UserAbort" in str(exc) or self._acq_cancel.is_set():
                logger.info("Disk imaging aborted by user.")
                result["error"] = "Aborted by investigator"
                summary = "Disk imaging aborted"
                log_step("Acquisition aborted by user", status="ABORTED")
            else:
                logger.error("Disk imaging failed: %s", exc)
                result["error"] = str(exc)
                summary = f"Disk imaging failed: {exc}"
                log_step(f"Critical error: {exc}", status="FAIL")

            # --- Partial-data capture for incomplete evidence ---
            try:
                local_file = str(result["local_path"])
                if os.path.isfile(local_file):
                    result["bayt_received"] = os.path.getsize(local_file)
                    if result["bayt_received"] > 0:
                        h = hashlib.sha256()
                        with open(local_file, "rb") as pf:
                            while True:
                                chunk = pf.read(8 * 1024 * 1024)
                                if not chunk:
                                    break
                                h.update(chunk)
                        result["local_hash"] = h.hexdigest()
                        log_step(f"Partial hash computed ({result['bayt_received']} bayt)", status="OK")
            except Exception as hash_exc:
                logger.warning("Could not compute partial hash: %s", hash_exc)

        finally:
            self._active_ssh = None
            import gc
            gc.collect()
            
            result["ended"] = datetime.datetime.now().isoformat()
            
            try:
                log_step("Adli bilişim imaj raporu oluşturuluyor")
                report_path = self._generate_report(
                    [result], outdir, investigator, case_number, notes, timestamp,
                    host=host, remote_info=remote_info, acquisition_log=acq_log,
                    image_format=self._img_format_var.get()
                )
            except Exception as e:
                logger.error("Failed to generate report: %s", e)
                
            self.after(0, self._acquisition_done, summary, all_ok, report_path)

    def _ram_acquisition_thread(
        self, target: dict, outdir: str, investigator: str,
        case_number: str, notes: str, timestamp: str
    ) -> None:
        """Standalone thread for RAM Acquisition with strict handle cleanup."""
        result = {
            "label": target["label"],
            "remote_path": target["remote_out"],
            "local_path": os.path.join(outdir, target["local_name"]),
            "remote_hash": None,
            "local_hash": None,
            "match": False,
            "error": None,
            "bayt_received": 0,
            "started": datetime.datetime.now().isoformat(),
        }
        
        acq_log = []
        def log_step(task, status="OK"):
            acq_log.append({"time": datetime.datetime.now().strftime("%H:%M:%S"), "task": task, "status": status})

        report_path = None
        all_ok = False
        summary = "RAM imaj işlemi tamamlandı"
        remote_info = {}   # Thread-safe default; overwritten on success
        host = ""

        try:
            with self._ssh_lock:
                self._active_ssh = self.ssh_client
            if self._active_ssh is None:
                raise RuntimeHata("SSH connection lost")

            host = self._conn_entries["host"].get().strip()
            remote_info = self._get_remote_system_info(self._active_ssh)
            log_step(f"Bağlanıldı: {remote_info.get('hostname')}")

            self._update_imaging_ui(0.1, "Uzak sistemde RAM yakalanıyor…")
            log_step("AVML ile RAM yakalama başlatıldı")
            remote_hash = self._capture_ram_avml(
                self._active_ssh, str(result["local_path"]), 1, 1,
            )
            result["remote_hash"] = remote_hash

            def _hash_prog(p, t):
                self._update_imaging_ui(0.85 + 0.13 * p, t)
            
            log_step("Alınan yerel imajın hash bütünlüğü doğrulanıyor (SHA-256)")
            result["local_hash"] = self._local_sha256(str(result["local_path"]), callback=_hash_prog)
            result["match"] = (
                result["remote_hash"] is not None
                and result["remote_hash"] == result["local_hash"]
            )
            log_step("Bütünlük doğrulama (Hash) işlemi tamamlandı", status="OK" if result["match"] else "FAIL")
            all_ok = True

        except Exception as exc:
            if "UserAbort" in str(exc) or self._acq_cancel.is_set():
                logger.info("RAM acquisition aborted by user.")
                result["error"] = "Aborted by investigator"
                summary = "RAM acquisition aborted"
                log_step("Acquisition aborted by user", status="ABORTED")
            else:
                logger.error("RAM acquisition failed: %s", exc)
                result["error"] = str(exc)
                summary = f"RAM acquisition failed: {exc}"
                log_step(f"Critical error: {exc}", status="FAIL")

            # --- Partial-data capture for incomplete evidence ---
            try:
                local_file = str(result["local_path"])
                if os.path.isfile(local_file):
                    result["bayt_received"] = os.path.getsize(local_file)
                    if result["bayt_received"] > 0:
                        h = hashlib.sha256()
                        with open(local_file, "rb") as pf:
                            while True:
                                chunk = pf.read(8 * 1024 * 1024)
                                if not chunk:
                                    break
                                h.update(chunk)
                        result["local_hash"] = h.hexdigest()
                        log_step(f"Partial hash computed ({result['bayt_received']} bayt)", status="OK")
            except Exception as hash_exc:
                logger.warning("Could not compute partial hash: %s", hash_exc)

        finally:
            # NUCLEAR CLEANUP for Windows file locks
            if self._active_sftp:
                try: self._active_sftp.close()
                except: pass
            self._active_sftp = None
            self._active_ssh = None
            import gc
            gc.collect()
            
            result["ended"] = datetime.datetime.now().isoformat()
            try:
                log_step("Adli bilişim imaj raporu oluşturuluyor")
                report_path = self._generate_report(
                    [result], outdir, investigator, case_number, notes, timestamp,
                    host=host, remote_info=remote_info, acquisition_log=acq_log,
                    image_format="RAM Dump (.lime)"
                )
            except Exception as e:
                logger.error("Failed to generate report: %s", e)
            self.after(0, self._acquisition_done, summary, all_ok, report_path)

    # --- Remote capture helpers ----------------------------------------

    def _capture_ram_avml(
        self, client: paramiko.SSHClient, local_path: str,
        target_idx: int, target_total: int,
    ) -> str | None:
        """Capture RAM via AVML: download tool, run, SFTP result, cleanup.

        Returns the remote hash of the RAM image, or None on failure.
        """
        # --- Pre-check ----------------------------------------------------
        if self._acq_cancel.is_set():
            return None

        AVML_URL = "https://github.com/microsoft/avml/releases/download/v0.14.0/avml"
        REMOTE_AVML = "/tmp/avml"
        REMOTE_RAM = "/tmp/ram.lime"

        def _run(cmd: str, label: str, timeout: int | None = 120) -> int:
            if self._acq_cancel.is_set():
                raise RuntimeHata("UserAbort")
            
            logger.info("AVML step [%s]: %s", label, cmd)
            _, stdout, stderr = client.exec_command(cmd, timeout=timeout)
            channel = stdout.channel
            
            # Use non-blocking loop to wait for exit status
            while not channel.exit_status_ready():
                if self._acq_cancel.is_set():
                    logger.warning("Abort detected during AVML [%s]. Closing channel.", label)
                    try:
                        channel.shutdown_read()
                        channel.shutdown_write()
                    except Exception:
                        pass
                    channel.close()
                    raise RuntimeHata("UserAbort")
                time.sleep(0.1)

            rc = channel.recv_exit_status()
            
            out = stdout.read().decode(errors="replace").strip()
            err = stderr.read().decode(errors="replace").strip()
            
            if out:
                logger.info("AVML [%s] stdout: %s", label, out)
                
            if rc != 0:
                # Capture and log exact stderr on failure
                logger.error("AVML [%s] EŞLEŞMEDİ (exit %d)\nstderr: %s", label, rc, err or "(empty)")
            else:
                logger.info("AVML [%s] OK", label)
                if err:
                    logger.debug("AVML [%s] stderr (non-fatal): %s", label, err)
            return rc
        
        pct_base = (target_idx - 1) / target_total

        try:
            # Step 1: Download AVML
            if self._acq_cancel.is_set(): raise RuntimeHata("UserAbort")
            self._update_imaging_ui(
                pct_base + 0.05 / target_total,
                f"[{target_idx}/{target_total}] Downloading AVML tool…",
            )
            rc = _run(
                f"wget -q {AVML_URL} -O {REMOTE_AVML}",
                "download", timeout=120,
            )
            if rc != 0:
                # Fallback: try curl
                if self._acq_cancel.is_set(): raise RuntimeHata("UserAbort")
                rc = _run(
                    f"curl -sL {AVML_URL} -o {REMOTE_AVML}",
                    "download-curl", timeout=120,
                )
                if self._acq_cancel.is_set(): raise RuntimeHata("UserAbort")
                if rc != 0:
                    raise RuntimeHata("Failed to download AVML (wget and curl both failed)")

            # Step 2: Make executable
            if self._acq_cancel.is_set(): raise RuntimeHata("UserAbort")
            _run(f"chmod +x {REMOTE_AVML}", "chmod")

            # Step 3: Capture memory (no timeout — can take a long time)
            if self._acq_cancel.is_set(): raise RuntimeHata("UserAbort")
            self._update_imaging_ui(
                pct_base + 0.15 / target_total,
                f"[{target_idx}/{target_total}] Capturing RAM with AVML (this may take several minutes)…",
            )
            rc = _run(f"sudo {REMOTE_AVML} {REMOTE_RAM}", "capture", timeout=None)
            if rc != 0:
                raise RuntimeHata(f"AVML memory capture failed (exit code {rc})")

            # Step 4: Change permissions
            _run(f"sudo chmod 644 {REMOTE_RAM}", "chmod-ram")

            # Step 5: Verify remote file
            if self._acq_cancel.is_set(): raise RuntimeHata("UserAbort")
            self._active_sftp = client.open_sftp()
            try:
                st = self._active_sftp.stat(REMOTE_RAM)
                if st.st_size == 0:
                    raise RuntimeHata("Remote RAM image is 0 bayt. Acquisition failed.")
                logger.info("Remote RAM image verified: %.2f MB", st.st_size / 1_048_576)
            finally:
                if self._active_sftp:
                    self._active_sftp.close()
                self._active_sftp = None

            # Step 6: Remote hash
            if self._acq_cancel.is_set(): raise RuntimeHata("UserAbort")
            self._update_imaging_ui(
                pct_base + 0.35 / target_total,
                f"[{target_idx}/{target_total}] Hashing RAM image on remote…",
            )
            remote_hash = self._remote_sha256(client, REMOTE_RAM)
            logger.info("Remote SHA-256 for RAM: %s", remote_hash)

            # Step 7: SFTP download
            if self._acq_cancel.is_set(): raise RuntimeHata("UserAbort")
            self._update_imaging_ui(
                pct_base + 0.45 / target_total,
                f"[{target_idx}/{target_total}] Downloading RAM image…",
            )
            # Extra guard immediately before entering download loop
            if self._acq_cancel.is_set(): raise RuntimeHata("UserAbort")
            self._sftp_download(client, REMOTE_RAM, local_path, target_idx, target_total)

            return remote_hash

        except Exception as exc:
            if "UserAbort" in str(exc) or self._acq_cancel.is_set():
                # Preservation Strategy: Do NOT delete the local file.
                logger.info("[INFO] Abort detected. Safely stopping and preserving partial data.")
                logger.info("Acquisition stopped by user. Partial file preserved at: %s", local_path)
            else:
                # On actual errors (not user abort), we might still want to cleanup? 
                # User specifically asked for "Partial Keep" on abort. 
                # I'll keep it for errors too to be safe, or just follow the instruction for Abort.
                # Instruction 3 says: In the 'except' block for 'UserAbort', do NOT call 'os.remove()'.
                logger.error("RAM capture error: %s", exc)
            raise exc

        finally:
            # Always cleanup remote, even on failure
            try:
                # Simple cleanup
                client.exec_command(f"sudo rm -f {REMOTE_AVML} {REMOTE_RAM}", timeout=15)
            except Exception:
                pass

    def _remote_capture_dir(self, client: paramiko.SSHClient, path: str, remote_out: str) -> None:
        """Compress a remote directory with tar + gzip."""
        cmd = f"tar czf {remote_out} -C / {path.lstrip('/')} 2>/dev/null"
        logger.info("Remote command: %s", cmd)
        _, stdout, stderr = client.exec_command(cmd, timeout=600)
        exit_status = stdout.channel.recv_exit_status()
        if exit_status != 0:
            err = stderr.read().decode(errors="replace").strip()
            logger.warning("tar exit code %d: %s", exit_status, err)

    def _stream_disk_image(
        self, client: paramiko.SSHClient,
        device: str, bs: str, local_path: str,
        target_idx: int, target_total: int,
        compressed: bool = True,
    ) -> None:
        """Stream a disk image via SSH directly to a local file with robust error handling."""
        total_bayt = 0
        try:
            size_cmd = f"sudo blockdev --getsize64 {device}"
            _, sz_out, _ = client.exec_command(size_cmd, timeout=10)
            size_str = sz_out.read().decode(errors="replace").strip()
            if size_str.isdigit():
                total_bayt = int(size_str)
        except Exception as exc:
            logger.warning("Could not get device size for %s: %s", device, exc)

        total_mb = total_bayt / 1_048_576 if total_bayt > 0 else 0.0

        if compressed:
            cmd = f"sudo dd if={device} bs={bs} status=progress | gzip -1 -c"
            logger.info("Streaming COMPRESSED disk image: %s → %s", cmd, local_path)
        else:
            cmd = f"sudo dd if={device} bs={bs} status=progress"
            logger.info("Streaming RAW disk image: %s → %s", cmd, local_path)

        transport = client.get_transport()
        if transport:
            transport.set_keepalive(30)
            
        _, stdout, _ = client.exec_command(cmd, timeout=None)
        channel = stdout.channel

        pct_base = (target_idx - 1) / target_total
        start_time = time.time()
        last_ui_update = 0.0
        total_received = 0
        chunk_size = 1_048_576  # 1 MB
        stderr_chunks: list[bayt] = []

        try:
            with open(local_path, "wb", buffering=0) as f:
                while True:
                    if self._acq_cancel.is_set():
                        logger.warning("Nuclear: Abort detected in streaming loop. Hard-closing resources.")
                        f.close()
                        try:
                            channel.shutdown_read()
                            channel.shutdown_write()
                        except Exception:
                            pass
                        channel.close()
                        break

                    try:
                        if channel.recv_ready():
                            chunk = channel.recv(chunk_size)
                            if not chunk:
                                break
                            f.write(chunk)
                            total_received += len(chunk)

                        if channel.recv_stderr_ready():
                            err_chunks = channel.recv_stderr(chunk_size)
                            if err_chunks:
                                stderr_chunks.append(err_chunks)

                        if channel.exit_status_ready() and not channel.recv_ready() and not channel.recv_stderr_ready():
                            break
                        
                        if not channel.recv_ready() and not channel.recv_stderr_ready():
                            time.sleep(0.01)

                    except (EOFHata, paramiko.SSHException) as e:
                        if self._acq_cancel.is_set():
                            logger.info("Connection closed during abort (expected): %s", e)
                            # Nuclear: close file and channel immediately
                            f.close()
                            try:
                                channel.shutdown_read()
                                channel.shutdown_write()
                            except Exception:
                                pass
                            channel.close()
                            break
                        raise 

                    now = time.time()
                    if now - last_ui_update >= 1.0:
                        last_ui_update = now
                        elapsed = now - start_time
                        received_mb = total_received / 1_048_576
                        speed_mbps = received_mb / elapsed if elapsed > 0 else 0.0
                        
                        if total_bayt > 0:
                            raw_pct = min(total_received / total_bayt, 0.99)
                            pct = pct_base + raw_pct * 0.9 / target_total
                            msg = f"{received_mb:.2f} MB / {total_mb:.2f} MB received"
                        else:
                            pct = pct_base + 0.9 / target_total
                            msg = f"{received_mb:.2f} MB received"

                        eta_str = ""
                        if speed_mbps > 0 and total_mb > 0:
                            rem = total_mb - received_mb
                            sec = rem / speed_mbps if rem > 0 else 0
                            eta_str = f"{sec/60:.0f}m {sec%60:.0f}s" if sec >= 60 else f"{sec:.0f}s"

                        self.after(0, self._update_imaging_ui, pct, msg, speed_mbps, eta_str)

            # Post-loop checks
            exit_status = channel.recv_exit_status()
            full_stderr = b"".join(stderr_chunks).decode(errors="replace").strip()
            
            if exit_status != 0 and total_received == 0:
                raise RuntimeHata(f"dd failed (exit {exit_status}): {full_stderr}")

            logger.info("Disk stream complete: %d bayt (exit %d)", total_received, exit_status)
            self.after(0, self._update_transfer_metrics, 0.0, "")

        except Exception as e:
            if not self._acq_cancel.is_set():
                logger.error("Disk stream error: %s", e, exc_info=True)
            raise
        finally:
            if not channel.closed:
                try:
                    channel.close()
                except Exception:
                    pass

    def _remote_sha256(self, client: paramiko.SSHClient, remote_path: str) -> str | None:
        """Compute SHA-256 of a file on the remote host."""
        cmd = f"sha256sum {remote_path}"
        _, stdout, stderr = client.exec_command(cmd, timeout=600)
        out = stdout.read().decode(errors="replace").strip()
        if out:
            return out.split()[0]
        err = stderr.read().decode(errors="replace").strip()
        logger.error("Remote sha256sum failed: %s", err)
        return None

    def _get_remote_system_info(self, client: paramiko.SSHClient) -> dict:
        """Capture basic system metadata from the remote Linux host."""
        info = {"hostname": "Bilinmiyor", "os": "Bilinmiyor", "timezone": "Bilinmiyor"}
        try:
            # Sistem Adı
            _, stdout, _ = client.exec_command("hostname", timeout=5)
            info["hostname"] = stdout.read().decode().strip() or "Bilinmiyor"
            
            # OS Version (uname -a)
            _, stdout, _ = client.exec_command("uname -a", timeout=5)
            info["os"] = stdout.read().decode().strip() or "Bilinmiyor"
            
            # Zamanzone
            _, stdout, _ = client.exec_command("date +'%Z %z'", timeout=5)
            info["timezone"] = stdout.read().decode().strip() or "Bilinmiyor"
            
        except Exception as e:
            logger.warning("Failed to fetch remote system info: %s", e)
            
        return info

    def _sftp_download(
        self, client: paramiko.SSHClient,
        remote_path: str, local_path: str,
        target_idx: int, target_total: int,
    ) -> None:
        """Download via SFTP with progress, speed, and ETA reporting."""
        self._active_sftp = client.open_sftp()
        try:
            remote_stat = self._active_sftp.stat(remote_path)
            total_bayt = remote_stat.st_size or 1
            start_time = time.time()
            last_ui_update = 0.0
            total_received = 0
            chunk_size = 1_048_576 # 1MB

            logger.info("SFTP download started (chunked): %s -> %s", remote_path, local_path)
            
            # Guard BEFORE opening file
            if self._acq_cancel.is_set(): raise RuntimeHata("UserAbort")

            with self._active_sftp.open(remote_path, 'rb') as remote_file:
                with open(local_path, 'wb') as local_file:
                    while total_received < total_bayt:
                        # Guard BETWEEN chunks
                        if self._acq_cancel.is_set():
                            logger.info("[INFO] Abort detected. Safely stopping and preserving partial data.")
                            # Explicit flush and close
                            local_file.flush()
                            local_file.close()
                            raise RuntimeHata("UserAbort")

                        data = remote_file.read(chunk_size)
                        if not data:
                            break
                        local_file.write(data)
                        total_received += len(data)

                        # UI Updates
                        now = time.time()
                        if now - last_ui_update >= 1.0:
                            last_ui_update = now
                            elapsed = now - start_time
                            pct = total_received / total_bayt
                            overall = ((target_idx - 1) + 0.5 + 0.35 * pct) / target_total
                            
                            speed_bps = total_received / elapsed if elapsed > 0 else 0
                            speed_mbps = speed_bps / 1_048_576
                            
                            remaining = total_bayt - total_received
                            eta_str = "—"
                            if speed_bps > 0:
                                sec = remaining / speed_bps
                                eta_str = f"{sec/60:.0f}m {sec%60:.0f}s" if sec >= 60 else f"{sec:.0f}s"

                            msg = f"{total_received/1_048_576:.2f} MB / {total_bayt/1_048_576:.2f} MB received"
                            self.after(0, self._update_imaging_ui, overall, msg, speed_mbps, eta_str)

            logger.info("SFTP download complete: %s", local_path)
            self.after(0, self._update_transfer_metrics, 0.0, "")

        except Exception as e:
            if "UserAbort" in str(e):
                logger.info("SFTP download explicitly halted by user.")
            else:
                logger.error(
                    "SFTP download interrupted: %s → %s",
                    remote_path, local_path, exc_info=True,
                )
            raise
        finally:
            try:
                if self._active_sftp:
                    self._active_sftp.close()
            except Exception:
                pass
            self._active_sftp = None
            # Hard handle release for Windows
            import gc
            gc.collect()

    def _local_sha256(self, path: str, callback: typing.Callable[[float, str], None] | None = None) -> str:
        """Compute SHA-256 of a local file using chunked reads with optional progress."""
        h = hashlib.sha256()
        file_size = os.path.getsize(path)
        processed = 0
        last_update = 0.0
        
        # Eğer dosya sıkıştırılmış (.dd.gz) formatındaysa gzip decompress okuması yap, böylece asıl raw verinin hash'ini bul
        import gzip
        opener = gzip.open if path.lower().endswith('.gz') else open
        
        with opener(path, "rb") as f:
            while True:
                # Check for cancellation in imaging context if possible
                if hasattr(self, "_acq_cancel") and self._acq_cancel.is_set():
                    raise RuntimeHata("Hash computation cancelled by user")
                    
                try:
                    chunk = f.read(8 * 1024 * 1024)  # 8 MB chunks
                except EOFHata:
                    break
                    
                if not chunk:
                    break
                h.update(chunk)
                processed += len(chunk)
                
                if callback is not None:
                    now = time.time()
                    if now - last_update >= 0.5:
                        last_update = now
                        pct = min(processed / file_size, 1.0) if file_size else 1.0
                        mb = processed / 1_048_576
                        total_mb = file_size / 1_048_576
                        callback(pct, f"{mb:.2f} MB / {total_mb:.2f} MB hashed")
                        
        return h.hexdigest()

    def _generate_report(
        self,
        results: list[dict],
        outdir: str,
        investigator: str,
        case_number: str,
        notes: str,
        timestamp: str,
        block_size: str = "4M",
        host: str = "",
        remote_info: dict = None,
        image_format: str = "Compressed Image (.dd.gz)",
        triage_results: list[dict] = None,
        selective_sync: bool = False,
        acquisition_log: list[dict] = None,
    ) -> str:
        """Generate a professional, print-optimized forensic acquisition report."""
        case_label = case_number or "NoCase"
        report_name = f"Forensic_Report_{case_label}_{timestamp}.html"
        report_path = os.path.join(outdir, report_name)
        import platform # Ensure platform is available
        now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        esc = html_escape

        # Determine overall status for the badge
        overall_status = "SUCCESS"
        status_class = "status-success"
        
        if results:
            for r in results:
                if r.get("error"):
                    if "aborted" in r["error"].lower():
                        overall_status = "ABORTED"
                        status_class = "status-aborted"
                        break
                    else:
                        overall_status = "EŞLEŞMEDİ"
                        status_class = "status-failed"
                        break
        elif triage_results:
            success_count = sum(1 for tr in triage_results if tr.get("success"))
            if success_count == 0:
                overall_status = "EŞLEŞMEDİ"
                status_class = "status-failed"
            elif success_count < len(triage_results):
                overall_status = "PARTIAL"
                status_class = "status-aborted"

        # --- Partial Data Section (for aborted/failed acquisitions) ---
        partial_data_html = ""
        if overall_status in ("ABORTED", "EŞLEŞMEDİ") and results:
            for r in results:
                if r.get("error"):
                    bayt_recv = r.get("bayt_received", 0)
                    if bayt_recv > 1_048_576:
                        bayt_display = f"{bayt_recv / 1_048_576:.2f} MB"
                    elif bayt_recv > 1024:
                        bayt_display = f"{bayt_recv / 1024:.2f} KB"
                    else:
                        bayt_display = f"{bayt_recv} bayt"
                    partial_hash = esc(r.get("local_hash") or "N/A")
                    partial_data_html += f"""
            <div class="section" style="background: #fef9e7; border-left: 4px solid var(--aborted);">
                <h2>⚠️ Partial Acquisition Data</h2>
                <p style="font-size:13px; color:#856404; margin-bottom:15px;">
                    The acquisition did not complete successfully. The following data documents
                    the partial state of the evidence at the time the process stopped.
                </p>
                <dl class="detail-grid">
                    <dt>Reason</dt><dd>{esc(r.get('error', 'N/A'))}</dd>
                    <dt>Bytes Received</dt><dd><strong>{bayt_display}</strong></dd>
                    <dt>Final Hash (Incomplete)</dt><dd class="hash">{partial_hash}</dd>
                    <dt>Evidence File</dt><dd><code>{esc(os.path.basename(str(r.get('local_path', 'N/A'))))}</code></dd>
                    <dt>Started</dt><dd>{esc(r.get('started', 'N/A'))}</dd>
                    <dt>Stopped</dt><dd>{esc(r.get('ended', 'N/A'))}</dd>
                </dl>
            </div>"""

        # --- System Info Section ---
        ri = remote_info or {}
        hostname = ri.get("hostname", "Bilinmiyor")
        os_version = ri.get("os", "Bilinmiyor")
        timezone = ri.get("timezone", "Bilinmiyor")

        # --- İmaj Alma Log Geçmişi Table ---
        log_rows = ""
        if acquisition_log:
            for entry in acquisition_log:
                s_icon = "✅" if entry.get("status") == "OK" else "❌" if entry.get("status") == "FAIL" else "⚠"
                log_rows += f"""
                <tr>
                    <td style="width:160px;">{esc(entry.get('time', ''))}</td>
                    <td>{esc(entry.get('task', ''))}</td>
                    <td style="width:100px; text-align:center;">{s_icon} {esc(entry.get('status', ''))}</td>
                </tr>"""

        # --- Integrity Rows (Images) ---
        integrity_rows = ""
        for r in results:
            if r.get("error"):
                status_html = '<span class="badge badge-failed">ERROR</span>'
                if "aborted" in r["error"].lower():
                    status_html = '<span class="badge badge-aborted">ABORTED</span>'
            elif r.get("match"):
                status_html = '<span class="badge badge-success">VERIFIED</span>'
            elif r.get("local_hash") and not r.get("match"):
                status_html = '<span class="badge badge-failed">MISEŞLEŞTİ</span>'
            else:
                status_html = '<span class="badge badge-aborted">INCOMPLETE</span>'

            integrity_rows += f"""
            <tr>
                <td><strong>{esc(r.get('label', 'N/A'))}</strong></td>
                <td>{esc(os.path.basename(str(r.get('local_path', 'N/A'))))}</td>
                <td class="hash">{esc(r.get('remote_hash') or 'N/A')}</td>
                <td class="hash">{esc(r.get('local_hash') or 'N/A')}</td>
                <td style="text-align:center">{status_html}</td>
            </tr>"""

        # --- File Lists (Triage or Selective) ---
        file_list_html = ""
        if triage_results:
            t_rows = ""
            for tr in triage_results:
                s_color = "#27ae60" if tr.get("success") else "#e74c3c"
                t_rows += f"""
                <tr>
                    <td><code>{esc(tr.get('command', ''))}</code></td>
                    <td>{esc(tr.get('filename', ''))}</td>
                    <td style="color:{s_color}; font-weight:bold;">{esc(tr.get('status', 'Bilinmiyor'))}</td>
                </tr>"""
            file_list_html = f"""
            <div class="section">
                <h2>📊 Forensic Triage Summary</h2>
                <table>
                    <thead>
                        <tr><th>Source Command</th><th>Result File</th><th>Durum (Status)</th></tr>
                    </thead>
                    <tbody>{t_rows}</tbody>
                </table>
            </div>"""
        elif selective_sync:
            file_list_html = f"""
            <div class="section">
                <h2>☁️ Selective Acquisition Details</h2>
                <p>Files were filtered by extensions and packaged into a single archive.</p>
                <dl class="detail-grid">
                    <dt>Target Filter</dt><dd><code>{esc(self._target_ext_var.get())}</code></dd>
                    <dt>Remote Path</dt><dd><code>/tmp/file_list.txt</code></dd>
                </dl>
            </div>"""

        # --- Full HTML ----------------------------------------------------
        html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Forensic Report - {esc(case_label)}</title>
<style>
  @media print {{
    body {{ background: white !important; color: black !important; padding: 0 !important; }}
    .container {{ width: 100% !important; max-width: none !important; margin: 0 !important; border: none !important; shadow: none !important; }}
    .section {{ border: 1px solid #ccc !important; box-shadow: none !important; break-inside: avoid; }}
    .footer {{ position: fixed; bottom: 0; width: 100%; }}
  }}
  :root {{
    --primary: #1a2a6c;
    --secondary: #2c3e50;
    --success: #27ae60;
    --failed: #c0392b;
    --aborted: #f39c12;
    --bg-light: #f4f7f6;
  }}
  body {{
    font-family: 'Inter', -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    background: var(--bg-light); color: #333; line-height: 1.5; padding: 40px 20px;
  }}
  .container {{
    max-width: 1000px; margin: 0 auto; background: white; 
    border-radius: 4px; box-shadow: 0 4px 15px rgba(0,0,0,0.1); overflow: hidden;
  }}
  header {{
    background: var(--primary); color: white; padding: 30px 40px;
    display: flex; justify-content: space-between; align-items: center;
  }}
  .header-left h1 {{ font-size: 26px; margin: 0; text-transform: uppercase; letter-spacing: 1px; }}
  .header-left p {{ margin: 5px 0 0; opacity: 0.8; font-size: 14px; }}
  .status_badge {{
    padding: 8px 16px; border-radius: 4px; font-weight: 800; font-size: 16px;
    letter-spacing: 1px; border: 2px solid rgba(255,255,255,0.3);
  }}
  .status-success {{ background: var(--success); }}
  .status-failed {{ background: var(--failed); }}
  .status-aborted {{ background: var(--aborted); }}
  
  .section {{ padding: 25px 40px; border-bottom: 1px solid #eee; }}
  .section:last-of-type {{ border-bottom: none; }}
  .section h2 {{
    font-size: 14px; color: var(--primary); text-transform: uppercase;
    letter-spacing: 1.5px; margin-bottom: 20px; border-left: 4px solid var(--primary);
    padding-left: 12px;
  }}
  
  .detail-grid {{
    display: grid; grid-template-columns: 200px 1fr; gap: 10px 20px; font-size: 14px;
  }}
  .detail-grid dt {{ font-weight: 600; color: #555; }}
  .detail-grid dd {{ margin: 0; word-break: break-all; }}
  
  table {{ width: 100%; border-collapse: collapse; margin-top: 10px; }}
  th {{ background: #f8f9fa; text-align: left; padding: 12px; border-bottom: 2px solid #dee2e6; color: #666; font-size: 12px; text-transform: uppercase; }}
  td {{ padding: 12px; border-bottom: 1px solid #eee; font-size: 14px; vertical-align: top; }}
  
  .hash {{ font-family: "SFMono-Regular", Consolas, "Liberation Mono", Menlo, monospace; font-size: 12px; color: #444; }}
  .badge {{
    display: inline-block; padding: 3px 8px; border-radius: 3px; font-size: 11px; font-weight: bold; color: white;
  }}
  .badge-success {{ background: var(--success); }}
  .badge-failed {{ background: var(--failed); }}
  .badge-aborted {{ background: var(--aborted); }}
  
  .footer {{
    background: #f8f9fa; color: #777; font-size: 11px; padding: 15px 40px;
    display: flex; justify-content: space-between; border-top: 1px solid #eee;
  }}
  code {{ background: #f0f0f0; padding: 2px 5px; border-radius: 3px; font-size: 13px; }}
</style>
</head>
<body>
<div class="container">
    <header>
        <div class="header-left">
            <h1>ForensicDD Acquisition Report</h1>
            <p>Official Evidence Collection Document &mdash; v0.1.0</p>
        </div>
        <div class="status_badge {status_class}">
            {overall_status}
        </div>
    </header>

    <div class="section">
        <h2>📋 Case Metadata</h2>
        <dl class="detail-grid">
            <dt>İncelemeyi Yapan</dt><dd>{esc(investigator or 'N/A')}</dd>
            <dt>Vaka Numarası</dt><dd>{esc(case_number or 'N/A')}</dd>
            <dt>Report Zamanstamp</dt><dd>{esc(now_str)}</dd>
            <dt>Analysis Machine</dt><dd>{esc(platform.node())} ({esc(platform.system())})</dd>
            <dt>Notes</dt><dd>{esc(notes or 'N/A')}</dd>
        </dl>
    </div>

    <div class="section">
        <h2>🖥️ Source System Information</h2>
        <dl class="detail-grid">
            <dt>Target IP Address</dt><dd>{esc(host or 'N/A')}</dd>
            <dt>Remote Sistem Adı</dt><dd>{esc(hostname)}</dd>
            <dt>Remote OS Version</dt><dd>{esc(os_version)}</dd>
            <dt>Remote Zamanzone</dt><dd>{esc(timezone)}</dd>
        </dl>
    </div>

    <div class="section">
        <h2>📜 İmaj Alma Log Geçmişi</h2>
        <table>
            <thead>
                <tr><th>Zamanstamp</th><th>Description</th><th>Durum (Status)</th></tr>
            </thead>
            <tbody>
                {log_rows or '<tr><td colspan="3" style="text-align:center;">No step-by-step logs recorded</td></tr>'}
            </tbody>
        </table>
    </div>

    <div class="section">
        <h2>🔐 Data Integrity Verification (SHA-256)</h2>
        <p style="font-size:12px; color:#666; margin-bottom:15px;">
            The following table lists all imaged targets and their cryptographic checksums. 
            A "VERIFIED" status indicates that the local evidence matches the remote source.
        </p>
        <table>
            <thead>
                <tr><th>Target</th><th>Evidence Filename</th><th>Remote Hash</th><th>Local Hash</th><th style="text-align:center">Result</th></tr>
            </thead>
            <tbody>
                {integrity_rows or '<tr><td colspan="5" style="text-align:center;">No imaging targets processed</td></tr>'}
            </tbody>
        </table>
    </div>

    {partial_data_html}

    {file_list_html}

    <div class="footer">
        <div>GEN BY FORENSICDD V0.1.0 &mdash; {esc(now_str)}</div>
        <div>CONFIDENTIAL FORENSIC EVIDENCE &mdash; DO NOT DISTRIBUTE</div>
        <div>PAGE 1 OF 1</div>
    </div>
</div>
</body>
</html>"""

        with open(report_path, "w", encoding="utf-8") as f:
            f.write(html_content)

        logger.info("HTML report written: %s", report_path)
        return report_path

    # --- GUI callbacks for acquisition ---------------------------------

    def _update_imaging_ui(
        self, pct: float, message: str,
        speed_mbps: float = 0.0, eta_str: str = "",
    ) -> None:
        """Thread-safe progress update (can be called from any thread)."""
        def _apply():
            self._img_progress.set(min(pct, 1.0))
            self._img_status.configure(text=message)
            self._update_transfer_metrics(speed_mbps, eta_str)
        if threading.current_thread() is threading.main_thread():
            _apply()
        else:
            self.after(0, _apply)

    def _update_transfer_metrics(
        self, speed_mbps: float, eta_str: str,
    ) -> None:
        """Update the speed and ETA labels (must be called on the main thread)."""
        if speed_mbps > 0:
            self._img_speed_label.configure(
                text=f"⬇  {speed_mbps:.2f} MB/s",
            )
        else:
            self._img_speed_label.configure(text="")

        if eta_str:
            self._img_eta_label.configure(
                text=f"⏱  ETA: {eta_str}",
            )
        else:
            self._img_eta_label.configure(text="")

    def _acquisition_done(self, summary: str, all_ok: bool, report_path: str = None) -> None:
        """Reset UI after acquisition completes and show report popup."""
        self._set_imaging_ui_state("normal")
        self._img_progress.set(1.0)
        color = COLOR_SUCCESS if all_ok else COLOR_WARNING
        if self._acq_cancel.is_set():
            summary = "⚠  Acquisition Aborted by User"
            color = COLOR_ERROR
        
        self._img_status.configure(text=summary, text_color=color)
        self.status_label.configure(text="● Boşta", text_color=COLOR_SUCCESS)
        self._update_transfer_metrics(0.0, "")  # clear speed/ETA

        # Show completion popup with option to open the report
        report = report_path
        if report and os.path.isfile(report):
            user_choice = messagebox.askyesno(
                "İşlem Tamamlandı",
                "İşlem Tamamlandı. Rapor Oluşturuldu.\n\n"
                f"Report: {os.path.basename(report)}\n\n"
                "Oluşturulan raporu şimdi açmak ister misiniz?",
            )
            if user_choice:
                try:
                    webbrowser.open(f"file:///{os.path.abspath(report)}")
                    logger.info("Opened report in browser: %s", report)
                except Exception as exc:
                    logger.error("Could not open report: %s", exc)
        else:
            messagebox.showinfo(
                "İşlem Tamamlandı",
                summary,
            )

    # ══════════════════════════════════════════════════════════════════
    #  TAB 3 — Hash Verify
    # ══════════════════════════════════════════════════════════════════
    def _build_hash_tab(self) -> None:
        tab = self.tab_hash

        ctk.CTkLabel(
            tab, text="İmaj Bütünlük (Hash) Doğrulama", font=FONT_HEADING, text_color="#ffffff"
        ).pack(anchor="w", padx=20, pady=(20, 4))
        ctk.CTkLabel(
            tab,
            text="İmajın doğruluğunu algoritmik (kriptografik) hash ile doğrulayın.",
            font=FONT_BODY,
            text_color=COLOR_TEXT_DIM,
        ).pack(anchor="w", padx=20, pady=(0, 16))

        # --- Options card ------------------------------------------------
        card = ctk.CTkFrame(tab, fg_color=COLOR_BG_DARK, corner_radius=12,
                            border_width=1, border_color=COLOR_BORDER)
        card.pack(fill="x", padx=20, pady=(0, 12))

        # Image File with Browse
        row = ctk.CTkFrame(card, fg_color="transparent")
        row.pack(fill="x", padx=20, pady=10)
        ctk.CTkLabel(row, text="İmaj Dosyası", font=FONT_BODY,
                     text_color=COLOR_TEXT, width=160, anchor="w").pack(side="left")
        self._hv_file_entry = ctk.CTkEntry(
            row, placeholder_text=".dd / .raw / .gz imaj yolu",
            font=FONT_BODY, width=340, border_color=COLOR_BORDER,
        )
        self._hv_file_entry.pack(side="left", padx=(8, 0))
        ctk.CTkButton(
            row, text="Gözat…", width=70, font=FONT_BODY,
            fg_color=COLOR_BORDER, hover_color=COLOR_ACCENT,
            command=self._browse_hash_file,
        ).pack(side="left", padx=(8, 0))

        # Algorithm selector (SHA-256 or SHA-1)
        row = ctk.CTkFrame(card, fg_color="transparent")
        row.pack(fill="x", padx=20, pady=(0, 10))
        ctk.CTkLabel(row, text="Algoritma", font=FONT_BODY,
                     text_color=COLOR_TEXT, width=160, anchor="w").pack(side="left")
        self._hv_algo = ctk.CTkOptionMenu(
            row, values=["SHA-256", "SHA-1"],
            font=FONT_BODY, width=160,
            fg_color=COLOR_BORDER, button_color=COLOR_ACCENT,
        )
        self._hv_algo.pack(side="left", padx=(8, 0))

        # Expected Hash
        row = ctk.CTkFrame(card, fg_color="transparent")
        row.pack(fill="x", padx=20, pady=(0, 16))
        ctk.CTkLabel(row, text="Expected Hash", font=FONT_BODY,
                     text_color=COLOR_TEXT, width=160, anchor="w").pack(side="left")
        self._hv_expected = ctk.CTkEntry(
            row, placeholder_text="Paste known hash to compare",
            font=FONT_BODY, width=420, border_color=COLOR_BORDER,
        )
        self._hv_expected.pack(side="left", padx=(8, 0))

        # --- Progress bar ------------------------------------------------
        self._hv_progress = ctk.CTkProgressBar(
            tab, height=14, progress_color=COLOR_ACCENT, fg_color=COLOR_BORDER,
        )
        self._hv_progress.pack(fill="x", padx=20, pady=(0, 4))
        self._hv_progress.set(0)

        self._hv_progress_label = ctk.CTkLabel(
            tab, text="", font=(FONT_FAMILY, 11), text_color=COLOR_TEXT_DIM,
        )
        self._hv_progress_label.pack(anchor="w", padx=20, pady=(0, 8))

        # --- Result area -------------------------------------------------
        result_card = ctk.CTkFrame(tab, fg_color=COLOR_BG_DARK, corner_radius=12,
                                   border_width=1, border_color=COLOR_BORDER)
        result_card.pack(fill="x", padx=20, pady=(0, 12))

        ctk.CTkLabel(result_card, text="Result", font=FONT_SUBHEADING,
                     text_color=COLOR_TEXT).pack(anchor="w", padx=20, pady=(12, 4))

        # Computed hash display
        self._hv_computed_label = ctk.CTkLabel(
            result_card, text="", font=FONT_MONO,
            text_color=COLOR_TEXT, wraplength=700, justify="left",
        )
        self._hv_computed_label.pack(anchor="w", padx=20, pady=(0, 4))

        # Prominent match/mismatch banner
        self._hv_match_label = ctk.CTkLabel(
            result_card, text="",
            font=(FONT_FAMILY, 20, "bold"), text_color=COLOR_TEXT_DIM,
            height=50,
        )
        self._hv_match_label.pack(fill="x", padx=20, pady=(0, 12))

        # --- Action button -----------------------------------------------
        self._btn_verify = ctk.CTkButton(
            tab,
            text="🔍  Verify Hash",
            font=FONT_SUBHEADING,
            fg_color=COLOR_ACCENT,
            hover_color="#1a5276",
            height=42,
            width=200,
            command=self._on_compute_hash,
        )
        self._btn_verify.pack(anchor="w", padx=20, pady=(4, 8))

    # ------------------------------------------------------------------
    #  Hash Verify helpers
    # ------------------------------------------------------------------
    def _browse_hash_file(self) -> None:
        """File dialog for selecting an image to hash."""
        path = filedialog.askopenfilename(
            title="Select Image File",
            filetypes=[
                ("Disk images",    "*.dd *.raw *.img *.iso"),
                ("Compressed",     "*.gz *.tar.gz *.zip"),
                ("Memory dumps",   "*.mem *.lime *.vmem"),
                ("All files",      "*.*"),
            ],
        )
        if path:
            self._hv_file_entry.delete(0, "end")
            self._hv_file_entry.insert(0, path)
            logger.info("Hash verify file selected: %s", path)

    def _on_compute_hash(self) -> None:
        """Validate and kick off threaded hash computation."""
        filepath = self._hv_file_entry.get().strip()
        algo     = self._hv_algo.get()
        expected = self._hv_expected.get().strip().lower()

        if not filepath:
            logger.warning("Hash verify — no file selected")
            self._hv_match_label.configure(
                text="⚠  Select a file first", text_color=COLOR_WARNING,
            )
            return

        if not os.path.isfile(filepath):
            logger.warning("Hash verify — file not found: %s", filepath)
            self._hv_match_label.configure(
                text="⚠  File not found", text_color=COLOR_ERROR,
            )
            return

        self._btn_verify.configure(state="disabled", text="⏳  Computing…")
        self._hv_progress.set(0)
        self._hv_computed_label.configure(text="")
        self._hv_match_label.configure(text="Computing hash…", text_color=COLOR_WARNING)
        logger.info("Computing %s hash for: %s", algo, filepath)

        thread = threading.Thread(
            target=self._hash_verify_thread,
            args=(filepath, algo, expected),
            daemon=True,
        )
        thread.start()

    def _hash_verify_thread(self, filepath: str, algo: str, expected: str) -> None:
        """Compute hash in a worker thread using chunked reads."""
        CHUNK = 8 * 1024 * 1024  # 8 MB

        try:
            if algo == "SHA-256":
                h = hashlib.sha256()
            elif algo == "SHA-1":
                h = hashlib.sha1()
            else:
                h = hashlib.sha256()

            file_size = os.path.getsize(filepath)
            processed = 0
            last_update = 0.0

            with open(filepath, "rb") as f:
                while True:
                    chunk = f.read(CHUNK)
                    if not chunk:
                        break
                    h.update(chunk)
                    processed += len(chunk)

                    now = time.time()
                    if now - last_update >= 0.3:  # throttle UI to ~3 fps
                        last_update = now
                        pct = processed / file_size if file_size else 1
                        mb = processed / 1_048_576
                        total_mb = file_size / 1_048_576
                        self.after(0, self._hv_update_progress, pct,
                                   f"{mb:.2f} MB / {total_mb:.2f} MB processed")

            computed = h.hexdigest()
            logger.info("%s hash computed: %s", algo, computed)

            # Compare if expected hash was provided
            if expected:
                match = (computed == expected)
                logger.info(
                    "Hash comparison: %s  Expected=%s  Computed=%s",
                    "EŞLEŞTİ" if match else "MISEŞLEŞTİ", expected, computed,
                )
                self.after(0, self._hv_show_result, computed, expected, match, algo)
            else:
                logger.info("No expected hash provided — showing computed hash only")
                self.after(0, self._hv_show_result, computed, "", None, algo)

        except Exception as exc:
            logger.error("Hash computation failed: %s", exc)
            self.after(0, self._hv_show_error, str(exc))

    # --- Hash Verify GUI callbacks (main thread) -----------------------

    def _hv_update_progress(self, pct: float, text: str) -> None:
        self._hv_progress.set(min(pct, 1.0))
        self._hv_progress_label.configure(text=text)

    def _hv_show_result(
        self, computed: str, expected: str, match: bool | None, algo: str,
    ) -> None:
        self._btn_verify.configure(state="normal", text="🔍  Verify Hash")
        self._hv_progress.set(1.0)
        self._hv_progress_label.configure(text="Done")
        self._hv_computed_label.configure(text=f"{algo}: {computed}")

        if match is None:
            # No expected hash — just show the computed value
            self._hv_match_label.configure(
                text=f"Hash computed successfully",
                text_color=COLOR_SUCCESS,
            )
        elif match:
            self._hv_match_label.configure(
                text="✓  EŞLEŞTİ — Integrity Verified",
                text_color=COLOR_SUCCESS,
            )
        else:
            self._hv_match_label.configure(
                text="✗  MISEŞLEŞTİ — Integrity Compromised",
                text_color=COLOR_ERROR,
            )

    def _hv_show_error(self, message: str) -> None:
        self._btn_verify.configure(state="normal", text="🔍  Verify Hash")
        self._hv_progress.set(0)
        self._hv_progress_label.configure(text="")
        self._hv_match_label.configure(
            text=f"✗  Hata: {message}", text_color=COLOR_ERROR,
        )

    # ══════════════════════════════════════════════════════════════════
    #  TAB 4 — Log Viewer
    # ══════════════════════════════════════════════════════════════════
    def _build_log_viewer_tab(self) -> None:
        tab = self.tab_log

        # Header row with title and controls
        header = ctk.CTkFrame(tab, fg_color="transparent")
        header.pack(fill="x", padx=20, pady=(20, 8))

        ctk.CTkLabel(
            header, text="Application Log", font=FONT_HEADING, text_color="#ffffff"
        ).pack(side="left")

        ctk.CTkButton(
            header,
            text="🗑  Clear View",
            font=FONT_BODY,
            fg_color=COLOR_BORDER,
            hover_color=COLOR_ACCENT,
            width=120,
            height=32,
            command=self._clear_log_view,
        ).pack(side="right")

        ctk.CTkButton(
            header,
            text="💾  Save Logs",
            font=FONT_BODY,
            fg_color=COLOR_BORDER,
            hover_color=COLOR_ACCENT,
            width=120,
            height=32,
            command=self._save_logs,
        ).pack(side="right", padx=(0, 8))

        ctk.CTkLabel(
            tab,
            text=f"Auto-refreshing from {LOG_FILE.name} every {self.LOG_POLL_MS // 1000}s",
            font=(FONT_FAMILY, 11),
            text_color=COLOR_TEXT_DIM,
        ).pack(anchor="w", padx=20, pady=(0, 4))

        # Transient export status label
        self._log_export_status = ctk.CTkLabel(
            tab, text="", font=(FONT_FAMILY, 11), text_color=COLOR_SUCCESS,
        )
        self._log_export_status.pack(anchor="w", padx=20, pady=(0, 4))

        # Scrollable, read-only text box
        self._log_textbox = ctk.CTkTextbox(
            tab,
            font=FONT_MONO,
            fg_color=COLOR_BG_DARK,
            text_color="#a8d8a8",          # soft green — classic terminal look
            border_width=1,
            border_color=COLOR_BORDER,
            wrap="none",
            state="disabled",
        )
        self._log_textbox.pack(fill="both", expand=True, padx=20, pady=(0, 16))

    def _clear_log_view(self) -> None:
        """Clear the visible log (does NOT delete the log file)."""
        self._log_textbox.configure(state="normal")
        self._log_textbox.delete("1.0", "end")
        self._log_textbox.configure(state="disabled")
        self._log_last_pos = os.path.getsize(LOG_FILE) if LOG_FILE.exists() else 0
        logger.info("Log view cleared by user")

    def _save_logs(self) -> None:
        """Export the log file contents to a user-chosen file."""
        dest = filedialog.asksaveasfilename(
            title="Save Logs As",
            defaultextension=".log",
            filetypes=[
                ("Log files", "*.log"),
                ("Text files", "*.txt"),
                ("All files",  "*.*"),
            ],
        )
        if not dest:
            return  # user cancelled

        try:
            if LOG_FILE.exists():
                content = LOG_FILE.read_text(encoding="utf-8")
            else:
                content = self._log_textbox.get("1.0", "end").strip()

            with open(dest, "w", encoding="utf-8") as f:
                f.write(content)

            logger.info("Logs exported to: %s", dest)
            basename = os.path.basename(dest)
            self._log_export_status.configure(
                text=f"✓  Logs saved to {basename}",
                text_color=COLOR_SUCCESS,
            )
            # Auto-clear the status message after 5 seconds
            self.after(5000, lambda: self._log_export_status.configure(text=""))

        except PermissionHata:
            logger.error("Permission denied when saving logs to: %s", dest)
            messagebox.showerror(
                "Export Failed",
                f"Permission denied.\nCannot write to:\n{dest}",
            )
        except Exception as exc:
            logger.error("Failed to export logs: %s", exc)
            messagebox.showerror(
                "Export Failed",
                f"An error occurred while saving logs:\n{exc}",
            )

    # ------------------------------------------------------------------
    #  Log file polling
    # ------------------------------------------------------------------
    def _poll_log_file(self) -> None:
        """Read new bayt from the log file and append them to the viewer."""
        try:
            if LOG_FILE.exists():
                size = os.path.getsize(LOG_FILE)
                if size > self._log_last_pos:
                    with open(LOG_FILE, "r", encoding="utf-8") as fh:
                        fh.seek(self._log_last_pos)
                        new_text = fh.read()
                    self._log_last_pos = size

                    self._log_textbox.configure(state="normal")
                    self._log_textbox.insert("end", new_text)
                    self._log_textbox.see("end")         # auto-scroll
                    self._log_textbox.configure(state="disabled")
        except Exception as exc:
            # Swallow errors so the poll loop never dies
            logger.debug("Log poll error: %s", exc)

        # Schedule next poll
        self.after(self.LOG_POLL_MS, self._poll_log_file)


# ---------------------------------------------------------------------------
#  Entry Point
# ---------------------------------------------------------------------------

def main() -> None:
    app = ForensicApp()
    app.mainloop()


if __name__ == "__main__":
    main()
