"""Lightweight cross-platform desktop dashboard (Tkinter, stdlib-only).

Runs the same proxy server as the CLI, but instead of printing a colorized
terminal audit, streams findings into a live-updating Treeview window.
Tkinter must own the main thread's event loop, so the proxy server runs in
a background daemon thread; results cross back to the UI thread via a
Queue, which the Tk mainloop drains on a timer (`root.after`) — direct
widget access from a non-UI thread is not safe in Tkinter.

Styling uses ttk's "clam" theme as a base: it's the one built-in theme that
honors custom colors consistently on Windows/macOS/Linux alike (the native
themes largely ignore background/foreground overrides on some platforms),
which keeps the look identical across all three target OSes.
"""

import queue
import sys
import threading
import time
import tkinter as tk
import tkinter.font as tkfont
from tkinter import messagebox, ttk

from lawsp.export import append_record
from lawsp.proxy import build_server
from lawsp.severity import Severity

# -- Palette (GitHub-dark inspired) --------------------------------------

BG_APP = "#0d1117"       # window / header / footer background
BG_PANEL = "#161b22"     # treeview field background
BG_HEADING = "#161b22"   # column heading background
FG_TEXT = "#e6edf3"      # primary text
FG_MUTED = "#8b949e"     # secondary/caption text
BORDER = "#30363d"
ACCENT = "#58a6ff"       # brand/title accent (blue)
ACCENT_GREEN = "#3fb950"

# severity -> (row tint background, row text foreground, solid badge color)
_SEVERITY_COLORS = {
    Severity.CRITICAL: ("#3a1114", "#ff7b72", "#da3633"),
    Severity.WARNING: ("#3a2e0f", "#e3b341", "#9e6a03"),
    Severity.INFO: ("#0f2a3a", "#79c0ff", "#1f6feb"),
}
_CLEAN_COLORS = ("#0f2a1b", "#7ee787", "#238636")

_SEVERITY_TAGS = {sev: f"sev-{sev.label.lower()}" for sev in Severity}
_CLEAN_TAG = "clean"


def _round_rect_points(x1: float, y1: float, x2: float, y2: float, r: float) -> list:
    """Point list for a smoothed Canvas polygon that renders as a rounded rect.

    ttk widgets have no border-radius/box-shadow concept, so chip-like
    elements (badges, buttons) draw themselves on a Canvas instead.
    """
    r = min(r, (x2 - x1) / 2, (y2 - y1) / 2)
    return [
        x1 + r, y1, x2 - r, y1, x2, y1,
        x2, y1 + r, x2, y2 - r, x2, y2,
        x2 - r, y2, x1 + r, y2, x1, y2,
        x1, y2 - r, x1, y1 + r, x1, y1,
        x1 + r, y1,
    ]


def _darken(hex_color: str, factor: float = 0.5) -> str:
    hex_color = hex_color.lstrip("#")
    r, g, b = (int(hex_color[i:i + 2], 16) for i in (0, 2, 4))
    return "#{:02x}{:02x}{:02x}".format(*(max(0, int(c * factor)) for c in (r, g, b)))


class RoundedBadge(tk.Canvas):
    """A pill-shaped chip with a hard drop shadow; redraws when its
    textvariable changes (used for the live CRITICAL/WARNING/INFO counts)."""

    SHADOW = 2

    def __init__(self, parent, textvariable: tk.StringVar, fill: str, font, fg: str = "#ffffff",
                 radius: int = 9, padx: int = 10, pady: int = 5):
        super().__init__(parent, bg=BG_APP, highlightthickness=0, bd=0)
        self.textvariable = textvariable
        self.fill = fill
        self.shadow_fill = _darken(fill)
        self.font = font
        self.fg = fg
        self.radius = radius
        self.padx = padx
        self.pady = pady
        self._redraw()
        textvariable.trace_add("write", lambda *_: self._redraw())

    def _redraw(self) -> None:
        text = self.textvariable.get()
        w = self.font.measure(text) + self.padx * 2
        h = self.font.metrics("linespace") + self.pady * 2
        self.configure(width=w + self.SHADOW, height=h + self.SHADOW)
        self.delete("all")
        self.create_polygon(
            _round_rect_points(self.SHADOW, self.SHADOW, w + self.SHADOW, h + self.SHADOW, self.radius),
            fill=self.shadow_fill, outline="", smooth=True,
        )
        self.create_polygon(
            _round_rect_points(0, 0, w, h, self.radius),
            fill=self.fill, outline="", smooth=True,
        )
        self.create_text(w / 2, h / 2, text=text, fill=self.fg, font=self.font)


class RoundedButton(tk.Canvas):
    """A clickable pill-shaped button with a hard drop shadow and hover state."""

    SHADOW = 2

    def __init__(self, parent, text: str, command, font, fill: str = BORDER,
                 hover_fill: str = "#3f4757", fg: str = FG_TEXT, radius: int = 8,
                 padx: int = 14, pady: int = 6):
        super().__init__(parent, bg=BG_APP, highlightthickness=0, bd=0, cursor="hand2")
        self.command = command
        self.fill = fill
        self.hover_fill = hover_fill
        shadow_fill = _darken(fill)
        w = font.measure(text) + padx * 2
        h = font.metrics("linespace") + pady * 2
        self.configure(width=w + self.SHADOW, height=h + self.SHADOW)
        self.create_polygon(
            _round_rect_points(self.SHADOW, self.SHADOW, w + self.SHADOW, h + self.SHADOW, radius),
            fill=shadow_fill, outline="", smooth=True,
        )
        self._body_id = self.create_polygon(
            _round_rect_points(0, 0, w, h, radius), fill=fill, outline="", smooth=True,
        )
        self.create_text(w / 2, h / 2, text=text, fill=fg, font=font)
        self.bind("<Button-1>", lambda e: self.command())
        self.bind("<Enter>", lambda e: self.itemconfig(self._body_id, fill=self.hover_fill))
        self.bind("<Leave>", lambda e: self.itemconfig(self._body_id, fill=self.fill))


class LawspGUI:
    def __init__(self, target: str, port: int, export_path: str | None, insecure: bool):
        self.target = target
        self.port = port
        self.export_path = export_path
        self.result_queue: queue.Queue = queue.Queue()
        self.request_count = 0
        self.severity_totals = {s: 0 for s in Severity}
        self.start_time = time.time()

        self.root = tk.Tk()
        self.root.title(f"lawsp — {target}  →  127.0.0.1:{port}")
        self.root.geometry("1080x680")
        self.root.minsize(760, 420)
        self.root.configure(bg=BG_APP)

        self._configure_style()
        self._build_widgets()
        self._start_server(insecure)
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self.root.after(150, self._poll_queue)
        self.root.after(1000, self._tick_uptime)

    # -- Styling -----------------------------------------------------------

    def _configure_style(self) -> None:
        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass  # fall back to whatever default theme is available

        self.mono_font = tkfont.nametofont("TkFixedFont").copy()
        self.mono_font.configure(size=10)
        self.heading_font = tkfont.nametofont("TkHeadingFont").copy()
        self.heading_font.configure(size=9, weight="bold")
        self.title_font = tkfont.nametofont("TkDefaultFont").copy()
        self.title_font.configure(size=15, weight="bold")
        self.caption_font = tkfont.nametofont("TkDefaultFont").copy()
        self.caption_font.configure(size=9)
        self.badge_font = tkfont.nametofont("TkDefaultFont").copy()
        self.badge_font.configure(size=9, weight="bold")

        style.configure(".", background=BG_APP, foreground=FG_TEXT, fieldbackground=BG_PANEL, borderwidth=0)
        style.configure("TFrame", background=BG_APP)
        style.configure("Header.TFrame", background=BG_APP)
        style.configure("Footer.TFrame", background=BG_APP)
        style.configure("TLabel", background=BG_APP, foreground=FG_TEXT)
        style.configure("Title.TLabel", background=BG_APP, foreground=FG_TEXT, font=self.title_font)
        style.configure("Muted.TLabel", background=BG_APP, foreground=FG_MUTED, font=self.caption_font)
        style.configure("Route.TLabel", background=BG_APP, foreground=ACCENT, font=self.mono_font)
        style.configure("Live.TLabel", background=BG_APP, foreground=ACCENT_GREEN, font=self.caption_font)

        style.configure(
            "Treeview",
            background=BG_PANEL,
            fieldbackground=BG_PANEL,
            foreground=FG_TEXT,
            font=self.mono_font,
            rowheight=25,
            borderwidth=0,
        )
        style.configure(
            "Treeview.Heading",
            background=BG_HEADING,
            foreground=FG_MUTED,
            font=self.heading_font,
            relief="flat",
            borderwidth=0,
        )
        style.map(
            "Treeview.Heading",
            background=[("active", BG_HEADING)],
        )
        style.map(
            "Treeview",
            background=[("selected", "#1f3a5f")],
            foreground=[("selected", FG_TEXT)],
        )
        style.layout("Treeview", [("Treeview.treearea", {"sticky": "nswe"})])  # drop the sunken border

        style.configure("TScrollbar", background=BG_HEADING, troughcolor=BG_APP, bordercolor=BG_APP, arrowcolor=FG_MUTED)

    # -- UI construction -----------------------------------------------------

    def _build_widgets(self) -> None:
        header = ttk.Frame(self.root, style="Header.TFrame", padding=(16, 12))
        header.pack(fill="x")

        title_row = ttk.Frame(header, style="Header.TFrame")
        title_row.pack(fill="x")
        ttk.Label(title_row, text="lawsp", style="Title.TLabel").pack(side="left")
        ttk.Label(title_row, text="  Local API & Webhook Security Proxy", style="Muted.TLabel").pack(side="left", anchor="s", pady=(0, 2))

        self.badge_vars = {sev: tk.StringVar(value=f"0 {sev.label}") for sev in Severity}
        self.total_var = tk.StringVar(value="0 requests")
        badges = ttk.Frame(title_row, style="Header.TFrame")
        badges.pack(side="right")
        RoundedBadge(badges, self.total_var, fill=BORDER, font=self.badge_font).pack(side="left", padx=(0, 8))
        for sev in Severity:
            badge_color = _SEVERITY_COLORS[sev][2]
            RoundedBadge(badges, self.badge_vars[sev], fill=badge_color, font=self.badge_font).pack(side="left", padx=(0, 8))

        route_row = ttk.Frame(header, style="Header.TFrame")
        route_row.pack(fill="x", pady=(6, 0))
        ttk.Label(route_row, text=f"{self.target}  →  127.0.0.1:{self.port}", style="Route.TLabel").pack(side="left")

        sep1 = tk.Frame(self.root, height=1, bg=BORDER)
        sep1.pack(fill="x")

        body = ttk.Frame(self.root, padding=(16, 10))
        body.pack(fill="both", expand=True)

        columns = ("time", "method", "path", "status", "summary")
        self.tree = ttk.Treeview(body, columns=columns, show="tree headings", selectmode="browse")
        self.tree.heading("#0", text="")
        self.tree.column("#0", width=22, stretch=False, anchor="center")
        for col, label, width, stretch in (
            ("time", "Time", 92, False),
            ("method", "Method", 80, False),
            ("path", "Path", 260, True),
            ("status", "Status", 70, False),
            ("summary", "Findings", 460, True),
        ):
            self.tree.heading(col, text=label)
            self.tree.column(col, width=width, anchor="w", stretch=stretch)

        vsb = ttk.Scrollbar(body, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=vsb.set)
        self.tree.grid(row=0, column=0, sticky="nsew")
        vsb.grid(row=0, column=1, sticky="ns")
        body.rowconfigure(0, weight=1)
        body.columnconfigure(0, weight=1)

        for sev, tag in _SEVERITY_TAGS.items():
            bg, fg, _ = _SEVERITY_COLORS[sev]
            self.tree.tag_configure(tag, background=bg, foreground=fg)
        clean_bg, clean_fg, _ = _CLEAN_COLORS
        self.tree.tag_configure(_CLEAN_TAG, background=clean_bg, foreground=clean_fg)

        self.tree.bind("<Button-4>", lambda e: self.tree.yview_scroll(-3, "units"))
        self.tree.bind("<Button-5>", lambda e: self.tree.yview_scroll(3, "units"))

        sep2 = tk.Frame(self.root, height=1, bg=BORDER)
        sep2.pack(fill="x")

        footer = ttk.Frame(self.root, style="Footer.TFrame", padding=(16, 8))
        footer.pack(fill="x")
        note = f"Exporting to {self.export_path}" if self.export_path else "No JSON export configured"
        ttk.Label(footer, text=note, style="Muted.TLabel").pack(side="left")
        self.uptime_var = tk.StringVar(value="● live 0:00")
        ttk.Label(footer, textvariable=self.uptime_var, style="Live.TLabel").pack(side="right")
        RoundedButton(footer, "Clear", self._clear, font=self.badge_font).pack(side="right", padx=(0, 12))

    def _clear(self) -> None:
        for item in self.tree.get_children():
            self.tree.delete(item)
        self.request_count = 0
        self.severity_totals = {s: 0 for s in Severity}
        self._refresh_badges()

    def _start_server(self, insecure: bool) -> None:
        try:
            self.server = build_server(self.target, self.port, insecure, self._on_audit)
        except OSError as e:
            messagebox.showerror("lawsp", f"Failed to start proxy on port {self.port}:\n{e}")
            self.root.destroy()
            sys.exit(1)
        self.server_thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.server_thread.start()

    # -- Proxy callback (runs on a worker thread) -------------------------

    def _on_audit(self, method, path, status, dest_url, findings) -> None:
        self.result_queue.put((method, path, status, findings))
        if self.export_path:
            append_record(self.export_path, method, dest_url, status, findings)

    # -- UI-thread queue draining ------------------------------------------

    def _poll_queue(self) -> None:
        try:
            while True:
                method, path, status, findings = self.result_queue.get_nowait()
                self._add_row(method, path, status, findings)
        except queue.Empty:
            pass
        self.root.after(150, self._poll_queue)

    def _tick_uptime(self) -> None:
        elapsed = int(time.time() - self.start_time)
        self.uptime_var.set(f"● live {elapsed // 60}:{elapsed % 60:02d}")
        self.root.after(1000, self._tick_uptime)

    def _refresh_badges(self) -> None:
        self.total_var.set(f"{self.request_count} requests")
        for sev in Severity:
            self.badge_vars[sev].set(f"{self.severity_totals[sev]} {sev.label}")

    def _add_row(self, method: str, path: str, status: int, findings: list) -> None:
        self.request_count += 1
        ordered = sorted(findings, key=lambda f: f.severity)
        per_request_counts: dict = {}
        for f in ordered:
            per_request_counts[f.severity] = per_request_counts.get(f.severity, 0) + 1
            self.severity_totals[f.severity] += 1

        if ordered:
            worst_tag = _SEVERITY_TAGS[ordered[0].severity]
            summary = "   ".join(f"{n} {s.label}" for s, n in sorted(per_request_counts.items()))
        else:
            worst_tag = _CLEAN_TAG
            summary = "no issues"

        ts = time.strftime("%H:%M:%S")
        parent = self.tree.insert(
            "", "end", text="",
            values=(ts, method, path, status, summary),
            tags=(worst_tag,),
        )
        for f in ordered:
            detail = f"  —  {f.detail}" if f.detail else ""
            child_tag = _SEVERITY_TAGS[f.severity]
            self.tree.insert(
                parent, "end", text="",
                values=("", "", "", f.severity.label, f"{f.category}: {f.message}{detail}"),
                tags=(child_tag,),
            )

        self._refresh_badges()
        self.tree.see(parent)

    def _on_close(self) -> None:
        threading.Thread(target=self.server.shutdown, daemon=True).start()
        self.root.destroy()

    def run(self) -> None:
        self.root.mainloop()


def run_gui(target: str, port: int, export_path: str | None, insecure: bool) -> None:
    LawspGUI(target, port, export_path, insecure).run()
