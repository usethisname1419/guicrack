#!/usr/bin/env python3
"""
Wi-Fi lab GUI: scan, attack (deauth / capture), and shell.
Requires root-equivalent rights for monitor mode and injection on most drivers.
"""

from __future__ import annotations

import os
import re
import sys
import tkinter as tk
from tkinter import messagebox, scrolledtext, ttk

from backend import WiFiLabController


def parse_tokens(line: str) -> list[str]:
    return [t for t in re.split(r"\s+", line.strip()) if t]


class App(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title("Wi-Fi lab (aircrack-ng wrapper)")
        self.geometry("1100x720")
        self.minsize(800, 500)

        self.ctrl = WiFiLabController(self._log_silent)
        self._shell_buf: list[str] = []
        self._attack_buf: list[str] = []

        self._build_ui()
        self.after(500, self._poll_networks)

    def _log_silent(self, _: str) -> None:
        pass

    def _append_shell(self, text: str) -> None:
        self.shell_out.configure(state=tk.NORMAL)
        self.shell_out.insert(tk.END, text + "\n")
        self.shell_out.see(tk.END)
        self.shell_out.configure(state=tk.DISABLED)

    def _append_attack(self, text: str) -> None:
        self.attack_out.configure(state=tk.NORMAL)
        self.attack_out.insert(tk.END, text + "\n")
        self.attack_out.see(tk.END)
        self.attack_out.configure(state=tk.DISABLED)

    def _build_ui(self) -> None:
        main = ttk.PanedWindow(self, orient=tk.VERTICAL)
        main.pack(fill=tk.BOTH, expand=True, padx=6, pady=6)

        top = ttk.PanedWindow(main, orient=tk.HORIZONTAL)
        main.add(top, weight=3)

        # Scan pane
        scan_frame = ttk.LabelFrame(top, text="Scan (networks)")
        top.add(scan_frame, weight=1)
        cols = ("id", "essid", "bssid", "ch", "pwr", "privacy")
        self.tree = ttk.Treeview(
            scan_frame,
            columns=cols,
            show="headings",
            height=18,
            selectmode="browse",
        )
        for c, w in zip(cols, (40, 180, 130, 50, 50, 100)):
            self.tree.heading(c, text=c.upper())
            self.tree.column(c, width=w, stretch=c == "essid")
        vsb = ttk.Scrollbar(scan_frame, orient=tk.VERTICAL, command=self.tree.yview)
        self.tree.configure(yscrollcommand=vsb.set)
        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        vsb.pack(side=tk.RIGHT, fill=tk.Y)
        self.tree.bind("<<TreeviewSelect>>", self._on_tree_select)

        # Attack pane
        atk_frame = ttk.LabelFrame(top, text="Attack (commands + log)")
        top.add(atk_frame, weight=1)
        self.attack_out = scrolledtext.ScrolledText(
            atk_frame,
            height=16,
            state=tk.DISABLED,
            wrap=tk.WORD,
            font=("Monospace", 10),
        )
        self.attack_out.pack(fill=tk.BOTH, expand=True)
        atk_row = ttk.Frame(atk_frame)
        atk_row.pack(fill=tk.X, pady=(4, 0))
        self.attack_entry = ttk.Entry(atk_row)
        self.attack_entry.pack(side=tk.LEFT, fill=tk.X, expand=True)
        ttk.Button(atk_row, text="Run", command=self._run_attack).pack(
            side=tk.LEFT, padx=(6, 0)
        )
        self.attack_entry.bind("<Return>", lambda e: self._run_attack())

        bottom = ttk.LabelFrame(main, text="Shell (setup: NIC → monitor → scan → select net)")
        main.add(bottom, weight=2)

        self.shell_out = scrolledtext.ScrolledText(
            bottom,
            height=12,
            state=tk.DISABLED,
            wrap=tk.WORD,
            font=("Monospace", 10),
        )
        self.shell_out.pack(fill=tk.BOTH, expand=True)
        sh_row = ttk.Frame(bottom)
        sh_row.pack(fill=tk.X, pady=(4, 0))
        self.shell_entry = ttk.Entry(sh_row)
        self.shell_entry.pack(side=tk.LEFT, fill=tk.X, expand=True)
        ttk.Button(sh_row, text="Run", command=self._run_shell).pack(
            side=tk.LEFT, padx=(6, 0)
        )
        self.shell_entry.bind("<Return>", lambda e: self._run_shell())

        self._append_shell(
            "Commands: list nics | select nic <n> | monitor | monitor stop | "
            "scan start | scan stop | scan debug | list nets | select net <id> | "
            "capture | capture stop | pmkid | pmkid stop | status | help"
        )

    def _on_tree_select(self, _evt: object) -> None:
        sel = self.tree.selection()
        if not sel:
            return
        vals = self.tree.item(sel[0], "values")
        if not vals:
            return
        try:
            nid = int(vals[0])
        except ValueError:
            return
        ok, msg = self.ctrl.select_net(nid)
        if ok:
            self._append_shell(f"[tree] {msg}")

    def _poll_networks(self) -> None:
        for msg in self.ctrl.drain_log_queue():
            self._append_shell(msg)
        with self.ctrl.state._lock:
            nets = dict(self.ctrl.state.networks)
        ids = sorted(nets.keys())
        existing = set(self.tree.get_children())
        want = {f"row{i}" for i in ids}

        for i in ids:
            n = nets[i]
            iid = f"row{i}"
            vals = (str(n.net_id), n.essid, n.bssid, n.channel, n.power, n.privacy)
            if self.tree.exists(iid):
                self.tree.item(iid, values=vals)
            else:
                self.tree.insert("", tk.END, iid=iid, values=vals)

        for child in list(self.tree.get_children()):
            rid = self.tree.item(child, "values")
            if rid and rid[0].isdigit():
                if int(rid[0]) not in nets:
                    self.tree.delete(child)

        self.after(900, self._poll_networks)

    def _run_attack(self) -> None:
        line = self.attack_entry.get().strip()
        self.attack_entry.delete(0, tk.END)
        if not line:
            return
        self._append_attack(f"> {line}")
        self._dispatch(line, attack=True)

    def _run_shell(self) -> None:
        line = self.shell_entry.get().strip()
        self.shell_entry.delete(0, tk.END)
        if not line:
            return
        self._append_shell(f"> {line}")
        self._dispatch(line, attack=False)

    def _dispatch(self, line: str, attack: bool) -> None:
        to = self._append_attack if attack else self._append_shell
        to_err = to

        t = parse_tokens(line.lower())
        if not t:
            return

        if t[0] in ("help", "?"):
            to(
                "Shell: list nics, select nic N, monitor, monitor stop, scan start, "
                "scan stop, list nets, select net ID, capture, capture stop, "
                "pmkid, pmkid stop, status.\n"
                "Attack: deauth COUNT [net ID], same capture/pmkid as shell."
            )
            return

        try:
            if t[0] == "list" and len(t) > 1 and t[1] == "nics":
                ifcs = self.ctrl.refresh_interfaces()
                to("Interfaces: " + (", ".join(f"{i+1}:{n}" for i, n in enumerate(ifcs)) or "(none)"))
                return

            if t[0] in ("select", "use") and len(t) >= 3 and t[1] == "nic":
                idx = int(t[2]) - 1
                ifcs = self.ctrl.refresh_interfaces()
                if idx < 0 or idx >= len(ifcs):
                    to_err(f"Invalid nic index (1-{len(ifcs)}).")
                    return
                self.ctrl.select_interface(ifcs[idx])
                to(f"Selected interface {ifcs[idx]}")
                return

            if t[0] == "monitor":
                if len(t) > 1 and t[1] == "stop":
                    ok, msg = self.ctrl.stop_monitor()
                    to(("OK: " if ok else "ERR: ") + msg)
                    return
                ok, msg = self.ctrl.start_monitor()
                to(("OK: " if ok else "ERR: ") + msg)
                return

            if t[0] == "scan":
                if len(t) < 2:
                    to_err("Usage: scan start | scan stop | scan debug")
                    return
                if t[1] == "debug":
                    to(self.ctrl.scan_debug_info())
                    return
                if t[1] == "start":
                    ok, msg = self.ctrl.start_scan()
                    to(("OK: " if ok else "ERR: ") + msg)
                    return
                if t[1] == "stop":
                    self.ctrl.stop_scan()
                    to("Scan stopped.")
                    return

            if t[0] == "nets" or (t[0] == "list" and len(t) > 1 and t[1] == "nets"):
                with self.ctrl.state._lock:
                    nets = list(self.ctrl.state.networks.values())
                if not nets:
                    to("No networks yet. Run scan start.")
                    return
                for n in sorted(nets, key=lambda x: x.net_id):
                    to(
                        f"  {n.net_id}: {n.essid} | {n.bssid} | ch {n.channel} | {n.privacy}"
                    )
                return

            if t[0] in ("select", "use") and len(t) >= 3 and t[1] == "net":
                nid = int(t[2])
                ok, msg = self.ctrl.select_net(nid)
                to(("OK: " if ok else "ERR: ") + msg)
                return

            if t[0] == "capture":
                if len(t) > 1 and t[1] == "stop":
                    self.ctrl.stop_capture()
                    to("Capture stopped.")
                    return
                ok, msg = self.ctrl.capture_handshake()
                to(("OK: " if ok else "ERR: ") + msg)
                return

            if t[0] == "pmkid":
                if len(t) > 1 and t[1] == "stop":
                    self.ctrl.stop_pmkid()
                    to("PMKID capture stopped.")
                    return
                ok, msg = self.ctrl.capture_pmkid()
                to(("OK: " if ok else "ERR: ") + msg)
                return

            if t[0] == "status":
                s = self.ctrl.state
                to(
                    f"iface={s.selected_iface} mon={s.monitor_iface} "
                    f"selected_net={s.selected_net_id} networks={len(s.networks)}"
                )
                return

            if t[0] == "deauth":
                # deauth 10 [net 3]
                if len(t) < 2:
                    to_err("Usage: deauth COUNT [net NETID]")
                    return
                count = int(t[1])
                net_id: int | None = None
                if len(t) >= 4 and t[2] == "net":
                    net_id = int(t[3])
                ok, msg = self.ctrl.deauth(count, net_id)
                to(("OK: " if ok else "ERR: ") + msg)
                return

        except ValueError as e:
            to_err(f"Bad number: {e}")
            return
        except Exception as e:
            to_err(f"Error: {e}")
            return

        to_err(f"Unknown command: {line}")


def main() -> None:
    try:
        uid = os.geteuid()
    except AttributeError:
        uid = 0
    if uid != 0:
        messagebox.showwarning(
            "Privileges",
            "Monitor mode and injection usually require root.\n"
            "Run: sudo python3 " + " ".join(sys.argv),
        )
    app = App()
    app.mainloop()


if __name__ == "__main__":
    main()
