"""
Backend for Wi-Fi lab GUI: NIC discovery, monitor mode, scan (airodump-ng),
handshake capture, deauth (aireplay-ng), optional PMKID via hcxdumptool.
Use only on networks you own or have explicit authorization to test.
"""

from __future__ import annotations

import csv
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional


MAC_RE = re.compile(r"^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$")


def captures_root() -> Path:
    """
    Where handshake/PMKID files are stored.
    Override with GUICRACK_CAPTURES. If the install dir is not writable
    (e.g. system install under /usr/local), use XDG_DATA_HOME/guicrack/captures.
    """
    env = os.environ.get("GUICRACK_CAPTURES")
    if env:
        p = Path(env).expanduser()
        p.mkdir(parents=True, exist_ok=True)
        return p
    base = Path(__file__).resolve().parent / "captures"
    try:
        base.mkdir(parents=True, exist_ok=True)
        probe = base / ".write_probe"
        probe.write_text("ok", encoding="ascii")
        probe.unlink()
        return base
    except OSError:
        xdg = os.environ.get("XDG_DATA_HOME")
        alt = (
            Path(xdg).expanduser() / "guicrack" / "captures"
            if xdg
            else Path.home() / ".local" / "share" / "guicrack" / "captures"
        )
        alt.mkdir(parents=True, exist_ok=True)
        return alt


def _safe_fs_segment(s: str, max_len: int = 48) -> str:
    """Single path component safe for Linux; empty -> 'hidden'."""
    t = re.sub(r"[^\w.\-]+", "_", s.strip(), flags=re.UNICODE)
    t = t.strip("._") or "hidden"
    return t[:max_len]


def _capture_subdir(kind: str, n: Network) -> Path:
    """e.g. captures/handshake_20250322_143022_MyAP_aabbccddeeff/"""
    stamp = time.strftime("%Y%m%d_%H%M%S")
    bssid_fs = n.bssid.replace(":", "").lower()
    name = f"{kind}_{stamp}_{_safe_fs_segment(n.essid)}_{bssid_fs}"
    d = captures_root() / name
    d.mkdir(parents=True, exist_ok=True)
    return d


@dataclass
class Network:
    net_id: int
    bssid: str
    essid: str
    channel: str
    power: str
    privacy: str


@dataclass
class WiFiLabState:
    interfaces: list[str] = field(default_factory=list)
    selected_iface: Optional[str] = None
    monitor_iface: Optional[str] = None
    networks: dict[int, Network] = field(default_factory=dict)
    selected_net_id: Optional[int] = None
    scan_prefix: Optional[Path] = None
    capture_prefix: Optional[Path] = None
    _scan_proc: Optional[subprocess.Popen] = None
    _capture_proc: Optional[subprocess.Popen] = None
    _pmkid_proc: Optional[subprocess.Popen] = None
    _lock = threading.Lock()


def run_cmd(
    args: list[str],
    *,
    check: bool = False,
    capture: bool = True,
    timeout: Optional[float] = None,
) -> tuple[int, str, str]:
    """Run a command; returns (returncode, stdout, stderr)."""
    try:
        p = subprocess.run(
            args,
            capture_output=capture,
            text=True,
            timeout=timeout,
        )
        out = p.stdout or ""
        err = p.stderr or ""
        if check and p.returncode != 0:
            raise subprocess.CalledProcessError(p.returncode, args, out, err)
        return p.returncode, out, err
    except FileNotFoundError as e:
        return 127, "", str(e)
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"


def list_wireless_interfaces() -> list[str]:
    """Return interface names that look like wireless devices."""
    names: list[str] = []
    net = Path("/sys/class/net")
    if not net.is_dir():
        return names
    for p in sorted(net.iterdir()):
        if not p.is_dir():
            continue
        name = p.name
        if (p / "wireless").exists() or (p / "phy80211").exists():
            names.append(name)
    if names:
        return names
    # Fallback: parse `iw dev`
    code, out, _ = run_cmd(["iw", "dev"], timeout=5)
    if code != 0:
        return names
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("Interface "):
            rest = line[len("Interface ") :].strip()
            iface = rest.split()[0] if rest else ""
            if iface and iface not in names:
                names.append(iface)
    return sorted(names)


def find_monitor_interface() -> Optional[str]:
    """Return first interface whose iw type is 'monitor'."""
    code, out, _ = run_cmd(["iw", "dev"], timeout=5)
    if code != 0:
        return None
    current: Optional[str] = None
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("Interface "):
            rest = line[len("Interface ") :].strip().split()
            current = rest[0] if rest else None
        elif line.startswith("type ") and current:
            if "monitor" in line.lower():
                return current
    return None


def airmon_start(iface: str) -> tuple[bool, str, Optional[str]]:
    """
    Put interface in monitor mode via airmon-ng.
    Returns (ok, message, monitor_interface_name).
    """
    code, out, err = run_cmd(["airmon-ng", "start", iface], timeout=60)
    text = (out + err).strip()
    if code != 0:
        return False, text or f"airmon-ng failed ({code})", None
    # Parse "monitor mode vif enabled on wlan0mon" or similar
    mon = None
    for line in text.splitlines():
        m = re.search(r"\b([a-zA-Z0-9]+mon)\b", line)
        if m:
            mon = m.group(1)
            break
    if not mon:
        # Often interface is iface + "mon"
        candidate = f"{iface}mon"
        code2, _, _ = run_cmd(["ip", "link", "show", candidate], timeout=5)
        if code2 == 0:
            mon = candidate
    if not mon:
        mon = find_monitor_interface()
    return True, text, mon


def airmon_stop(mon_iface: str) -> tuple[bool, str]:
    code, out, err = run_cmd(["airmon-ng", "stop", mon_iface], timeout=60)
    return code == 0, (out + err).strip()


def parse_airodump_ap_csv(csv_path: Path) -> list[tuple[str, str, str, str, str]]:
    """
    Parse airodump-ng CSV AP section.
    Returns rows: (bssid, channel, privacy, power, essid).
    """
    if not csv_path.is_file():
        return []
    try:
        raw = csv_path.read_text(errors="replace")
    except OSError:
        return []
    if "BSSID" not in raw:
        return []
    ap_part = raw.split("Station MAC", 1)[0]
    lines = ap_part.strip().splitlines()
    if len(lines) < 2:
        return []
    reader = csv.reader(lines)
    header = next(reader, None)
    if not header or "BSSID" not in header[0]:
        return []
    rows_out: list[tuple[str, str, str, str, str]] = []
    for row in reader:
        if not row or not row[0].strip():
            continue
        bssid = row[0].strip()
        if not MAC_RE.match(bssid):
            continue
        channel = row[3].strip() if len(row) > 3 else ""
        privacy = row[5].strip() if len(row) > 5 else ""
        power = row[8].strip() if len(row) > 8 else ""
        essid = row[13].strip() if len(row) > 13 else ""
        rows_out.append((bssid, channel, privacy, power, essid))
    return rows_out


class WiFiLabController:
    def __init__(self, log: Callable[[str], None]) -> None:
        self.state = WiFiLabState()
        self._log = log
        self._scan_thread: Optional[threading.Thread] = None
        self._stop_scan_flag = threading.Event()
        self._csv_path: Optional[Path] = None

    def log(self, msg: str) -> None:
        self._log(msg)

    def refresh_interfaces(self) -> list[str]:
        self.state.interfaces = list_wireless_interfaces()
        return self.state.interfaces

    def select_interface(self, name: str) -> bool:
        if name not in self.state.interfaces:
            return False
        self.state.selected_iface = name
        return True

    def start_monitor(self) -> tuple[bool, str]:
        if not self.state.selected_iface:
            return False, "No interface selected."
        ok, msg, mon = airmon_start(self.state.selected_iface)
        if not ok:
            return False, msg
        self.state.monitor_iface = mon or self.state.selected_iface
        return True, msg or f"Monitor mode: {self.state.monitor_iface}"

    def stop_monitor(self) -> tuple[bool, str]:
        mon = self.state.monitor_iface
        if not mon:
            return True, "Not in monitor mode."
        self.stop_scan()
        self.stop_capture()
        self.stop_pmkid()
        ok, msg = airmon_stop(mon)
        self.state.monitor_iface = None
        return ok, msg

    def _ensure_scan_paths(self) -> Path:
        d = Path(tempfile.gettempdir()) / f"wifilab_{os.getuid()}_{uuid.uuid4().hex[:8]}"
        d.mkdir(parents=True, exist_ok=True)
        self.state.scan_prefix = d / "scan"
        self._csv_path = Path(str(self.state.scan_prefix) + "-01.csv")
        return d

    def start_scan(self) -> tuple[bool, str]:
        mon = self.state.monitor_iface
        if not mon:
            return False, "Set monitor mode first (shell: monitor)."

        self.stop_capture()
        self.stop_scan()
        with self.state._lock:
            self.state.networks.clear()
        self._stop_scan_flag.clear()
        self._ensure_scan_paths()
        prefix = str(self.state.scan_prefix)
        args = [
            "airodump-ng",
            "--write",
            prefix,
            "--output-format",
            "csv",
            mon,
        ]
        try:
            self.state._scan_proc = subprocess.Popen(
                args,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except FileNotFoundError:
            return False, "airodump-ng not found. Install aircrack-ng."

        def loop() -> None:
            next_id = 1
            seen: dict[str, int] = {}
            while not self._stop_scan_flag.is_set():
                time.sleep(1.2)
                if self._csv_path and self._csv_path.is_file():
                    rows = parse_airodump_ap_csv(self._csv_path)
                    with self.state._lock:
                        for bssid, ch, priv, pwr, essid in rows:
                            if bssid in seen:
                                nid = seen[bssid]
                                self.state.networks[nid] = Network(
                                    nid, bssid, essid or "<hidden>", ch, pwr, priv
                                )
                            else:
                                nid = next_id
                                next_id += 1
                                seen[bssid] = nid
                                self.state.networks[nid] = Network(
                                    nid, bssid, essid or "<hidden>", ch, pwr, priv
                                )
                if self.state._scan_proc and self.state._scan_proc.poll() is not None:
                    break
            self.state._scan_proc = None

        self._scan_thread = threading.Thread(target=loop, daemon=True)
        self._scan_thread.start()
        return True, f"Scanning on {mon} (CSV: {self._csv_path})"

    def stop_scan(self) -> None:
        self._stop_scan_flag.set()
        p = self.state._scan_proc
        if p and p.poll() is None:
            try:
                p.terminate()
                p.wait(timeout=3)
            except Exception:
                try:
                    p.kill()
                except Exception:
                    pass
        self.state._scan_proc = None
        if self._scan_thread and self._scan_thread.is_alive():
            self._scan_thread.join(timeout=2)
        self._scan_thread = None

    def select_net(self, net_id: int) -> tuple[bool, str]:
        with self.state._lock:
            if net_id not in self.state.networks:
                return False, f"Unknown net id {net_id}. Run scan and check list."
            self.state.selected_net_id = net_id
            n = self.state.networks[net_id]
        return True, f"Selected net {net_id}: {n.essid} ({n.bssid}) ch {n.channel}"

    def stop_capture(self) -> None:
        p = self.state._capture_proc
        if p and p.poll() is None:
            try:
                p.terminate()
                p.wait(timeout=3)
            except Exception:
                try:
                    p.kill()
                except Exception:
                    pass
        self.state._capture_proc = None
        self.state.capture_prefix = None

    def capture_handshake(self) -> tuple[bool, str]:
        mon = self.state.monitor_iface
        if not mon:
            return False, "No monitor interface."
        nid = self.state.selected_net_id
        if nid is None:
            return False, "Select a network first: select net <id>"
        with self.state._lock:
            n = self.state.networks.get(nid)
        if not n:
            return False, "Selected network not in table."
        self.stop_scan()
        self.stop_capture()
        d = _capture_subdir("handshake", n)
        prefix = str(d / "handshake")
        self.state.capture_prefix = Path(prefix)
        try:
            ch = n.channel.strip() or "1"
            args = [
                "airodump-ng",
                "-c",
                ch,
                "--bssid",
                n.bssid,
                "-w",
                prefix,
                mon,
            ]
            self.state._capture_proc = subprocess.Popen(
                args,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except FileNotFoundError:
            return False, "airodump-ng not found."
        return (
            True,
            f"Capturing WPA handshake for {n.essid} ({n.bssid}) on ch {n.channel}; "
            f"saved under {d} ({Path(prefix).name}-*.cap)",
        )

    def stop_pmkid(self) -> None:
        p = self.state._pmkid_proc
        if p and p.poll() is None:
            try:
                p.terminate()
                p.wait(timeout=3)
            except Exception:
                try:
                    p.kill()
                except Exception:
                    pass
        self.state._pmkid_proc = None

    def capture_pmkid(self) -> tuple[bool, str]:
        """Optional: requires hcxdumptool in PATH."""
        if not shutil.which("hcxdumptool"):
            return (
                False,
                "hcxdumptool not installed. On Kali: apt install hcxdumptool",
            )
        mon = self.state.monitor_iface
        if not mon:
            return False, "No monitor interface."
        nid = self.state.selected_net_id
        if nid is None:
            return False, "Select a network first."
        with self.state._lock:
            n = self.state.networks.get(nid)
        if not n:
            return False, "Selected network not in table."
        self.stop_pmkid()
        self.stop_scan()
        d = _capture_subdir("pmkid", n)
        out = d / "capture.pcapng"
        filt = d / "filter_ap.txt"
        try:
            filt.write_text(n.bssid.replace(":", "").lower() + "\n", encoding="ascii")
        except OSError as e:
            return False, f"Cannot write filter file: {e}"
        try:
            args = [
                "hcxdumptool",
                "-i",
                mon,
                "-o",
                str(out),
                f"--filterlist_ap={filt}",
                "--filtermode",
                "2",
            ]
            self.state._pmkid_proc = subprocess.Popen(
                args,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except FileNotFoundError:
            return False, "hcxdumptool not found."
        return True, f"PMKID capture -> {out} (stop with pmkid stop)"

    def deauth(self, count: int, net_id: Optional[int]) -> tuple[bool, str]:
        mon = self.state.monitor_iface
        if not mon:
            return False, "No monitor interface."
        nid = net_id if net_id is not None else self.state.selected_net_id
        if nid is None:
            return False, "No network: use select net <id> or deauth <n> net <id>"
        with self.state._lock:
            n = self.state.networks.get(nid)
        if not n:
            return False, f"Unknown net {nid}."
        args = ["aireplay-ng", "-0", str(count), "-a", n.bssid, mon]
        code, out, err = run_cmd(args, timeout=120)
        text = (out + err).strip()
        if code != 0:
            return False, text or f"aireplay-ng exited {code}"
        return True, text or f"Sent {count} deauth bursts to {n.bssid}"
