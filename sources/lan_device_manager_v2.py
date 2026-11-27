
#!/usr/bin/env python3
# LAN Device Manager v3

from __future__ import annotations

import getpass
import ipaddress
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import threading
import time
import tkinter as tk

from tkinter import ttk, messagebox, simpledialog, filedialog
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Optional

try:
    import paramiko
except ImportError:
    paramiko = None

try:
    import psutil
except ImportError:
    psutil = None


DB_PATH = Path(__file__).with_name("devices.json")

STATUS_NAMES = {
    100: "OFFLINE",
    200: "DAMAGED",
    300: "ONLINE",
    400: "DISCONNECTED",
}


@dataclass
class Device:
    name: str
    ip: str
    device_type: str = "Unknown"
    os_name: str = "Unknown"
    status: int = 400
    last_seen: Optional[float] = None
    ssh_port: int = 22
    desktop_id: str = ""


# =========================================================
# DATABASE
# =========================================================

def load_devices() -> list[Device]:
    if not DB_PATH.exists():
        return []

    try:
        data = json.loads(DB_PATH.read_text("utf-8"))
        return [Device(**x) for x in data]
    except Exception:
        return []


def save_devices(devices: list[Device]) -> None:
    DB_PATH.write_text(
        json.dumps(
            [asdict(x) for x in devices],
            ensure_ascii=False,
            indent=2
        ),
        encoding="utf-8"
    )


# =========================================================
# NETWORK DISCOVERY
# =========================================================

def discover_networks() -> list[tuple[str, str]]:
    """
    Автоматически определяет все активные IPv4-подсети.

    Возвращает:
        [(название интерфейса, CIDR), ...]
    """

    if psutil is None:
        raise RuntimeError(
            "Не установлен psutil.\n"
            "Выполните: py -m pip install psutil"
        )

    stats = psutil.net_if_stats()
    addresses = psutil.net_if_addrs()

    networks = []
    seen = set()

    for interface_name, interface_addresses in addresses.items():

        stat = stats.get(interface_name)

        if stat is not None and not stat.isup:
            continue

        for address in interface_addresses:

            if address.family != socket.AF_INET:
                continue

            if not address.address or not address.netmask:
                continue

            try:
                interface = ipaddress.ip_interface(
                    f"{address.address}/{address.netmask}"
                )

                network = interface.network

                if interface.ip.is_loopback:
                    continue

                if interface.ip.is_link_local:
                    continue

                if network.num_addresses < 2:
                    continue

                cidr = str(network)
                key = (interface_name, cidr)

                if key not in seen:
                    networks.append(key)
                    seen.add(key)

            except ValueError:
                continue

    return networks


def discover_wifi_networks() -> list[str]:
    """
    Получает список видимых Wi-Fi SSID.
    """

    system = platform.system()

    if system == "Windows":

        p = subprocess.run(
            [
                "netsh",
                "wlan",
                "show",
                "networks",
                "mode=bssid"
            ],
            capture_output=True,
            text=True,
            timeout=25,
            encoding="utf-8",
            errors="replace"
        )

        if p.returncode != 0:
            raise RuntimeError(
                p.stderr.strip() or "Ошибка получения списка Wi-Fi"
            )

        result = []

        for line in p.stdout.splitlines():

            match = re.match(
                r"\s*SSID\s+\d+\s*:\s*(.*)$",
                line
            )

            if match:
                ssid = match.group(1).strip()

                if ssid and ssid not in result:
                    result.append(ssid)

        return result

    if system == "Linux" and shutil.which("nmcli"):

        p = subprocess.run(
            [
                "nmcli",
                "-t",
                "-f",
                "SSID",
                "dev",
                "wifi",
                "list"
            ],
            capture_output=True,
            text=True,
            timeout=25
        )

        if p.returncode != 0:
            raise RuntimeError(p.stderr.strip())

        return list(dict.fromkeys(
            x.strip() for x in p.stdout.splitlines() if x.strip()
        ))

    raise RuntimeError(
        "Wi-Fi discovery поддерживается через Windows netsh "
        "или Linux nmcli."
    )


def connect_wifi(ssid: str, password: Optional[str] = None) -> str:
    """
    Подключение к выбранной Wi-Fi сети.

    Windows:
        Использует сохранённый профиль Wi-Fi.

    Linux:
        Использует nmcli.
    """

    if platform.system() == "Windows":

        p = subprocess.run(
            [
                "netsh",
                "wlan",
                "connect",
                f"name={ssid}",
                f"ssid={ssid}"
            ],
            capture_output=True,
            text=True,
            timeout=25,
            encoding="utf-8",
            errors="replace"
        )

        output = (p.stdout + "\n" + p.stderr).strip()

        if p.returncode != 0:
            raise RuntimeError(
                output or
                "Не удалось подключиться. "
                "Сначала сохраните профиль сети в настройках Windows."
            )

        return output or f"Команда подключения отправлена: {ssid}"

    if platform.system() == "Linux" and shutil.which("nmcli"):

        command = [
            "nmcli",
            "dev",
            "wifi",
            "connect",
            ssid
        ]

        if password:
            command += ["password", password]

        p = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=45
        )

        if p.returncode != 0:
            raise RuntimeError(
                p.stderr.strip() or p.stdout.strip()
            )

        return p.stdout.strip() or f"Подключено к {ssid}"

    raise RuntimeError("Подключение Wi-Fi не поддерживается.")


# =========================================================
# NMAP
# =========================================================

def nmap_scan(network: str) -> list[tuple[str, str]]:

    if not shutil.which("nmap"):
        raise RuntimeError(
            "Nmap не найден. Установите его и добавьте в PATH."
        )

    p = subprocess.run(
        [
            "nmap",
            "-sn",
            "-oG",
            "-",
            network
        ],
        capture_output=True,
        text=True,
        timeout=300
    )

    if p.returncode not in (0, 1):
        raise RuntimeError(p.stderr.strip() or "Ошибка Nmap")

    found = []

    for line in p.stdout.splitlines():

        if "Status: Up" not in line or "Host:" not in line:
            continue

        try:
            part = line.split("Host:", 1)[1].strip()
            ip = part.split()[0]

            name = (
                part.split("(", 1)[1].split(")", 1)[0]
                if "(" in part else ip
            )

            found.append((name or ip, ip))

        except IndexError:
            continue

    return found


# =========================================================
# SSH
# =========================================================

class SSHSession:

    def __init__(self, device: Device, parent):

        if paramiko is None:
            raise RuntimeError(
                "Нужен Paramiko: py -m pip install paramiko"
            )

        self.device = device
        self.client = paramiko.SSHClient()

        self.client.load_system_host_keys()

        # Для новых устройств пользователь должен подтвердить
        # доверие к SSH host key отдельно.
        self.client.set_missing_host_key_policy(
            paramiko.RejectPolicy()
        )

        username = simpledialog.askstring(
            "SSH login",
            f"SSH username для {device.name} ({device.ip}):",
            parent=parent
        )

        if not username:
            raise RuntimeError("Не указан логин.")

        password = simpledialog.askstring(
            "SSH password",
            "Пароль (пусто — использовать SSH-ключ):",
            show="*",
            parent=parent
        )

        self.client.connect(
            device.ip,
            port=device.ssh_port,
            username=username,
            password=password or None,
            timeout=8,
            look_for_keys=True,
            allow_agent=True
        )

    def exec(self, command: str, timeout=30):

        _, stdout, stderr = self.client.exec_command(
            command,
            timeout=timeout
        )

        out = stdout.read().decode(errors="replace")
        err = stderr.read().decode(errors="replace")

        return out, err, stdout.channel.recv_exit_status()

    def close(self):
        self.client.close()


# =========================================================
# TERMINAL
# =========================================================

class TerminalWindow(tk.Toplevel):

    def __init__(self, app, device):

        super().__init__(app.root)

        self.title(f"Terminal — {device.name}")
        self.geometry("850x520")

        self.session = None
        self.device = device

        self.output = tk.Text(
            self,
            bg="#111318",
            fg="#e6e6e6",
            insertbackground="white"
        )

        self.output.pack(fill="both", expand=True, padx=8, pady=8)

        bar = ttk.Frame(self)
        bar.pack(fill="x", padx=8, pady=(0, 8))

        self.entry = ttk.Entry(bar)
        self.entry.pack(side="left", fill="x", expand=True)

        ttk.Button(
            bar,
            text="Run",
            command=self.run_command
        ).pack(side="left", padx=5)

        self.entry.bind(
            "<Return>",
            lambda _e: self.run_command()
        )

        self.output.insert("end", "Connecting over SSH...\n")

        threading.Thread(
            target=self.connect,
            daemon=True
        ).start()

    def connect(self):

        try:
            self.session = SSHSession(self.device, self)

            self.write(
                "Connected. Commands run as authenticated SSH user.\n"
            )

        except Exception as e:
            self.write(f"Connection failed: {e}\n")

    def write(self, text):

        self.after(
            0,
            lambda: (
                self.output.insert("end", text),
                self.output.see("end")
            )
        )

    def run_command(self):

        command = self.entry.get().strip()
        self.entry.delete(0, "end")

        if not command or not self.session:
            return

        self.write(f"\n$ {command}\n")

        def worker():

            try:
                out, err, code = self.session.exec(
                    command,
                    timeout=120
                )

                self.write(
                    out + err + f"\n[exit {code}]\n"
                )

            except Exception as e:
                self.write(f"[error] {e}\n")

        threading.Thread(
            target=worker,
            daemon=True
        ).start()

    def destroy(self):

        if self.session:
            self.session.close()

        super().destroy()


# =========================================================
# FILE MANAGER
# =========================================================

class FileManagerWindow(tk.Toplevel):

    def __init__(self, app, device):

        super().__init__(app.root)

        self.title(f"Files — {device.name}")
        self.geometry("900x560")

        self.device = device
        self.session = None
        self.sftp = None

        self.path_var = tk.StringVar(value=".")

        top = ttk.Frame(self)
        top.pack(fill="x", padx=8, pady=8)

        ttk.Label(top, text="Remote path:").pack(side="left")

        ttk.Entry(
            top,
            textvariable=self.path_var
        ).pack(side="left", fill="x", expand=True, padx=6)

        ttk.Button(
            top,
            text="Open",
            command=self.refresh
        ).pack(side="left")

        self.listbox = tk.Listbox(self)
        self.listbox.pack(
            fill="both",
            expand=True,
            padx=8,
            pady=4
        )

        bottom = ttk.Frame(self)
        bottom.pack(fill="x", padx=8, pady=8)

        ttk.Button(
            bottom,
            text="Download selected",
            command=self.download
        ).pack(side="left")

        ttk.Button(
            bottom,
            text="Upload files",
            command=self.upload
        ).pack(side="left", padx=6)

        ttk.Button(
            bottom,
            text="Parent folder",
            command=self.parent_folder
        ).pack(side="left")

        self.listbox.bind(
            "<Double-Button-1>",
            self.open_selected
        )

        self.after(100, self.connect)

    def connect(self):

        try:
            self.session = SSHSession(self.device, self)
            self.sftp = self.session.client.open_sftp()
            self.refresh()

        except Exception as e:
            messagebox.showerror(
                "SFTP connection",
                str(e),
                parent=self
            )

    def refresh(self):

        if not self.sftp:
            return

        path = self.path_var.get().strip() or "."

        try:

            self.listbox.delete(0, "end")
            self.items = self.sftp.listdir_attr(path)

            for item in self.items:

                kind = (
                    "DIR "
                    if str(item.longname).startswith("d")
                    else "FILE"
                )

                self.listbox.insert(
                    "end",
                    f"{kind:4}  {item.filename:48} {item.st_size:>12} B"
                )

        except Exception as e:
            messagebox.showerror("SFTP", str(e), parent=self)

    def selected_item(self):

        selection = self.listbox.curselection()

        if not selection:
            return None

        return self.items[selection[0]]

    def open_selected(self, _event=None):

        item = self.selected_item()

        if item and str(item.longname).startswith("d"):

            import posixpath

            self.path_var.set(
                posixpath.join(
                    self.path_var.get(),
                    item.filename
                )
            )

            self.refresh()

    def parent_folder(self):

        import posixpath

        self.path_var.set(
            posixpath.dirname(
                self.path_var.get().rstrip("/")
            ) or "/"
        )

        self.refresh()

    def download(self):

        item = self.selected_item()

        if not item or str(item.longname).startswith("d"):
            return

        local = filedialog.asksaveasfilename(
            initialfile=item.filename,
            parent=self
        )

        if not local:
            return

        import posixpath

        remote = posixpath.join(
            self.path_var.get(),
            item.filename
        )

        try:

            self.sftp.get(remote, local)

            messagebox.showinfo(
                "SFTP",
                "Download complete.",
                parent=self
            )

        except Exception as e:
            messagebox.showerror("SFTP", str(e), parent=self)

    def upload(self):

        paths = filedialog.askopenfilenames(parent=self)

        if not paths:
            return

        import posixpath

        try:

            for local in paths:

                remote = posixpath.join(
                    self.path_var.get(),
                    os.path.basename(local)
                )

                self.sftp.put(local, remote)

            self.refresh()

            messagebox.showinfo(
                "SFTP",
                f"Uploaded {len(paths)} file(s).",
                parent=self
            )

        except Exception as e:
            messagebox.showerror("SFTP", str(e), parent=self)

    def destroy(self):

        try:

            if self.sftp:
                self.sftp.close()

            if self.session:
                self.session.close()

        finally:
            super().destroy()


# =========================================================
# MAIN APPLICATION
# =========================================================

class App:

    def __init__(self, root):

        self.root = root

        self.root.title("LAN Device Manager")
        self.root.geometry("1100x700")
        self.root.minsize(900, 550)

        self.devices = load_devices()
        self.available_networks = []

        self.build_ui()
        self.refresh_table()
        self.refresh_network_choices(show_errors=False)

    # -----------------------------------------------------

    def build_ui(self):

        style = ttk.Style()

        try:
            style.theme_use("clam")
        except tk.TclError:
            pass

        header = ttk.Frame(self.root, padding=12)
        header.pack(fill="x")

        ttk.Label(
            header,
            text="LAN DEVICE MANAGER",
            font=("Segoe UI", 17, "bold")
        ).pack(side="left")

        ttk.Button(
            header,
            text="Scan selected",
            command=self.scan
        ).pack(side="right")

        ttk.Button(
            header,
            text="Wi-Fi networks",
            command=self.show_wifi_networks
        ).pack(side="right", padx=6)

        ttk.Button(
            header,
            text="Refresh networks",
            command=self.refresh_network_choices
        ).pack(side="right", padx=6)

        ttk.Button(
            header,
            text="Add device",
            command=self.add_device
        ).pack(side="right", padx=6)

        # Network selector

        network_bar = ttk.Frame(
            self.root,
            padding=(12, 0, 12, 8)
        )

        network_bar.pack(fill="x")

        ttk.Label(
            network_bar,
            text="Networks to scan:"
        ).pack(side="left")

        self.network_choice = tk.StringVar(
            value="All active networks"
        )

        self.network_combo = ttk.Combobox(
            network_bar,
            textvariable=self.network_choice,
            state="readonly",
            width=55
        )

        self.network_combo.pack(
            side="left",
            padx=8,
            fill="x",
            expand=True
        )

        # Device table

        main = ttk.Frame(
            self.root,
            padding=(12, 0, 12, 8)
        )

        main.pack(fill="both", expand=True)

        columns = (
            "name",
            "type",
            "os",
            "ip",
            "status"
        )

        self.tree = ttk.Treeview(
            main,
            columns=columns,
            show="headings",
            selectmode="extended"
        )

        for col, title, width in [
            ("name", "NAME", 220),
            ("type", "TYPE", 100),
            ("os", "OS", 180),
            ("ip", "IP ADDRESS", 150),
            ("status", "STATUS", 150)
        ]:

            self.tree.heading(col, text=title)
            self.tree.column(
                col,
                width=width,
                anchor="w"
            )

        self.tree.pack(
            side="left",
            fill="both",
            expand=True
        )

        scroll = ttk.Scrollbar(
            main,
            orient="vertical",
            command=self.tree.yview
        )

        scroll.pack(side="right", fill="y")

        self.tree.configure(
            yscrollcommand=scroll.set
        )

        # Actions

        actions = ttk.LabelFrame(
            self.root,
            text="Actions for selected devices",
            padding=10
        )

        actions.pack(
            fill="x",
            padx=12,
            pady=(0, 12)
        )

        self.action = tk.StringVar(value="dolp")

        combo = ttk.Combobox(
            actions,
            textvariable=self.action,
            state="readonly",
            width=18,
            values=[
                "off",
                "dolp",
                "vfrev",
                "dd",
                "files",
                "ssh",
                "sll"
            ]
        )

        combo.pack(side="left")

        ttk.Button(
            actions,
            text="Execute",
            command=self.execute
        ).pack(side="left", padx=8)

        ttk.Button(
            actions,
            text="Set status",
            command=self.set_status
        ).pack(side="left")

        ttk.Label(
            actions,
            text="DD uses configured remote desktop software."
        ).pack(side="left", padx=10)

        footer = ttk.Label(
            self.root,
            text=(
                "100 OFFLINE  ·  "
                "200 DAMAGED (manual)  ·  "
                "300 ONLINE  ·  "
                "400 DISCONNECTED"
            ),
            padding=(12, 0, 12, 8)
        )

        footer.pack(fill="x")

    # -----------------------------------------------------
    # NETWORK SELECTOR
    # -----------------------------------------------------

    def refresh_network_choices(self, show_errors=True):

        try:

            self.available_networks = discover_networks()

            values = ["All active networks"]

            for iface, cidr in self.available_networks:
                values.append(f"{iface} — {cidr}")

            self.network_combo["values"] = values

            if self.network_choice.get() not in values:
                self.network_choice.set(values[0])

            if not self.available_networks and show_errors:

                messagebox.showwarning(
                    "Networks",
                    "Не найдено активных IPv4-интерфейсов.",
                    parent=self.root
                )

        except Exception as e:

            self.available_networks = []

            self.network_combo["values"] = [
                "All active networks"
            ]

            self.network_choice.set("All active networks")

            if show_errors:
                messagebox.showerror(
                    "Network discovery",
                    str(e),
                    parent=self.root
                )

    # -----------------------------------------------------
    # WI-FI WINDOW
    # -----------------------------------------------------

    def show_wifi_networks(self):

        win = tk.Toplevel(self.root)

        win.title("Available Wi-Fi networks")
        win.geometry("540x430")

        ttk.Label(
            win,
            text=(
                "Выберите Wi-Fi-сеть. "
                "Чтобы сканировать её устройства, "
                "сначала подключитесь к ней."
            ),
            wraplength=500
        ).pack(fill="x", padx=12, pady=10)

        listing = tk.Listbox(
            win,
            selectmode="browse"
        )

        listing.pack(
            fill="both",
            expand=True,
            padx=12,
            pady=6
        )

        status = tk.StringVar(
            value="Получение списка сетей..."
        )

        ttk.Label(
            win,
            textvariable=status,
            wraplength=500
        ).pack(fill="x", padx=12, pady=4)

        def refresh():

            try:

                ssids = discover_wifi_networks()

                listing.delete(0, "end")

                for ssid in ssids:
                    listing.insert("end", ssid)

                status.set(
                    f"Найдено Wi-Fi сетей: {len(ssids)}"
                )

            except Exception as e:

                messagebox.showerror(
                    "Wi-Fi scan",
                    str(e),
                    parent=win
                )

        def connect_selected():

            selection = listing.curselection()

            if not selection:

                messagebox.showwarning(
                    "Wi-Fi",
                    "Сначала выберите сеть.",
                    parent=win
                )

                return

            ssid = listing.get(selection[0])

            password = None

            if platform.system() == "Linux":

                password = simpledialog.askstring(
                    "Wi-Fi password",
                    f"Пароль для {ssid}:",
                    show="*",
                    parent=win
                )

            try:

                result = connect_wifi(
                    ssid,
                    password
                )

                messagebox.showinfo(
                    "Wi-Fi",
                    result
                    + "\n\nПосле подключения обновите список сетевых "
                    "интерфейсов и запустите сканирование.",
                    parent=win
                )

                self.root.after(
                    3000,
                    self.refresh_network_choices
                )

            except Exception as e:

                messagebox.showerror(
                    "Wi-Fi connection",
                    str(e),
                    parent=win
                )

        buttons = ttk.Frame(win)
        buttons.pack(fill="x", padx=12, pady=10)

        ttk.Button(
            buttons,
            text="Refresh list",
            command=refresh
        ).pack(side="left")

        ttk.Button(
            buttons,
            text="Connect",
            command=connect_selected
        ).pack(side="left", padx=8)

        refresh()

    # -----------------------------------------------------
    # DEVICE TABLE
    # -----------------------------------------------------

    def refresh_table(self):

        self.tree.delete(
            *self.tree.get_children()
        )

        for i, d in enumerate(self.devices):

            self.tree.insert(
                "",
                "end",
                iid=str(i),
                values=(
                    d.name,
                    d.device_type,
                    d.os_name,
                    d.ip,
                    f"{d.status} — "
                    f"{STATUS_NAMES.get(d.status, 'UNKNOWN')}"
                )
            )

    def selected(self):

        result = []

        for iid in self.tree.selection():

            try:
                result.append(
                    self.devices[int(iid)]
                )

            except (ValueError, IndexError):
                pass

        return result

    # -----------------------------------------------------
    # NETWORK SCAN
    # -----------------------------------------------------

    def scan(self):

        try:
            networks = discover_networks()

        except Exception as e:

            messagebox.showerror(
                "Network discovery",
                str(e),
                parent=self.root
            )

            return

        if not networks:

            messagebox.showwarning(
                "Network scan",
                "Нет активных IPv4-сетей.",
                parent=self.root
            )

            return

        choice = self.network_choice.get()

        if choice == "All active networks":

            selected_networks = networks

        else:

            selected_networks = [
                item
                for item in networks
                if f"{item[0]} — {item[1]}" == choice
            ]

            if not selected_networks:

                messagebox.showwarning(
                    "Network scan",
                    "Сеть больше не активна. "
                    "Обновите список сетей.",
                    parent=self.root
                )

                return

        # Удаляем дубликаты CIDR.

        unique_networks = list(
            dict.fromkeys(
                cidr for _, cidr in selected_networks
            )
        )

        labels = ", ".join(unique_networks)

        if not messagebox.askyesno(
            "Confirm scan",
            f"Просканировать следующие подсети?\n\n{labels}",
            parent=self.root
        ):
            return

        def worker():

            try:

                all_found = {}
                errors = []

                for network in unique_networks:

                    try:

                        found = nmap_scan(network)

                        for name, ip in found:
                            all_found[ip] = name

                    except Exception as scan_error:

                        errors.append(
                            f"{network}: {scan_error}"
                        )

                now = time.time()

                by_ip = {
                    d.ip: d
                    for d in self.devices
                }

                for ip, name in all_found.items():

                    if ip in by_ip:

                        by_ip[ip].status = 300
                        by_ip[ip].last_seen = now

                        if by_ip[ip].name in (
                            "",
                            "Unknown",
                            ip
                        ):
                            by_ip[ip].name = name

                    else:

                        self.devices.append(
                            Device(
                                name=name,
                                ip=ip,
                                status=300,
                                last_seen=now
                            )
                        )

                # Меняем статус только устройств,
                # адреса которых входят в просканированные подсети.

                scanned_nets = [
                    ipaddress.ip_network(
                        x,
                        strict=False
                    )
                    for x in unique_networks
                ]

                for device in self.devices:

                    try:
                        addr = ipaddress.ip_address(
                            device.ip
                        )
                    except ValueError:
                        continue

                    belongs_to_scan = any(
                        addr in net
                        for net in scanned_nets
                    )

                    if (
                        belongs_to_scan
                        and device.ip not in all_found
                        and device.status == 300
                    ):
                        device.status = 400

                save_devices(self.devices)

                self.root.after(
                    0,
                    self.refresh_table
                )

                summary = (
                    f"Найдено устройств: {len(all_found)}\n"
                    f"Просканировано: {labels}"
                )

                if errors:
                    summary += (
                        "\n\nОшибки:\n"
                        + "\n".join(errors)
                    )

                self.root.after(
                    0,
                    lambda msg=summary: messagebox.showinfo(
                        "Scan complete",
                        msg,
                        parent=self.root
                    )
                )

            except Exception as e:

                err = str(e)

                self.root.after(
                    0,
                    lambda msg=err: messagebox.showerror(
                        "Scan error",
                        msg,
                        parent=self.root
                    )
                )

        threading.Thread(
            target=worker,
            daemon=True
        ).start()

    # -----------------------------------------------------
    # ADD DEVICE
    # -----------------------------------------------------

    def add_device(self):

        name = simpledialog.askstring(
            "Add device",
            "Device name:",
            parent=self.root
        )

        if not name:
            return

        ip = simpledialog.askstring(
            "Add device",
            "IP address:",
            parent=self.root
        )

        if not ip:
            return

        try:
            ipaddress.ip_address(ip)
        except ValueError:

            messagebox.showerror(
                "Invalid address",
                "Некорректный IP-адрес.",
                parent=self.root
            )

            return

        self.devices.append(
            Device(
                name=name,
                ip=ip,
                status=400
            )
        )

        save_devices(self.devices)
        self.refresh_table()

    # -----------------------------------------------------
    # STATUS
    # -----------------------------------------------------

    def set_status(self):

        selected = self.selected()

        if not selected:

            messagebox.showwarning(
                "Select devices",
                "Выберите устройства."
            )

            return

        code = simpledialog.askinteger(
            "Set status",
            "100=OFFLINE\n"
            "200=DAMAGED\n"
            "300=ONLINE\n"
            "400=DISCONNECTED",
            parent=self.root
        )

        if code not in STATUS_NAMES:
            return

        for device in selected:
            device.status = code

        save_devices(self.devices)
        self.refresh_table()

    # -----------------------------------------------------
    # ACTIONS
    # -----------------------------------------------------

    def execute(self):

        selected = self.selected()

        if not selected:

            messagebox.showwarning(
                "Select devices",
                "Выберите одно или несколько устройств."
            )

            return

        action = self.action.get()

        for device in selected:

            try:

                if action == "off":
                    self.shutdown(device)

                elif action == "dolp":
                    self.diagnostics(device)

                elif action == "vfrev":
                    self.stress(device)

                elif action == "dd":
                    self.desktop(device)

                elif action == "files":
                    FileManagerWindow(self, device)

                elif action in ("ssh", "sll"):
                    TerminalWindow(self, device)

            except Exception as e:

                messagebox.showerror(
                    f"{device.name}: {action}",
                    str(e),
                    parent=self.root
                )

    # -----------------------------------------------------
    # OFF
    # -----------------------------------------------------

    def shutdown(self, device):

        if not messagebox.askyesno(
            "Confirm shutdown",
            f"Выключить {device.name} ({device.ip})?",
            parent=self.root
        ):
            return

        session = SSHSession(
            device,
            self.root
        )

        try:

            command = (
                "shutdown /s /t 0"
                if "windows" in device.os_name.lower()
                else "sudo -n shutdown -h now"
            )

            out, err, code = session.exec(
                command,
                timeout=10
            )

            if code:

                messagebox.showwarning(
                    "Shutdown",
                    err or out or
                    "Команда не выполнена. "
                    "Проверьте права пользователя.",
                    parent=self.root
                )

        finally:
            session.close()

    # -----------------------------------------------------
    # DOLP
    # -----------------------------------------------------

    def diagnostics(self, device):

        session = SSHSession(
            device,
            self.root
        )

        try:

            commands = [
                ("SYSTEM", "uname -a 2>/dev/null || ver"),
                ("UPTIME", "uptime 2>/dev/null"),
                ("CPU/RAM", "top -bn1 | head -5; free -h 2>/dev/null"),
                ("IPv4", "ip -4 addr 2>/dev/null || ipconfig"),
                ("IPv6", "ip -6 addr 2>/dev/null"),
                ("WIFI", "nmcli -t -f active,ssid dev wifi 2>/dev/null || netsh wlan show interfaces"),
                ("DISKS", "df -h 2>/dev/null")
            ]

            chunks = []

            for label, command in commands:

                out, err, _ = session.exec(command)

                chunks.append(
                    f"===== {label} =====\n"
                    f"{out or err}"
                )

            self.show_text(
                f"Diagnostics — {device.name}",
                "\n\n".join(chunks)
            )

        finally:
            session.close()

    # -----------------------------------------------------
    # VFREV
    # -----------------------------------------------------

    def stress(self, device):

        seconds = simpledialog.askinteger(
            "VFREV CPU test",
            "Duration in seconds (1–30):",
            minvalue=1,
            maxvalue=30,
            parent=self.root
        )

        if seconds is None:
            return

        if not messagebox.askyesno(
            "Confirm load test",
            f"Запустить ограниченный CPU-тест на "
            f"{device.name} на {seconds} секунд?",
            parent=self.root
        ):
            return

        session = SSHSession(
            device,
            self.root
        )

        try:

            command = (
                f"stress-ng --cpu 1 "
                f"--cpu-load 50 "
                f"--timeout {seconds}s "
                f"--metrics-brief"
            )

            out, err, code = session.exec(
                command,
                timeout=seconds + 15
            )

            self.show_text(
                f"VFREV — {device.name}",
                out or err or f"Exit code: {code}"
            )

        finally:
            session.close()

    # -----------------------------------------------------
    # DD
    # -----------------------------------------------------

    def desktop(self, device):

        candidates = []

        if platform.system() == "Windows":

            candidates += [
                (
                    shutil.which("rustdesk")
                    or r"C:\Program Files\RustDesk\rustdesk.exe",
                    "rustdesk"
                ),
                (
                    shutil.which("mstsc"),
                    "rdp"
                )
            ]

        else:

            candidates += [
                (shutil.which("rustdesk"), "rustdesk"),
                (shutil.which("remmina"), "remmina"),
                (shutil.which("vncviewer"), "vnc")
            ]

        for executable, kind in candidates:

            if not executable:
                continue

            if not (
                os.path.exists(executable)
                or shutil.which(executable)
            ):
                continue

            if kind == "rustdesk":

                peer = device.desktop_id or simpledialog.askstring(
                    "RustDesk peer ID",
                    f"RustDesk ID для {device.name}:",
                    parent=self.root
                )

                if not peer:
                    return

                subprocess.Popen([
                    executable,
                    "--connect",
                    peer
                ])

            elif kind == "rdp":

                subprocess.Popen([
                    executable,
                    f"/v:{device.ip}"
                ])

            elif kind == "remmina":

                subprocess.Popen([
                    executable,
                    "-c",
                    f"rdp://{device.ip}"
                ])

            else:

                subprocess.Popen([
                    executable,
                    device.ip
                ])

            return

        messagebox.showinfo(
            "Remote desktop",
            "Установите и настройте RustDesk на обоих устройствах "
            "или включите RDP/VNC на целевом устройстве.\n\n"
            "20–30 FPS зависят от сети, кодека и оборудования.",
            parent=self.root
        )

    # -----------------------------------------------------
    # TEXT WINDOW
    # -----------------------------------------------------

    def show_text(self, title, content):

        win = tk.Toplevel(self.root)

        win.title(title)
        win.geometry("850x550")

        box = tk.Text(
            win,
            wrap="word"
        )

        box.pack(
            fill="both",
            expand=True
        )

        box.insert("1.0", content)
        box.configure(state="disabled")


# =========================================================
# ENTRY POINT
# =========================================================

def main():

    root = tk.Tk()

    App(root)

    root.mainloop()


if __name__ == "__main__":
    main()
