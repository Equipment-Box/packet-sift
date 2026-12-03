"""Windows desktop entry point for the local traffic monitor."""

from datetime import datetime
from pathlib import Path
import argparse
import ipaddress
import json
from collections import Counter
import os
import queue
import re
import shutil
import sqlite3
import subprocess
import sys
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from tkinter.scrolledtext import ScrolledText
from session_report import render

import capture
import evidence
import online
import local_ai
import conversations


BASE = Path(__file__).resolve().parent


def get_interfaces():
    result = subprocess.run([capture.find_dumpcap(), "-D"], capture_output=True,
                            creationflags=subprocess.CREATE_NO_WINDOW, timeout=20, check=True)
    text = result.stdout.decode("utf-8", errors="replace")
    devices = {}
    for line in text.splitlines():
        match = re.match(r"^\d+\.\s+(\S+)\s*(?:\((.*)\))?$", line)
        if match:
            device, label = match.groups()
            devices[f"{label or device}  [{len(devices) + 1}]"] = device
    return devices


def snapshot():
    rows = []
    db_path = evidence.STORE / "index.sqlite3"
    if db_path.exists():
        db = sqlite3.connect(db_path.as_uri() + "?mode=ro", uri=True, timeout=1)
        try:
            rows = db.execute("SELECT id,epoch,rule,src,dst,frame,digest FROM hits "
                              "ORDER BY id DESC LIMIT 100").fetchall()
        finally:
            db.close()
    size = sum(p.stat().st_size for p in evidence.STORE.glob("*.capture"))
    free = shutil.disk_usage(BASE).free
    return rows, f"证据归档 {size / 1048576:.1f} MiB    ·    磁盘可用 {free / 1073741824:.1f} GiB"


def capture_worker(arguments, stop, events):
    # A private hidden console allows CTRL_BREAK to reach only our dumpcap group.
    startup = subprocess.STARTUPINFO()
    startup.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    python = Path(sys.executable).with_name("python.exe")
    env = dict(os.environ, PYTHONIOENCODING="utf-8")
    with subprocess.Popen([python, "-u", BASE / "capture.py", "start", *arguments, "--controlled"],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          startupinfo=startup, creationflags=subprocess.CREATE_NEW_CONSOLE,
                          env=env) as proc:
        def send_stop():
            stop.wait()
            if proc.poll() is None:
                try:
                    proc.stdin.write(b"stop\n")
                    proc.stdin.flush()
                except (OSError, ValueError):
                    pass
        threading.Thread(target=send_stop, daemon=True).start()
        last = ""
        error_lines = []
        def read_diagnostics():
            for raw in proc.stderr:
                line = raw.decode("utf-8", errors="replace").strip()
                if "Capturing on" in line:
                    events.put(("active", None))
                elif line and not line.startswith(("Packets", "File:")):
                    error_lines.append(line[-500:])
                    del error_lines[:-4]
        diagnostics = threading.Thread(target=read_diagnostics, daemon=True)
        diagnostics.start()
        for raw in proc.stdout:
            line = raw.decode("utf-8", errors="replace").strip()
            if line:
                last = line
            if line.startswith("Session:"):
                events.put(("session", line[8:].strip()))
            if line.startswith("SessionEvent "):
                events.put(("journal", json.loads(line[13:])))
                continue
        code = proc.wait()
        diagnostics.join()
        stop.set()
    return code, "\n".join(error_lines) or last


from ui_language import DisplayVar, translate

class Monitor:
    def tr(self, text):
        return translate(text, self.english)

    def toggle_language(self):
        self.english = not self.english
        index = self.duration.current()
        durations = ("75 秒", "1 小时", "8 小时", "24 小时", "48 小时")
        self.duration.configure(values=[self.tr(t) for t in durations])
        self.duration.current(index)
        for widget, label in self.labels:
            widget.configure(text=self.tr(label))
        self.reload.configure(text=self.tr("刷新网卡" if self.devices else "加载网卡"))
        for name in self.tree["columns"]:
            self.tree.heading(name, text=self.tr(name))
        for var in (self.status, self.disk, self.progress, self.summary):
            var.set(var.source)
        self.language_button.configure(text="中文" if self.english else "English")

    def __init__(self, root):
        self.root = root
        self.english = False
        root.title("PacketSift")
        root.geometry("960x540")
        root.minsize(730, 430)
        self.events = queue.Queue()
        self.devices = {}
        self.stop_event = None
        self.closing = False
        self.pending = False
        self.refreshing = False
        self.session = ""
        self.data = None
        self.counts = Counter()
        self.stop_reason = ""
        self.api_settings = ("https://api.openai.com/v1/chat/completions", os.getenv("OPENAI_MODEL", "gpt-4o-mini"))
        area = ttk.Frame(root, padding=16)
        area.pack(fill="both", expand=True)
        area.columnconfigure(1, weight=1)
        area.rowconfigure(5, weight=1)
        ttk.Label(area, text="采集网卡").grid(row=0, column=0, sticky="w")
        self.nic = ttk.Combobox(area, state="readonly", width=32)
        self.nic.grid(row=0, column=1, sticky="ew", padx=8)
        self.reload = ttk.Button(area, text="加载网卡", command=self.interfaces)
        self.reload.grid(row=0, column=2)
        ttk.Label(area, text="时长").grid(row=0, column=3, padx=(12, 0))
        self.duration = ttk.Combobox(area, values=["75 秒", "1 小时", "8 小时", "24 小时", "48 小时"],
                                     state="readonly", width=10)
        self.duration.current(0)
        self.duration.grid(row=0, column=4)
        rules = ttk.Frame(area)
        rules.grid(row=1, column=0, columnspan=5, sticky="ew", pady=12)
        ttk.Label(rules, text="IP 地址").pack(side="left")
        self.ip = ttk.Entry(rules, width=22)
        self.ip.pack(side="left", padx=(5, 12))
        ttk.Label(rules, text="DNS 查询域名").pack(side="left")
        self.domain = ttk.Entry(rules, width=22)
        self.domain.pack(side="left", padx=(5, 12))
        self.errors = tk.BooleanVar(value=True)
        self.check = ttk.Checkbutton(rules, text="DNS 错误响应", variable=self.errors)
        self.check.pack(side="left")
        ttk.Label(rules, text="归档停止线 (GiB)").pack(side="left", padx=(12, 3))
        self.quota = ttk.Combobox(rules, values=(1, 2, 4, 8, 16, 32), width=4, state="readonly")
        self.quota.set("4")
        self.quota.pack(side="left")
        bar = ttk.Frame(area)
        bar.grid(row=2, column=0, columnspan=5, sticky="ew")
        self.start_button = ttk.Button(bar, text="开始监控", command=self.start, state="disabled")
        self.start_button.pack(side="left")
        self.stop_button = ttk.Button(bar, text="停止", command=self.stop, state="disabled")
        self.stop_button.pack(side="left", padx=6)
        self.status = DisplayVar(self, value="准备采集时请点击“加载网卡”")
        ttk.Label(bar, textvariable=self.status).pack(side="left", padx=8)
        self.disk = DisplayVar(self)
        ttk.Label(bar, textvariable=self.disk).pack(side="right")
        self.summary = DisplayVar(self, value="命中任一规则就归档该分段。清空所有条件可仅抓包。")
        ttk.Label(area, textvariable=self.summary).grid(
            row=3, column=0, columnspan=5, sticky="w", pady=(7, 0))
        self.progress = DisplayVar(self, value="最近写入的 100 条命中（含历史会话） · 双击查看原始帧")
        ttk.Label(area, textvariable=self.progress).grid(
            row=4, column=0, columnspan=5, sticky="w", pady=(16, 6))
        table = ttk.Frame(area)
        table.grid(row=5, column=0, columnspan=5, sticky="nsew")
        columns = ["编号", "本地时间", "规则", "源地址", "目的地址", "帧号"]
        self.tree = ttk.Treeview(table, columns=columns, show="headings", selectmode="extended")
        scroll = ttk.Scrollbar(table, command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.tree.pack(side="left", fill="both", expand=True)
        for name, width in zip(columns, [50, 150, 180, 145, 145, 60]):
            self.tree.heading(name, text=name)
            self.tree.column(name, width=width, minwidth=42)
        self.tree.bind("<Double-1>", self.open_hit)
        self.tree.bind("<Return>", self.open_hit)
        self.folder = ttk.Button(area, text="打开本次抓包目录", state="disabled", command=self.open_folder)
        self.folder.grid(row=6, column=0, columnspan=2, sticky="w", pady=(8, 0))
        ttk.Button(area, text="删除选中记录", command=self.delete_hits).grid(row=6, column=2)
        self.api_button = ttk.Button(area, text="在线解释选中记录", command=self.api_dialog)
        self.api_button.grid(row=6, column=3, columnspan=2, sticky="e")
        ttk.Button(area, text="查看会话摘要…", command=self.show_summary).grid(
            row=7, column=0, columnspan=2, sticky="w", pady=(4, 0))
        self.local_button = ttk.Button(area, text="帧证据与本地解释", command=self.local_card)
        self.local_button.grid(row=7, column=3, columnspan=2, sticky="e")
        ttk.Button(area, text="离线连接报告…", command=self.show_flows).grid(row=7, column=2)
        self.labels = []
        def collect(parent):
            for child in parent.winfo_children():
                if isinstance(child, (ttk.Label, ttk.Button, ttk.Checkbutton)) and child.cget("text") and not child.cget("textvariable"):
                    self.labels.append((child, child.cget("text")))
                collect(child)
        collect(area)
        self.language_button = ttk.Button(area, text="English", command=self.toggle_language)
        self.language_button.grid(row=0, column=5, padx=4)
        root.protocol("WM_DELETE_WINDOW", self.close)
        self.refresh()
        self.poll()

    def background(self, tag, function):
        def work():
            try:
                result = function()
                self.events.put((tag, result))
            except Exception as error:
                self.events.put((tag + "_error", str(error)))
        threading.Thread(target=work, daemon=True).start()

    def interfaces(self):
        self.refreshing = True
        self.status.set("正在读取网卡…")
        self.reload.state(["disabled"])
        self.start_button.state(["disabled"])
        self.background("devices", get_interfaces)

    def refresh(self):
        if not self.pending:
            self.pending = True
            self.background("snapshot", snapshot)
        self.root.after(4000, self.refresh)

    def start(self):
        if self.stop_event or self.nic.get() not in self.devices:
            return
        seconds = (75, 3600, 28800, 86400, 172800)[self.duration.current()]
        args = [self.devices[self.nic.get()], "--seconds", str(seconds)]
        try:
            if self.ip.get().strip():
                args.extend(["--ip", str(ipaddress.ip_address(self.ip.get().strip()))])
            if self.domain.get().strip():
                args.extend(["--domain", evidence.domain_name(self.domain.get().strip())])
        except (ValueError, argparse.ArgumentTypeError) as error:
            messagebox.showerror(self.tr("请检查筛选条件"), self.tr(str(error)))
            return
        if self.errors.get():
            args.append("--dns-errors")
        self.completed_segments = 0
        self.failed_segments = 0
        self.capture_exit_code = None
        self.counts.clear()
        self.stop_reason = ""
        self.progress.set("等待第一个完整分段 · 下方含历史记录")
        self.summary.set("等待第一个分段完成" if len(args) > 3 else "本次仅抓包")
        args.extend(["--archive-stop-gib", self.quota.get()])
        stop = self.stop_event = threading.Event()
        for item in (self.nic, self.duration, self.ip, self.domain, self.check, self.quota, self.reload, self.start_button):
            item.state(["disabled"])
        self.stop_button.state(["!disabled"])
        self.session = ""
        self.folder.state(["disabled"])
        self.status.set("正在启动…")
        self.background("finished", lambda: capture_worker(args, stop, self.events))

    def stop(self):
        if self.stop_event:
            self.stop_event.set()
            self.stop_button.state(["disabled"])
            self.status.set("正在停止并处理最后一个分段…")

    def close(self):
        if self.stop_event:
            self.closing = True
            self.stop()
        else:
            self.root.destroy()

    def open_hit(self, event):
        row = self.tree.identify_row(event.y) if event.keysym != "Return" else self.tree.focus()
        if row:
            try:
                path, frame = evidence.locate(evidence.STORE, int(row))
                gui = Path(capture.find_dumpcap()).with_name("Wireshark.exe")
                subprocess.Popen([gui, "-r", str(path), "-g", str(frame)])
            except (OSError, ValueError, sqlite3.Error) as error:
                messagebox.showerror(self.tr("打开证据失败"), self.tr(str(error)))

    def open_folder(self):
        try:
            os.startfile(self.session)
        except OSError as error:
            messagebox.showerror(self.tr("抓包目录不可用"), self.tr(str(error)))

    def show_summary(self):
        file = filedialog.askopenfilename(parent=self.root, title=self.tr("选择会话日志"),
            initialdir=self.session or str(BASE / "captures"), filetypes=[(self.tr("会话日志"), "session.jsonl")])
        if file:
            self.background("report", lambda: render(Path(file).parent))

    def show_flows(self):
        file = filedialog.askopenfilename(parent=self.root, title=self.tr("选择离线抓包"),
            filetypes=[(self.tr("抓包文件"), "*.pcap *.pcapng *.cap *.trace *.capture"), (self.tr("所有文件"), "*.*")])
        if file:
            self.background("flows", lambda: conversations.report(file, Path(capture.find_dumpcap()).with_name("tshark.exe")))

    def selected_rows(self):
        ids = set(self.tree.selection())
        return [row for row in self.data or [] if str(row[0]) in ids]

    def local_card(self):
        rows = self.selected_rows()
        if len(rows) != 1:
            messagebox.showinfo(self.tr("帧证据"), self.tr("请先选中一条记录。"))
            return
        def prepare():
            tshark = Path(capture.find_dumpcap()).with_name("tshark.exe")
            card = local_ai.evidence_card(rows[0], evidence.STORE, tshark)
            try:
                names = local_ai.models()
                notice = "" if names else "未找到可用的本地模型。"
            except (ValueError, KeyError, TypeError) as exc:
                names, notice = [], str(exc)
            return card, names, notice
        self.local_button.state(["disabled"])
        self.background("card", prepare)

    def show_card(self, card, names, notice):
        dialog = tk.Toplevel(self.root)
        dialog.title(self.tr("原始帧字段 · 本地解释"))
        dialog.transient(self.root)
        panel = ttk.Frame(dialog, padding=12)
        panel.pack(fill="both", expand=True)
        box = ScrolledText(panel, width=76, height=15, wrap="word")
        box.pack(fill="both", expand=True)
        box.insert("1.0", json.dumps({self.tr(k): v for k, v in card.items()}, ensure_ascii=False, indent=2))
        box.configure(state="disabled")
        if notice:
            ttk.Label(panel, text=self.tr(notice)).pack(anchor="w", pady=6)
        if names:
            choice = ttk.Combobox(panel, values=names, state="readonly", width=42)
            choice.current(0)
            choice.pack(side="left", pady=6)
            def generate():
                model = choice.get()
                dialog.destroy()
                self.local_button.state(["disabled"])
                self.background("local_answer", lambda: local_ai.explain(model, card, self.english))
            ttk.Button(panel, text=self.tr("使用所选本地模型解释"), command=generate).pack(side="right")

    def delete_hits(self):
        rows = self.selected_rows()
        if not rows:
            messagebox.showinfo(self.tr("删除记录"), self.tr("请在列表中选择记录，可按 Ctrl 或 Shift 多选。"))
            return
        if not messagebox.askyesno(self.tr("确认删除"), self.tr(f"永久删除选中的 {len(rows)} 条记录？最后一条引用删除后也会清理对应的证据归档。原始抓包仍保存在 captures。")):
            return
        records = [(r[0], r[6], r[5], r[2]) for r in rows]
        self.background("deleted", lambda: evidence.remove_hits(evidence.STORE, records))

    def api_dialog(self):
        rows = self.selected_rows()
        if len(rows) != 1:
            messagebox.showinfo(self.tr("在线解释"), self.tr("请先选中一条记录。"))
            return
        fields = online.summary(rows[0])
        dialog = tk.Toplevel(self.root)
        dialog.title(self.tr("在线解释 · 发送前预览"))
        dialog.transient(self.root)
        dialog.grab_set()
        panel = ttk.Frame(dialog, padding=14)
        panel.pack()
        entries = []
        for i, (label, initial) in enumerate(zip(("完整 HTTPS 接口", "模型名", "API Key"),
                (*self.api_settings, ""))):
            ttk.Label(panel, text=self.tr(label)).grid(row=i, column=0, sticky="w")
            entry = ttk.Entry(panel, width=52, show="*" if i == 2 else "")
            entry.grid(row=i, column=1, pady=3)
            entry.insert(0, initial)
            entries.append(entry)
        ttk.Label(panel, text=self.tr("发送以下摘要及解释指令。密钥仅用于本次请求。")).grid(row=3, columnspan=2, pady=6)
        ttk.Label(panel, text=self.tr(json.dumps(fields, ensure_ascii=False, indent=2))).grid(row=4, columnspan=2, sticky="w")

        def send():
            endpoint, model, key = [entry.get().strip() for entry in entries]
            if not key and endpoint == "https://api.openai.com/v1/chat/completions":
                key = os.getenv("OPENAI_API_KEY", "").strip()
            if not key:
                messagebox.showinfo(self.tr("缺少 API Key"), self.tr("请输入此服务的密钥。OpenAI 官方地址也可读取 OPENAI_API_KEY。"), parent=dialog)
                return
            self.api_settings = endpoint, model
            self.api_button.state(["disabled"])
            dialog.destroy()
            self.background("answer", lambda: online.explain(endpoint, model, key, fields, self.english))
        ttk.Button(panel, text=self.tr("确认发送并解释"), command=send).grid(row=5, columnspan=2, pady=8)

    def poll(self):
        while not self.events.empty():
            tag, value = self.events.get()
            if tag.startswith("devices"):
                self.refreshing = False
                self.reload.state(["!disabled"])
                self.devices = value if tag == "devices" else {}
                self.nic.configure(values=list(self.devices))
                self.nic.set(next((n for n in self.devices if re.search(r"WLAN|Wi-Fi|无线", n, re.I)),
                                  next(iter(self.devices), "")))
                if self.devices:
                    self.reload.configure(text=self.tr("刷新网卡"))
                    self.status.set("就绪")
                    self.start_button.state(["!disabled"])
                else:
                    self.status.set("未找到接口，请刷新或检查 Npcap")
                    if tag == "devices_error":
                        messagebox.showerror(self.tr("读取网卡失败"), self.tr(value))
            elif tag.startswith("snapshot"):
                self.pending = False
                if tag == "snapshot_error":
                    self.disk.set("索引或磁盘暂时不可读")
                    continue
                rows, usage = value
                self.disk.set(usage)
                if rows != self.data:
                    self.data = rows
                    selection = self.tree.selection()
                    self.tree.delete(*self.tree.get_children())
                    for hit, epoch, rule, src, dst, frame, _ in rows:
                        stamp = datetime.fromtimestamp(float(epoch)).strftime("%m-%d %H:%M:%S")
                        self.tree.insert("", "end", iid=str(hit), values=(hit, stamp, rule, src, dst, frame))
                    retained = [item for item in selection if self.tree.exists(item)]
                    if retained:
                        self.tree.focus(retained[0])
                        self.tree.selection_set(retained)
            elif tag == "journal":
                if value["event"] == "start":
                    self.counts = Counter(dict.fromkeys(value["rules"], 0))
                    if self.counts:
                        self.summary.set("等待首段分析 · " + ", ".join(self.counts))
                elif value["event"] == "segment":
                    self.counts.update(value["counts"])
                    if self.counts:
                        self.summary.set("已分析分段的规则命中数 · " + "    ".join(
                            f"{rule}: {n}" for rule, n in self.counts.items()))
                    self.completed_segments += 1
                    self.progress.set(f"最近完成 {value['time'][11:19]}  ·  {value['file']}  ·  下方含历史记录")
                elif value["event"] == "stop_requested":
                    self.stop_reason = value["reason"]
                    self.status.set("正在停止：" + self.stop_reason)
                elif value["event"] == "segment_error":
                    self.failed_segments += 1
                    self.status.set("分段处理失败，已记录")
                elif value["event"] == "observation_gap":
                    self.status.set(f"监控检查曾间隔 {value['seconds']} 秒")
                elif value["event"] == "quality":
                    self.capture_exit_code = value.get("capture_exit_code")
                    def display(field):
                        number = value.get(field)
                        return "未知" if number is None else str(number)
                    self.progress.set(
                        f"接收 {display('received')} 包 · 丢弃 {display('dropped')} 包 · "
                        f"待处理队列峰值 {display('peak_waiting_segments')} 段 · "
                        f"采集后端采样峰值 CPU {display('peak_sampled_cpu_percent')}% / "
                        f"内存 {display('peak_sampled_working_set_mib')} MiB")
            elif tag.startswith("card"):
                self.local_button.state(["!disabled"])
                if tag == "card":
                    self.show_card(*value)
                else:
                    messagebox.showerror(self.tr("帧证据读取失败"), self.tr(value))
            elif tag.startswith("local_answer"):
                self.local_button.state(["!disabled"])
                if tag == "local_answer":
                    messagebox.showinfo(self.tr("本地模型解释 · 引用编号已核对"), self.tr(value))
                else:
                    messagebox.showerror(self.tr("本地解释未完成"), self.tr(value))
            elif tag in ("report", "flows"):
                dialog = tk.Toplevel(self.root)
                dialog.title(self.tr("离线连接报告" if tag == "flows" else "本机会话摘要"))
                box = ScrolledText(dialog, width=84, height=25, wrap="word", padx=10, pady=8)
                box.pack(fill="both", expand=True)
                box.insert("1.0", self.tr(value))
                box.configure(state="disabled")
            elif tag in ("report_error", "flows_error"):
                messagebox.showerror(self.tr("报告读取失败"), self.tr(value))
            elif tag.startswith("answer"):
                self.api_button.state(["!disabled"])
                if tag == "answer":
                    messagebox.showinfo(self.tr("在线模型解释"), self.tr(value))
                else:
                    messagebox.showerror(self.tr("在线解释失败"), self.tr(value))
            elif tag == "deleted":
                self.status.set(f"已删除 {value[0]} 条记录、{value[1]} 个归档")
                if not self.pending:
                    self.pending = True
                    self.background("snapshot", snapshot)
            elif tag == "deleted_error":
                messagebox.showerror(self.tr("清理未完成，请核对列表"), self.tr(value))
            elif tag == "session":
                self.session = value
                self.folder.state(["!disabled"])
            elif tag == "active" and self.stop_event and not self.stop_event.is_set():
                self.status.set("采集中")
            elif tag.startswith("finished"):
                self.stop_event = None
                self.stop_button.state(["disabled"])
                for item in (self.nic, self.duration, self.ip, self.domain, self.check, self.quota, self.reload, self.start_button):
                    item.state(["!disabled"])
                code, detail = value if tag == "finished" else (1, value)
                self.status.set("采集结束" if not code else "运行中出现错误")
                if not code and self.completed_segments and self.counts and not any(self.counts.values()):
                    rules = ", ".join(self.counts)
                    hint = "成功的 DNS 查询可用域名规则查看。" if list(self.counts) == ["dns-error"] else ""
                    self.summary.set(f"本次规则命中为 0 · {rules}" + (" · " + hint if hint else ""))
                if self.stop_reason and not code:
                    self.status.set("已停止：" + self.stop_reason)
                if code and self.capture_exit_code == 0 and self.failed_segments:
                    self.status.set("采集已结束，部分分段处理失败")
                    messagebox.showwarning(self.tr("采集结束，索引有缺口"),
                        self.tr(f"成功 {self.completed_segments} 段，失败 {self.failed_segments} 段。"
                        "\n已保存的命中可继续查看。请在会话摘要中核对失败情况。"
                        + ("\n停止原因：" + self.stop_reason if self.stop_reason else "")))
                elif code:
                    messagebox.showerror(self.tr("监控未正常完成"), self.tr(detail or str(code)))
                if self.closing:
                    self.root.destroy()
                    return
        self.root.after(150, self.poll)


if __name__ == "__main__":
    window = tk.Tk()
    app = Monitor(window)
    if "--eight-hours" in sys.argv[1:]:
        app.duration.set("8 小时")
        app.quota.set("16")
        app.errors.set(True)
    window.mainloop()
