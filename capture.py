"""Windows packet capture with Wireshark's dumpcap. Requires Python 3.10+."""

from contextlib import contextmanager, closing
import argparse
import ipaddress
import json
import queue
import re
import os
from pathlib import Path
import shutil
import subprocess
import sys
import sqlite3
import tempfile
import signal
import threading
import time
from datetime import datetime
import evidence
from metrics import Sampler
from session_report import write_summary
import conversations


def find_dumpcap():
    found = shutil.which("dumpcap")
    if found:
        return found
    if os.name == "nt":
        import winreg

        key = r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\Wireshark.exe"
        for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
            try:
                with winreg.OpenKey(hive, key) as entry:
                    exe = winreg.QueryValueEx(entry, "")[0]
                candidate = Path(exe.strip('"')).with_name("dumpcap.exe")
                if candidate.is_file():
                    return str(candidate)
            except OSError:
                continue
        candidate = Path(os.environ["ProgramFiles"]) / "Wireshark" / "dumpcap.exe"
        if candidate.is_file():
            return str(candidate)
    raise FileNotFoundError("Cannot locate dumpcap. Specify --dumpcap PATH before the command.")


def positive(value):
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("Use a positive integer")
    return number


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dumpcap", help="Path to dumpcap.exe")
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("interfaces", help="List available interfaces")
    flows = commands.add_parser("flows", help="Print evidence-linked TCP/UDP conversations")
    flows.add_argument("input", type=Path)
    summary = commands.add_parser("summary", help="Create a local summary from a session folder")
    summary.add_argument("session", type=Path)
    retry = commands.add_parser("recover", help="Recover closed segments after a capture stops or is interrupted")
    retry.add_argument("session", type=Path)
    retry.add_argument("--store", type=Path, help="Evidence directory; specify the original location for custom stores")
    start = commands.add_parser("start", help="Capture until Ctrl+C or the time limit")
    start.add_argument("interface", help="Interface number or device name from interfaces")
    start.add_argument("--buffer-mib", type=positive, help="Requested kernel capture buffer in MiB (dumpcap default if omitted)")
    start.add_argument("--filter", help="Optional capture filter, e.g. port 53")
    start.add_argument("--seconds", type=positive, help="Stop automatically after N seconds")
    start.add_argument("--controlled", action="store_true", help=argparse.SUPPRESS)
    start.add_argument("--archive-stop-gib", type=positive, default=4,
                       help="Desktop session archive stop threshold (GiB)")
    start.add_argument("--segment-seconds", type=positive, default=60)
    start.add_argument("--segment-kb", type=positive, default=32000)
    start.add_argument("--files", type=positive, default=60)
    start.add_argument("--output", type=Path, default=Path(__file__).resolve().parent / "captures")
    evidence.add_options(start)
    scan = commands.add_parser("scan", help="Filter a completed capture or a session folder")
    scan.add_argument("input", type=Path)
    evidence.add_options(scan)
    hits = commands.add_parser("hits", help="Show recent matches and archived frame locations")
    hits.add_argument("--store", type=Path, default=evidence.STORE)
    hits.add_argument("--limit", type=positive, default=10)
    show = commands.add_parser("open", help="Open an indexed frame in Wireshark")
    show.add_argument("id", type=positive)
    show.add_argument("--store", type=Path, default=evidence.STORE)
    args = parser.parse_args()
    if args.action == "summary":
        print(write_summary(args.session.resolve()))
        return 0
    if args.action == "hits":
        evidence.list_hits(args.store.resolve(), args.limit)
        return 0
    exe = args.dumpcap or find_dumpcap()
    if args.action == "recover":
        tshark = Path(shutil.which(exe) or exe).resolve().with_name("tshark.exe")
        return recover(args.session.resolve(), args.store.resolve() if args.store else None, tshark)
    if args.action == "flows":
        tshark = Path(shutil.which(exe) or exe).resolve().with_name("tshark.exe")
        print(conversations.report(args.input, tshark))
        return 0
    if args.action == "open":
        path, frame = evidence.locate(args.store.resolve(), args.id)
        gui = Path(shutil.which(exe) or exe).resolve().with_name("Wireshark.exe")
        subprocess.Popen([gui, "-r", str(path), "-g", str(frame)])
        return 0
    if args.action == "interfaces":
        return subprocess.run([exe, "-D"]).returncode
    selected = evidence.rules(args)
    if selected:
        tshark = Path(shutil.which(exe) or exe).resolve().with_name("tshark.exe")
        if not tshark.is_file():
            parser.error("Cannot find tshark.exe next to dumpcap.exe")
        args.store = args.store.resolve()
        args.store.mkdir(parents=True, exist_ok=True)
    if args.action == "scan":
        if not selected:
            parser.error("Select --ip, --domain or --dns-errors")
        paths = [args.input]
        if args.input.is_dir():
            paths = sorted(p for p in args.input.iterdir()
                           if p.is_file() and p.suffix.lower() in {".pcap", ".pcapng", ".cap", ".trace"})
        if not paths:
            parser.error("No capture files in this folder")
        for path in paths:
            evidence.index_segment(path, selected, tshark, args.store)
        return 0

    args.output.mkdir(parents=True, exist_ok=True)
    prefix = datetime.now().strftime("%Y%m%d-%H%M%S-")
    session = Path(tempfile.mkdtemp(prefix=prefix, dir=args.output)).resolve()
    command = [exe, "-p", "-i", args.interface, "-F", "pcapng", "-w", str(session / "traffic.pcapng"),
               "-b", f"duration:{args.segment_seconds}", "-b", f"filesize:{args.segment_kb}",
               "-b", f"files:{args.files}"]
    if args.buffer_mib is not None:
        command.extend(["-B", str(args.buffer_mib)])
    if args.filter:
        command.extend(["-f", args.filter])
    if args.seconds:
        command.extend(["-a", f"duration:{args.seconds}"])
    print(f"Session: {session}\nPress Ctrl+C to stop.", flush=True)
    command[command.index("-w") + 1] = "traffic.pcapng"
    command.extend(["-b", "printname:stdout"])
    with session_lock(session):
        journal = Journal(session)
        journal.add("start", lock_version=1, seconds=args.seconds, rules=list(selected), interface=args.interface,
                    requested_buffer_mib=args.buffer_mib, evidence_store=str(args.store.resolve()),
                    archive_stop_gib=args.archive_stop_gib if args.controlled and selected else None,
                    minimum_free_gib=2 if args.controlled else None)
        try:
            if args.controlled:
                reason = storage_reason(session, args.store, bool(selected), args.archive_stop_gib)
                if reason:
                    raise OSError(reason)
            status = monitor(command, session, selected, tshark if selected else None, args.store,
                             args.controlled, journal, args.archive_stop_gib)
        except BaseException as error:
            journal.add("error", message=str(error))
            write_summary(session)
            raise
        journal.add("end", exit_code=status)
        write_summary(session)
        return status


@contextmanager
def session_lock(session):
    # SQLite releases the OS lock even if the capture backend is killed.
    with closing(sqlite3.connect(session / "session-lock.sqlite3", timeout=0)) as db:
        try:
            db.execute("BEGIN IMMEDIATE")
        except sqlite3.OperationalError as error:
            raise ValueError("Cannot lock session. Capture or recovery may still be running.") from error
        yield


class Journal:
    def __init__(self, session):
        self.path = session / "session.jsonl"
        self.lock = threading.Lock()

    def add(self, event, **fields):
        row = dict(time=datetime.now().astimezone().isoformat(timespec="seconds"), event=event, **fields)
        with self.lock:
            with self.path.open("a", encoding="utf-8") as stream:
                stream.write(json.dumps(row, ensure_ascii=False) + "\n")
            print("SessionEvent " + json.dumps(row), flush=True)


def recover(session, store, tshark):
    with session_lock(session):
        return recover_locked(session, store, tshark)


def recover_locked(session, store, tshark):
    log = session / "session.jsonl"
    raw = log.read_bytes()
    lines = raw.splitlines()
    rows = []
    for index, line in enumerate(lines):
        try:
            row = json.loads(line)
        except (ValueError, UnicodeError):
            if index == 0:
                raise ValueError("Damaged session start.")
            # Keep damaged lines in the journal for the session summary.
            continue
        if not isinstance(row, dict) or not isinstance(row.get("event"), str):
            raise ValueError("Invalid session journal event.")
        rows.append(row)
    if not rows or rows[0].get("event") != "start":
        raise ValueError("Missing session start.")
    if rows[0].get("lock_version") != 1 and not any(
            r["event"] in ("end", "error") for r in rows):
        raise ValueError("Cannot confirm that this older capture has stopped.")
    original_store = Path(rows[0].get("evidence_store", evidence.STORE))
    if store is None:
        if original_store.resolve() != evidence.STORE.resolve():
            raise ValueError("Specify the original custom evidence directory with --store.")
        store = evidence.STORE
    if not raw.endswith(b"\n"):
        with log.open("ab") as stream:
            stream.write(b"\n")
    selected = {}
    for label in rows[0]["rules"]:
        options = argparse.Namespace(ip=None, domain=None, dns_errors=False)
        if label == "dns-error":
            options.dns_errors = True
        elif label.startswith("domain="):
            options.domain = evidence.domain_name(label[7:])
        elif label.startswith("ip="):
            options.ip = ipaddress.ip_address(label[3:])
        else:
            raise ValueError("Unsupported recorded rule.")
        selected.update(evidence.rules(options))
    failed_files = {r["file"] for r in rows if r["event"] == "segment_error"}
    directory = session / "pending"
    if directory.resolve() != directory:
        raise ValueError("Invalid pending directory.")
    pinned_files = {p.name for p in directory.glob("traffic_*.pcapng")
                    if re.fullmatch(r"traffic_\d+_\d+\.pcapng", p.name)
                    and p.is_file() and p.resolve() == p}
    completed = {r["file"] for r in rows if r["event"] in ("segment", "recovered")}
    pending = (failed_files | pinned_files) - completed
    for name in pinned_files & completed:
        (directory / name).unlink()
    journal = Journal(session)
    store.mkdir(parents=True, exist_ok=True)
    errors = 0
    for name in sorted(pending):
        path = (session / name).resolve()
        if path.parent != session or not re.fullmatch(r"traffic_\d+_\d+\.pcapng", name):
            raise ValueError("Invalid segment path in journal.")
        pinned = session / "pending" / name
        if name in pinned_files:
            path = pinned
        try:
            counts = evidence.index_segment(path, selected, tshark, store)
        except (OSError, sqlite3.Error, subprocess.CalledProcessError) as error:
            errors += 1
            if name not in failed_files:
                journal.add("segment_error", file=name, message=str(error))
            print(f"Unrecovered {name}: {error}", file=sys.stderr)
            continue
        journal.add("recovered", file=name, counts=counts)
        if path == pinned:
            pinned.unlink()
    if directory.is_dir() and not any(directory.iterdir()):
        directory.rmdir()
    write_summary(session)
    print(f"Recovered {len(pending)-errors}; unresolved {errors}.")
    return int(bool(errors))


def storage_reason(session, store, has_rules, archive_limit):
    paths = {session, store} if has_rules else {session}
    if any(shutil.disk_usage(p).free < 2 * 1024**3 for p in paths):
        return "磁盘可用空间低于 2 GiB"
    if has_rules:
        size = 0
        for entry in store.glob("*.capture"):
            try:
                size += entry.stat().st_size
            except FileNotFoundError:
                continue
        if size >= archive_limit * 1024**3:
            return f"证据归档达到 {archive_limit} GiB"
    return ""


def launch_dumpcap(command, controlled, journal, **kwargs):
    if not controlled:
        return subprocess.Popen(command, **kwargs)
    process = subprocess.Popen(command, stdin=subprocess.DEVNULL,
                               creationflags=subprocess.CREATE_NEW_PROCESS_GROUP, **kwargs)

    def stop_on_request():
        # The desktop parent sends one line, or EOF if its window exits unexpectedly.
        request = os.read(sys.stdin.fileno(), 256)
        if process.poll() is None:
            try:
                journal.add("stop_requested", reason="用户停止" if request else "窗口连接关闭")
            finally:
                try:
                    process.send_signal(signal.CTRL_BREAK_EVENT)
                except OSError as error:
                    if process.poll() is None:
                        print(f"Stop request failed: {error}", file=sys.stderr, flush=True)

    threading.Thread(target=stop_on_request, daemon=True).start()
    return process


PENDING_LIMIT = 2 * 1024**3


def monitor(command, session, selected, tshark, store, controlled, journal, archive_limit):
    last_closed = None
    failed = False
    stats = dict(received=None, dropped=None)
    notifications = queue.Queue()
    backlog_peak = 0
    pending = session / "pending"
    pending_bytes = 0
    accounting = threading.Lock()
    if selected:
        pending.mkdir()
    capture_stop_requested = False
    def process_segment(path, observed=None, size=None):
        started = time.monotonic()
        usage = []
        if selected:
            counts = evidence.index_segment(path, selected, tshark, store, usage)
        else:
            counts = {}
        peak = max((mem for _, mem in usage if mem is not None), default=None)
        cpu = sum(t for t, _ in usage) if usage and all(t is not None for t, _ in usage) else None
        journal.add("segment", file=path.name, counts=counts, close_observed_at=observed,
                    file_bytes=size, tshark_cpu_seconds=cpu,
                    tshark_peak_mib=round(peak / 1048576, 2) if peak is not None else None,
                    processing_seconds=round(time.monotonic() - started, 3))

    with launch_dumpcap(command, controlled, journal, cwd=session, stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE) as process:
        done = threading.Event()
        eof = threading.Event()
        def read_closed():
            nonlocal backlog_peak, pending_bytes, capture_stop_requested
            try:
                for raw in process.stdout:
                    name = os.fsdecode(raw.strip())
                    if name:
                        path = session / Path(name).name
                        observed = datetime.now().astimezone().isoformat(timespec="milliseconds")
                        size = None
                        pin_error = None
                        if selected:
                            try:
                                with accounting:
                                    size = path.stat().st_size
                                    if pending_bytes + size > PENDING_LIMIT:
                                        raise OSError("Pending segment limit reached (2 GiB)")
                                    target = pending / path.name
                                    try:
                                        os.link(path, target)
                                    except (OSError, NotImplementedError):
                                        # Some Windows volumes disallow hard links.
                                        partial = target.with_suffix(".partial")
                                        try:
                                            shutil.copyfile(path, partial)
                                            partial.replace(target)
                                        finally:
                                            partial.unlink(missing_ok=True)
                                    pending_bytes += size
                                path = pending / path.name
                            except OSError as error:
                                pin_error = str(error)
                                if not capture_stop_requested:
                                    capture_stop_requested = True
                                    journal.add("stop_requested", reason=pin_error)
                                    if process.poll() is None:
                                        try:
                                            if controlled:
                                                process.send_signal(signal.CTRL_BREAK_EVENT)
                                            else:
                                                process.terminate()
                                        except OSError:
                                            if process.poll() is None:
                                                process.terminate()
                        if not selected:
                            try:
                                size = path.stat().st_size
                            except OSError:
                                pass  # Capture-only ring may already have rotated.
                        notifications.put((path, size, pin_error, observed))
                        backlog_peak = max(backlog_peak, notifications.qsize())
            finally:
                eof.set()
        def read_stats():
            import io
            with io.TextIOWrapper(process.stderr, encoding="utf-8", errors="replace") as stream:
                for line in stream:
                    match = re.search(r"Packets received/dropped on interface .*?:\s*(\d+)/(\d+)", line)
                    if match:
                        stats.update(received=int(match[1]), dropped=int(match[2]))
                        sources = re.findall(r"\b(pcap|dumpcap|flushed|ps_ifdrop):(\d+)\b", line[match.end():])
                        if sources:
                            stats["drop_sources"] = {key: int(value) for key, value in sources}
                    if not re.fullmatch(r"Packets:\s*\d+\s*", line):
                        print(line.rstrip(), file=sys.stderr, flush=True)
        reader = threading.Thread(target=read_closed, daemon=True)
        diagnostics = threading.Thread(target=read_stats, daemon=True)
        reader.start()
        diagnostics.start()
        sampler = Sampler(process) if os.name == "nt" else None
        def watch():
            last = time.time()
            while not done.wait(5) and process.poll() is None:
                now = time.time()
                try:
                    if now - last > 20:
                        journal.add("observation_gap", seconds=round(now - last))
                    last = now
                    if sampler:
                        journal.add("resources", **sampler.sample(), waiting_segments=notifications.qsize())
                    reason = storage_reason(session, store, bool(selected), archive_limit)
                except OSError as error:
                    reason = f"存储检查失败: {error}"
                if reason:
                    try:
                        journal.add("stop_requested", reason=reason)
                    finally:
                        if process.poll() is None:
                            try:
                                process.send_signal(signal.CTRL_BREAK_EVENT)
                            except OSError:
                                if process.poll() is None:
                                    process.terminate()
                    return
        if controlled:
            watcher = threading.Thread(target=watch, daemon=True)
            watcher.start()
        def consume(item):
            nonlocal failed, last_closed, pending_bytes
            path, size, pin_error, observed = item
            try:
                if pin_error:
                    raise OSError(pin_error)
                process_segment(path, observed, size)
                if selected:
                    with accounting:
                        path.unlink()
                        pending_bytes -= size
            except (OSError, sqlite3.Error, subprocess.CalledProcessError) as error:
                failed = True
                journal.add("segment_error", file=path.name, message=str(error))
                print(f"Segment not indexed: {path.name}: {error}", file=sys.stderr)
            last_closed = path.name

        try:
            while not eof.is_set() or not notifications.empty():
                try:
                    item = notifications.get(timeout=0.25)
                except queue.Empty:
                    continue
                consume(item)
            status = process.wait()
        except KeyboardInterrupt:
            try:
                status = process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.terminate()
                process.wait()
                raise OSError("Capture stopped forcibly. Check the final segment.")
        finally:
            done.set()
            if controlled:
                watcher.join()
            if process.poll() is None:
                process.terminate()
            reader.join()
            diagnostics.join()
            process.stdout.close()
        while not notifications.empty():
            consume(notifications.get_nowait())
        # Some dumpcap versions omit the final notification at shutdown.
        remaining = sorted(session.glob("traffic_*.pcapng"), key=lambda p: p.stat().st_mtime_ns)
        names = [p.name for p in remaining]
        start = names.index(last_closed) + 1 if last_closed in names else 0
        for path in remaining[start:]:
            try:
                process_segment(path)
            except (OSError, sqlite3.Error, subprocess.CalledProcessError) as error:
                failed = True
                journal.add("segment_error", file=path.name, message=str(error))
                print(f"Segment not indexed: {path.name}: {error}", file=sys.stderr)
        if selected and not any(pending.iterdir()):
            pending.rmdir()
        journal.add("quality", capture_exit_code=status, **stats, peak_waiting_segments=backlog_peak,
                    peak_sampled_cpu_percent=sampler.cpu_peak if sampler else None,
                    peak_sampled_working_set_mib=sampler.memory_peak if sampler else None)
        return status or int(failed)


if __name__ == "__main__":
    if not sys.stdout.isatty():
        sys.stdout.reconfigure(encoding="utf-8")
    try:
        sys.exit(main())
    except (OSError, ValueError, sqlite3.Error, subprocess.CalledProcessError) as error:
        sys.exit(str(error))
