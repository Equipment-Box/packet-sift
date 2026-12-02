"""Local packet filters and durable frame references."""

import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import tempfile


STORE = Path(__file__).resolve().parent / "evidence"


def domain_name(value):
    name = value.rstrip(".").encode("idna").decode("ascii").lower()
    if not re.fullmatch(r"[a-z0-9_-]+(?:\.[a-z0-9_-]+)*", name):
        raise argparse.ArgumentTypeError("Enter one DNS name")
    return name


def add_options(parser):
    parser.add_argument("--ip", type=ipaddress.ip_address, help="Match an IPv4 or IPv6 endpoint")
    parser.add_argument("--domain", type=domain_name, help="Match exact DNS query name")
    parser.add_argument("--dns-errors", action="store_true", help="Match nonzero DNS response codes")
    parser.add_argument("--store", type=Path, default=STORE)


def rules(args):
    selected = {}
    if args.ip:
        field = "ip.addr" if args.ip.version == 4 else "ipv6.addr"
        selected[f"ip={args.ip}"] = f"{field} == {args.ip}"
    if args.domain:
        selected[f"domain={args.domain}"] = (
            f'dns.flags.response == 0 && lower(dns.qry.name) == "{args.domain}"')
    if args.dns_errors:
        selected["dns-error"] = "dns.flags.response == 1 && dns.flags.rcode != 0"
    return selected


def connect(store):
    store.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(store / "index.sqlite3", timeout=30)
    db.execute("""CREATE TABLE IF NOT EXISTS hits (
        id INTEGER PRIMARY KEY, digest TEXT NOT NULL, frame INTEGER NOT NULL,
        rule TEXT NOT NULL, epoch TEXT NOT NULL, src TEXT, dst TEXT,
        UNIQUE(digest, frame, rule))""")
    return db


def filter_output(command, usage):
    if usage is None or os.name != "nt":
        return subprocess.check_output(command)
    from metrics import memory_counters, process_seconds
    with subprocess.Popen(command, stdout=subprocess.PIPE) as proc:
        peak = None
        try:
            while True:
                mem = memory_counters(int(proc._handle))
                if mem and mem.PeakWorkingSetSize:
                    peak = max(peak or 0, mem.PeakWorkingSetSize)
                try:
                    output, _ = proc.communicate(timeout=0.15)
                    break
                except subprocess.TimeoutExpired:
                    continue
        except BaseException:
            proc.kill()
            proc.communicate()
            raise
        if proc.returncode:
            raise subprocess.CalledProcessError(proc.returncode, command)
        usage.append((process_seconds(int(proc._handle)), peak))
        return output


def index_segment(path, selected, tshark, store, usage=None):
    # Pin the closed segment before ring rotation can remove its filename.
    with tempfile.TemporaryDirectory(dir=store) as temporary:
        staged = Path(temporary) / ("segment" + path.suffix.lower())
        try:
            os.link(path, staged)
        except OSError:
            shutil.copyfile(path, staged)
        digest = hashlib.sha256()
        with staged.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        fingerprint = digest.hexdigest()
        db = connect(store)
        matched = 0
        counts = {}
        try:
            with db:
                for label, expression in selected.items():
                    cmd = [tshark, "-n", "-r", str(staged), "-Y", expression, "-T", "fields",
                           "-E", "occurrence=f"]
                    for field in ("frame.number", "frame.time_epoch", "ip.src", "ipv6.src",
                                  "ip.dst", "ipv6.dst"):
                        cmd.extend(["-e", field])
                    lines = filter_output(cmd, usage).decode("ascii").splitlines()
                    counts[label] = len(lines)
                    for line in lines:
                        frame, epoch, src4, src6, dst4, dst6 = line.split("\t")
                        db.execute("INSERT OR IGNORE INTO hits(digest,frame,rule,epoch,src,dst) "
                                   "VALUES(?,?,?,?,?,?)", (fingerprint, int(frame), label,
                                   epoch, src4 or src6, dst4 or dst6))
                        matched += 1
                if matched:
                    archive = store / (fingerprint + ".capture")
                    if not archive.exists():
                        # Make a private copy so edits to imported files cannot change evidence.
                        copy = Path(temporary) / "archive"
                        shutil.copyfile(staged, copy)
                        os.replace(copy, archive)
        finally:
            db.close()
    print(f"{path.name}: {matched} rule matches", flush=True)
    print("RuleCounts " + json.dumps(counts), flush=True)
    return counts


def remove_hits(store, records):
    """Match the exact displayed record even if SQLite has reused an ID."""
    db = connect(store)
    candidates = set()
    removed = 0
    archives = 0
    try:
        with db:
            for hit, digest, frame, rule in records:
                count = db.execute("DELETE FROM hits WHERE id=? AND digest=? AND frame=? AND rule=?",
                                   (hit, digest, frame, rule)).rowcount
                if count:
                    removed += count
                    candidates.add(digest)
        # Commit row deletion first. A failed unlink leaves a recoverable orphan,
        # never a row pointing to an archive deleted by this operation.
        with db:
            db.execute("BEGIN IMMEDIATE")
            for digest in candidates:
                if not re.fullmatch(r"[0-9a-f]{64}", digest):
                    continue
                if not db.execute("SELECT 1 FROM hits WHERE digest=? LIMIT 1", (digest,)).fetchone():
                    archive = store / (digest + ".capture")
                    if archive.is_file():
                        archive.unlink()
                        archives += 1
        return removed, archives
    finally:
        db.close()


def list_hits(store, limit):
    db = connect(store)
    try:
        for hit_id, frame, rule, epoch, src, dst in db.execute(
                "SELECT id,frame,rule,epoch,src,dst FROM hits "
                "ORDER BY CAST(epoch AS REAL) DESC,id DESC LIMIT ?", (limit,)):
            print(f"#{hit_id}  {epoch}  {rule}  {src} -> {dst}  frame={frame}")
    finally:
        db.close()


def locate(store, hit_id):
    db = connect(store)
    try:
        row = db.execute("SELECT digest,frame FROM hits WHERE id=?", (hit_id,)).fetchone()
    finally:
        db.close()
    if row is None:
        raise ValueError(f"No hit with ID {hit_id}")
    path = store / (row[0] + ".capture")
    if not path.is_file():
        raise FileNotFoundError(f"Archived capture missing: {path}")
    return path, row[1]
