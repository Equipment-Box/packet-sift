"""Evidence-linked TCP and UDP stream counts for one saved capture."""

from decimal import Decimal
import hashlib
from pathlib import Path
import subprocess
import tempfile


def report(path, tshark):
    path = Path(path)
    streams = {}
    total = covered = 0
    digest = hashlib.sha256()
    fields = ("frame.number", "frame.time_epoch", "frame.len", "ip.src", "ipv6.src",
              "ip.dst", "ipv6.dst", "tcp.stream", "tcp.srcport", "tcp.dstport",
              "udp.stream", "udp.srcport", "udp.dstport")
    # Hash and parse the same immutable snapshot, including files on shared folders.
    with tempfile.TemporaryDirectory() as temp:
        snapshot = Path(temp) / "input.capture"
        with path.open("rb") as src, snapshot.open("wb") as dst:
            for chunk in iter(lambda: src.read(1024 * 1024), b""):
                digest.update(chunk)
                dst.write(chunk)
        cmd = [tshark, "-n", "-r", str(snapshot), "-T", "fields", "-E", "occurrence=f"]
        for field in fields:
            cmd.extend(["-e", field])
        with subprocess.Popen(cmd, stdout=subprocess.PIPE) as proc:
            for line in proc.stdout:
                n, ts, length, ip4, ip6, dest4, dest6, tcp, sp, dp, udp, usp, udpport = line.decode("ascii").rstrip("\r\n").split("\t")
                total += 1
                if (not tcp and not udp) or (tcp and udp) or (ip4 and ip6):
                    continue
                proto, index = ("tcp", tcp) if tcp else ("udp", udp)
                src = (ip4 or ip6, sp if tcp else usp)
                dst = (dest4 or dest6, dp if tcp else udpport)
                if not all(src + dst):
                    continue
                covered += 1
                stamp = Decimal(ts)
                key = proto, index
                if key not in streams:
                    streams[key] = dict(protocol=proto, stream=int(index), a=src, b=dst,
                                        frames=0, bytes=0, first_frame=int(n), start=stamp, end=stamp)
                item = streams[key]
                item["frames"] += 1
                item["bytes"] += int(length)
                item["last_frame"] = int(n)
                item["start"] = min(item["start"], stamp)
                item["end"] = max(item["end"], stamp)
            if proc.wait():
                raise ValueError("TShark 无法完整解析该抓包。")
    lines = [f"文件  {path.name}", f"SHA-256  {digest.hexdigest()}",
             f"总帧数 {total}，归入 TCP/UDP 流 {covered}，未归入 {total-covered}。",
             f"TCP 流 {sum(k[0]=='tcp' for k in streams)}，UDP 流 {sum(k[0]=='udp' for k in streams)}。",
             "每行是一条观测到的流；时间跨度只覆盖抓包内记录。字节按原始帧长度统计。", ""]
    for item in streams.values():
        def endpoint(pair):
            addr, port = pair
            return f"[{addr}]:{port}" if ":" in addr else f"{addr}:{port}"
        lines.append(f"{item['protocol']}.stream == {item['stream']}   {endpoint(item['a'])} ↔ {endpoint(item['b'])}"
                     f"   {item['frames']} 帧 / {item['bytes']} B   {item['end']-item['start']} s"
                     f"   首帧 #{item['first_frame']}，末帧 #{item['last_frame']}")
    return "\n".join(lines)
