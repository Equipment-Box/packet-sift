"""Render local capture journals, including journals from earlier versions."""

from collections import Counter
import json
from pathlib import Path
import tempfile


def render(session):
    counts = Counter()
    quality = {}
    start = end = reason = None
    segments = errors = gaps = broken = measured = 0
    cpu_seconds = 0.0
    peak_mib = None
    recovered = set()
    failed_files = set()
    with (session / "session.jsonl").open(encoding="utf-8", errors="replace") as stream:
        for line in stream:
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                broken += 1
                continue
            if not isinstance(row, dict) or not isinstance(row.get("event"), str):
                broken += 1
                continue
            event = row["event"]
            if event == "start":
                start = row["time"]
            elif event in ("segment", "recovered"):
                if event == "recovered":
                    if row["file"] in recovered:
                        continue
                    recovered.add(row["file"])
                segments += 1
                counts.update(row.get("counts", {}))
                if row.get("tshark_cpu_seconds") is not None:
                    measured += 1
                    cpu_seconds += row["tshark_cpu_seconds"]
                if row.get("tshark_peak_mib") is not None:
                    peak_mib = max(peak_mib or 0, row["tshark_peak_mib"])
            elif event in ("segment_error", "error"):
                errors += 1
                if event == "segment_error":
                    failed_files.add(row["file"])
            elif event == "observation_gap":
                gaps += 1
            elif event == "stop_requested":
                reason = row.get("reason")
            elif event == "quality":
                quality = row
            elif event == "end":
                end = row
    def number(key):
        value = quality.get(key)
        return "未记录" if value is None else value
    lines = ["本机流量监控 · 会话摘要", "", f"开始时间  {start or '未记录'}",
             f"结束时间  {end['time'] if end else '尚无结束记录'}",
             f"退出码  {end['exit_code'] if end else '未知'}",
             f"停止请求  {reason or '未记录到主动停止请求'}",
             f"完成分段  {segments}    错误事件  {errors}    监测时间间隔异常  {gaps}",
             f"不可解析的日志行  {broken}", "", "规则命中"]
    lines.extend(f"{rule}  {count}" for rule, count in sorted(counts.items()))
    if not counts:
        lines.append("没有规则统计")
    if failed_files or recovered:
        lines.append(f"失败分段已补扫 {len(recovered)}，仍待补扫 {len(failed_files - recovered)}")
    lines.extend(["", "采集质量与资源",
                  f"驱动报告接收 / 丢弃包数  {number('received')} / {number('dropped')}",
                  f"待处理分段队列峰值  {number('peak_waiting_segments')}",
                  f"采集后端与 dumpcap 采样峰值  CPU {number('peak_sampled_cpu_percent')} (%)，工作集 {number('peak_sampled_working_set_mib')} (MiB)",
                  f"TShark 累计 CPU 秒（有读数的分段）  {round(cpu_seconds, 3) if measured else '未记录'}",
                  f"TShark CPU 有读数的分段  {measured}/{segments}",
                  f"TShark 单进程观测到的最大工作集 (MiB)  {peak_mib if peak_mib is not None else '未记录'}"])
    if quality.get("drop_sources"):
        lines.append("dumpcap drop counters  " + ", ".join(
            f"{key}={value}" for key, value in quality["drop_sources"].items()))
    return "\n".join(lines) + "\n"


def write_summary(session):
    content = render(session)
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8-sig", dir=session, delete=False) as out:
        out.write(content)
    path = session / "session-summary.txt"
    Path(out.name).replace(path)
    return path
