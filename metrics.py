"""Windows process counters for the capture backend and its dumpcap child."""

import ctypes
from ctypes import wintypes
import os
import time


class MemoryCounters(ctypes.Structure):
    _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD)] + [
        (name, ctypes.c_size_t) for name in (
            "PeakWorkingSetSize", "WorkingSetSize", "QuotaPeakPagedPoolUsage",
            "QuotaPagedPoolUsage", "QuotaPeakNonPagedPoolUsage", "QuotaNonPagedPoolUsage",
            "PagefileUsage", "PeakPagefileUsage")]


def process_seconds(handle):
    times = [ctypes.c_ulonglong() for _ in range(4)]
    if ctypes.windll.kernel32.GetProcessTimes(wintypes.HANDLE(handle), *(ctypes.byref(t) for t in times)):
        return (times[2].value + times[3].value) / 10000000


def memory_counters(handle):
    memory = MemoryCounters()
    memory.cb = ctypes.sizeof(memory)
    if ctypes.windll.psapi.GetProcessMemoryInfo(wintypes.HANDLE(handle), ctypes.byref(memory), memory.cb):
        return memory


def counters(handle):
    seconds = process_seconds(handle)
    memory = memory_counters(handle)
    if seconds is None or memory is None:
        return None
    return seconds, memory.WorkingSetSize


class Sampler:
    def __init__(self, process):
        self.handles = (-1, int(process._handle))
        self.previous = None
        self.cpu_peak = None
        self.memory_peak = None
        self.sample()

    def sample(self):
        now = time.monotonic()
        readings = [counters(handle) for handle in self.handles]
        if None in readings:
            return {"cpu_percent": None, "working_set_mib": None}
        seconds = sum(value[0] for value in readings)
        mib = round(sum(value[1] for value in readings) / 1048576, 2)
        self.memory_peak = max(self.memory_peak or 0, mib)
        cpu = None
        if self.previous:
            elapsed = now - self.previous[0]
            if elapsed > 0:
                cpu = round(100 * (seconds - self.previous[1]) / elapsed / (os.cpu_count() or 1), 2)
                self.cpu_peak = max(self.cpu_peak or 0, cpu)
        self.previous = now, seconds
        return {"cpu_percent": cpu, "working_set_mib": mib}
