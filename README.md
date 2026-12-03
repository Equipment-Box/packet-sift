# PacketSift

Capture and filter Windows network traffic, archive matching segments, and open the original frame in Wireshark. Install Python 3.10+ with Tk, Wireshark (including TShark and dumpcap), and Npcap. Run `python monitor.pyw`, click **English**, load an adapter, select your rules, and start capture.

用于 Windows 的本机网络流量监控与证据查看工具（公开预览版）。通过 Wireshark 的 dumpcap 在选定网卡分段抓包，用 TShark 按 IP 地址、DNS 查询域名或 DNS 错误响应筛选流量。双击命中记录可在 Wireshark 中定位到原始帧。

## 开始使用

1. 安装带 Tk 的 Python 3.10 或更高版本，以及带 TShark、dumpcap 和 Npcap 的 Windows 版 Wireshark。程序使用 Python 标准库。
2. 将项目放在可写的本地目录，在该目录运行：`python monitor.pyw`。
3. 点击「加载网卡」，选择正在使用的网卡。首次尝试可选择 75 秒，输入 DNS 查询域名 `example.com` 并取消 DNS 错误响应勾选。
4. 点击「开始监控」，按本机 Npcap 设置授权，然后运行 `nslookup -type=A example.com.`。分段处理完成后查看命中并双击检查。清空全部规则可只抓包。多个规则分别计数。
5. 「查看会话摘要」可检查退出状态、分段、丢包与积压。双击 `start-8h.cmd` 可打开 8 小时预设，选择网卡后手动开始。

## 离线使用

```powershell
python capture.py flows sample.pcapng
python capture.py scan sample.pcapng --dns-errors
python capture.py hits
python capture.py --help
python -m unittest discover -v
```

将示例文件名换成本机抓包文件路径。如果会话已经结束且部分分段索引失败，可运行 `python capture.py recover "会话目录"` 重试。使用自定义证据库时添加 `--store "原证据库目录"`。

### 中断后的恢复 / Interrupted captures

使用本版启动的带筛选规则的会话意外退出后，在项目目录执行：

```powershell
python capture.py recover "captures/会话目录名"
```

把目录名换成实际会话。程序优先补扫 pending 中已经完整保存的分段；成功后释放暂存文件，失败则保留以供检查。运行中的新版会话和同时进行的另一轮补扫会持有互斥锁。旧版缺少结束记录时无法确认会话状态，只能单独检查保留的文件。补扫成功不代表驱动没有丢包，也不能找回已经轮换消失的文件。

After an interrupted capture, run the recovery command above with the actual session path. Use `--store` for a custom evidence directory. The command retries completed pending files and refuses sessions currently locked by capture or recovery. A session without an end record retains its unknown exit status.

## 数据与模型

实时原始分段和日志保存在 captures，命中索引及包含命中帧的完整分段保存在 evidence。完整分段可能包含同一时段的其他流量。分享项目时仅分发源码。在界面删除记录时，程序检查该归档是否仍被其他记录引用。

离线抓包、筛选和查看证据均可独立使用。可选的本地解释使用 Ollama。选择在线解释时，程序先展示待发送的记录摘要，确认后才请求配置的 HTTPS 接口。虚拟机使用、模型配置和资源统计口径见 [Windows-VM.md](Windows-VM.md)。

## 已验证的范围

此前版本在 Windows WLAN 上运行满 8 小时，发现高峰期间分析队列落后于 60 段轮换窗口。当前版本在收到关闭通知时先保留文件，再排队分析。默认暂存上限 2 GiB，达到容量边界导致下一段无法保留时请求停止并记录缺口。未成功索引的暂存文件可供补扫。

附带的回归测试模拟分段生成和延迟分析，检查超过 60 段积压时的逐段内容与顺序，以及暂存上限。修复后的 Windows WLAN 实机复测运行了 8 小时，556 个分段连续，52 条命中均已与归档原始帧核对。驱动报告丢弃 6,950 包。24–48 小时稳定性、虚拟机和真实在线模型接口仍待验证。DNS 错误响应计数表示规则命中次数，需要结合具体帧判断原因。

## 抓包质量对照

命令行 `start` 可选 `--buffer-mib 16`，表示请求 16 MiB 驱动缓冲区。省略该参数会使用 dumpcap 默认值。使用同一网卡、时长、筛选规则和相似流量比较两次会话。日志中的 `close_observed_at` 是收到分段关闭通知的本机时间，`file_bytes` 是抓包文件大小（含文件格式开销）。`quality.drop_sources` 保留 dumpcap 在结束时实际报告的各项计数，不能用于推算每秒丢包。

## 许可

本项目源码采用 MIT 许可证。Wireshark、Npcap 和可选模型由用户另行安装。
