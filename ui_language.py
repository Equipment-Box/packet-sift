"""Desktop interface translations. Keep capture data and rule identifiers intact."""
import tkinter as tk

PAIRS = """
等待首段分析|Waiting for first segment analysis
已分析分段的规则命中数|Rule matches in indexed segments
本次规则命中为 0|No matches this session
成功的 DNS 查询可用域名规则查看。|Use a domain rule to match successful DNS queries.
采集网卡|Capture adapter
加载网卡|Load adapters
刷新网卡|Refresh adapters
时长|Duration
IP 地址|IP address
DNS 查询域名|DNS query name
DNS 错误响应|DNS errors
归档停止线 (GiB)|Archive limit (GiB)
开始监控|Start capture
停止|Stop
准备采集时请点击“加载网卡”|Load adapters to begin
命中任一规则就归档该分段。清空所有条件可仅抓包。|Any matching rule archives the segment. Clear all rules for capture only.
最近写入的 100 条命中（含历史会话） · 双击查看原始帧|Latest 100 hits across sessions · Double-click to open a frame
编号|ID
本地时间|Local time
规则|Rule
源地址|Source
目的地址|Destination
帧号|Frame
打开本次抓包目录|Open capture folder
删除选中记录|Delete selected hits
在线解释选中记录|Explain online
查看会话摘要…|Session summary…
帧证据与本地解释|Frame evidence & local AI
离线连接报告…|Offline conversations…
正在读取网卡…|Loading adapters…
请检查筛选条件|Check filter settings
等待第一个完整分段 · 下方含历史记录|Waiting for a complete segment · Historical hits shown below
等待第一个分段完成|Waiting for first segment
本次仅抓包|Capture only
正在启动…|Starting…
正在停止并处理最后一个分段…|Stopping and processing final segment…
打开证据失败|Cannot open evidence
抓包目录不可用|Capture directory unavailable
选择会话日志|Select session journal
会话日志|Session journal
选择离线抓包|Select capture
抓包文件|Capture files
所有文件|All files
帧证据|Frame evidence
请先选中一条记录。|Select a record first.
未找到可用的本地模型。|No local models available.
原始帧字段 · 本地解释|Frame fields and local analysis
使用所选本地模型解释|Explain with selected model
删除记录|Delete records
请在列表中选择记录，可按 Ctrl 或 Shift 多选。|Select records. Use Ctrl or Shift for multiple items.
确认删除|Confirm deletion
永久删除选中的 |Permanently delete the selected 
 条记录？最后一条引用删除后也会清理对应的证据归档。原始抓包仍保存在 captures。| records? Unreferenced archives will be removed. Raw captures remain in captures.
在线解释|Online analysis
在线解释 · 发送前预览|Online analysis · Preview request
完整 HTTPS 接口|HTTPS endpoint
模型名|Model
发送以下摘要及解释指令。密钥仅用于本次请求。|Send this summary with analysis instructions. Key is used for this request.
缺少 API Key|Missing API key
请输入此服务的密钥。OpenAI 官方地址也可读取 OPENAI_API_KEY。|Enter a service key. The OpenAI endpoint can use OPENAI_API_KEY.
确认发送并解释|Send and explain
就绪|Ready
未找到接口，请刷新或检查 Npcap|No adapters found. Refresh or check Npcap.
读取网卡失败|Cannot load adapters
索引或磁盘暂时不可读|Index or disk temporarily unavailable
最近完成 |Last completed 
下方含历史记录|Historical hits shown below
正在停止：|Stopping: 
分段处理失败，已记录|Segment failure logged
监控检查曾间隔 |Monitoring gap: 
 秒| s
 小时| h
未知|Unknown
接收 |Received 
 包 · 丢弃 | packets · Dropped 
 包 · | packets · 
待处理队列峰值 |Peak backlog: 
 段 · | segments · 
采集后端采样峰值 CPU |Peak sampled CPU 
内存 |Memory 
本次已处理分段|Processed segments
帧证据读取失败|Cannot read frame
本地模型解释 · 引用编号已核对|Local explanation · References checked
本地解释未完成|Local explanation failed
离线连接报告|Offline conversations
本机会话摘要|Session summary
报告读取失败|Cannot read report
在线模型解释|Online explanation
在线解释失败|Online analysis failed
已删除 |Deleted 
 条记录、| records, 
 个归档| archives
清理未完成，请核对列表|Cleanup incomplete. Check records.
采集中|Capturing
采集结束|Capture ended
运行中出现错误|Capture error
已停止：|Stopped: 
采集已结束，部分分段处理失败|Capture ended with indexing errors
采集结束，索引有缺口|Capture ended · Index incomplete
成功 |Indexed 
 段，失败 | segments, failures: 
 段。|.
已保存的命中可继续查看。请在会话摘要中核对失败情况。|Saved hits remain available. Check the session summary.
停止原因：|Stop reason: 
监控未正常完成|Capture did not finish normally
证据归档 |Archives 
磁盘可用 |Free disk 
本机流量监控 · 会话摘要|PacketSift · Session summary
开始时间|Started
结束时间|Ended
尚无结束记录|No end recorded
退出码|Exit code
未记录到主动停止请求|No stop request recorded
停止请求|Stop request
未记录|Not recorded
完成分段|Indexed segments
错误事件|Errors
监测时间间隔异常|Monitoring gaps
不可解析的日志行|Unreadable journal lines
规则命中|Rule matches
没有规则统计|No rule statistics
失败分段已补扫|Recovered segments
，仍待补扫|, unresolved
采集质量与资源|Capture quality and resources
驱动报告接收 / 丢弃包数|Driver received / dropped
待处理分段队列峰值|Peak queued segments
采集后端与 dumpcap 采样峰值|Backend and dumpcap sampled peak
，工作集|, working set
TShark 累计 CPU 秒（有读数的分段）|TShark CPU seconds (measured segments)
TShark CPU 有读数的分段|Segments with CPU measurements
TShark 单进程观测到的最大工作集 (MiB)|Peak observed TShark working set (MiB)
文件  |File  
总帧数 |Total frames 
，归入 TCP/UDP 流 |, TCP/UDP frames 
，未归入 |, other 
TCP 流 |TCP streams 
，UDP 流 |, UDP streams 
每行是一条观测到的流；时间跨度只覆盖抓包内记录。字节按原始帧长度统计。|One row per observed stream. Duration covers captured frames. Bytes use original frame lengths.
 帧 / | frames / 
首帧 #|First frame #
，末帧 #|, last frame #
本机记录编号|Local record ID
记录编号|Record ID
规则类型|Rule type
源地址类别|Source address class
目的地址类别|Destination address class
非全局地址|Non-global
全局地址|Global
观察|Observation
未知项|Unknowns
建议核查|Suggested check
"""
EN = dict(line.split("|", 1) for line in PAIRS.splitlines() if line)
import re
PATTERN = re.compile("|".join(map(re.escape, sorted(EN, key=len, reverse=True))))

def translate(text, english):
    return PATTERN.sub(lambda m: EN[m[0]], text) if english else text

class DisplayVar(tk.StringVar):
    def __init__(self, app, value=""):
        self.app = app
        self.source = value
        super().__init__(master=app.root, value=app.tr(value))

    def set(self, value):
        self.source = value
        super().set(self.app.tr(value))
