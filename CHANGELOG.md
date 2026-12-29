# Changelog

## 1.2.0 — 2026-11-16

补齐四类 C2 盲区，规则从 13 条扩到 17 条。

### 新增规则
- `C2-NET-007` 长连接会话：`connections≤3 + duration_mean≥300 + bytes_total≥20000`，覆盖 meterpreter/Chisel 形态。
- `C2-NET-008` SaaS 周期通道：SaaS SNI + 周期 + 小包，覆盖 T1102。
- `C2-NET-009` 域前置：TLS SNI 与 HTTP Host 不一致（新增 `http.host` 采集）。
- `C2-HOST-005` 命名管道：用户目录进程 + 可疑管道名；Sysmon 17/18 已转成 `pipe` 事件。

### 采集与特征
- 双向字节统计（`bytes_in`）、连接时长（`duration`），长连接在关闭前也能被看到。
- 新特征：`up_down_ratio`、`bytes_per_sec`、`sni_host_mismatch`、`sni_saas`。
- `pcap2flows` 输出增加 `host` 列；Sysmon 转换器支持 17/18。

### 数据集
- 新增 session / fronting / saas 三组，`demo` 从 6 组扩到 9 组；host 组增加管道事件。

### 文档
- `docs/FRAMEWORKS.md`：9 类 C2 轮廓的检测矩阵（真 Sliver 实测 + 模型评估），以及剩余盲区（DoH、强规避）。

### 测试
- **40 passed**。

## 1.1.1 — 2026-11-16

真 Sliver 端到端跑通。

- 生成 `imp.exe`（15.07 MB，beacon，`--seconds 5 --jitter 0`），抓包 160 秒 / 1,544 包 / 27 次回连。
- 检测结果：**CRITICAL 100**，NET-001（CV 0.0001）+ NET-003（bytes_cv 0.0002）+ NET-006（无 SNI）。
- 产物入库：`samples/sliver/sliver_mtls.pcapng`、`sliver_mtls.tsv`。
- 回归测试：`test_real_sliver_capture_is_detected`；`verify.ps1` 增加第 4 个扫描检查（共 8 项）。
- 修复 `sliver_lab.ps1` 两个缺陷：
  - rc 中 `--save` 的反斜杠被 Sliver 当转义符吞掉（改为正斜杠 + 兜底收养误命名产物）；
  - `Start-Process -ArgumentList` 未给含空格过滤器加引号，导致 tshark 静默退出（改为单条带引号参数串）。

## 1.1.0 — 2026-11-13

补齐 v1.0 遗留项。

### UI
- 可选 token 鉴权：`ui --token`，`X-Auth-Token` / `?token=`，浏览器首次 401 会自动提示输入。
- SQLite 历史：每次 demo / 实时停止落库，保留最近 200 次；侧栏可回看任意一次的分组。
- 规则开关：勾选即生效（demo 与实时共用同一份规则对象）。

### DNS
- 按 `(client, dns.id)` 把响应配到查询，CNAME/改写答案仍归属原始域名。
- `pcap2flows` 的 DNS sidecar 增加 `id` 列；`scan --dns` 可合并。
- 实时模式区分 query/response，`NXDOMAIN` 比例不再恒为 0。

### 主机事件
- CLI `scan --events`；UI 实时 tail JSONL。
- Sysmon XML → JSONL 转换器 + `collect_sysmon.ps1` 采集脚本。

### Sliver
- `scripts/sliver_lab.ps1`：一条命令完成 排除项 → daemon → operator → generate → 抓包 → 扫描。
- `docs/SLIVER.md` 给出 A/B/C 三条路径（脚本 / 手动 / WSL 交叉编译）。

### 健壮性
- 所有文本入口改用 `utf-8-sig`：PowerShell 写入的 UTF-8 BOM 曾导致事件文件静默解析失败。
- 新增 BOM、DNS id、鉴权、历史、规则开关回归测试。

### 性能实测
- 10k flows 0.37s；100k flows 1.09s（含 Python 启动）。

### 测试
- **33 passed**。

## 1.0.0 — 2026-11-13

首个可交付版本。目标是"可解释、可评测、可复现"，而不是功能数量。

### 检测
- 13 条规则：网络 6 / DNS 3 / 主机 4，全部带 `fp` 与 `break`。
- 规则 DSL：YAML 条件树（all/any/not）+ 数值/字符串/布尔算子 + 特征白名单校验。
- 评分：同组规则累加、封顶 100；四档 verdict。
- `explain` 输出每个叶子条件的实际值与阈值，含未通过项。

### 采集
- 实时：tshark 子进程 → 连接跟踪（SYN/FIN 边界、重复 SYN 去重、尾巴包丢弃）。
- 离线：tshark TSV / Zeek conn+dns / JSONL / CSV；`pcap2flows.py` 将 pcap 转成连接级 flow（含 DNS sidecar）。
- 主机：JSONL 事件；`watch`/UI 支持实时 tail；`sysmon2jsonl.py` 转换 Sysmon XML。

### 界面
- 单页 Web UI（Flask + 原生 JS，无外部依赖）：模式徽标、计数器、网卡/过滤/样本数、Start/Stop、6 个 demo、告警卡片（证据表 + fp/break）、告警流、规则清单。
- `/api/report` 导出当前结果 Markdown。

### 验证与工程
- 29 个 pytest：引擎、特征、规则校验、实时跟踪、Web API、Sysmon 转换、Sigma 导出、bench。
- `bench` 自动生成 `docs/METRICS.md`（数据集矩阵 + CV 阈值曲线）与 `docs/BREAK_TESTS.md`（6 个规避用例）。
- 规则导出：主机规则 → Sigma（4 条），全部规则 → JSON；网络规则明确标注不适用 Sigma。
- 真实流量样本：c2lab 回环、mTLS、mTLS-无 SNI。

### 已知限制
- TLS 1.3 加密 Certificate，被动看不到证书字段；`NET-006` 改用 SNI 缺失 + 固定节拍。
- 实时 DNS 需要抓到响应包才能算 NXDOMAIN 比例。

## 1.3.0 - 2026-11-18

### Added
- `detect` 子命令：整份 pcap → 单一判定（malicious / suspicious / benign / insufficient），
  附 evidence、coverage、blind_spots。见 `docs/DETECT.md`。
- 4 条规则（真实样本驱动）：
  - `C2-NET-010` 直连 IP 明文 + 间隔倍增
  - `C2-NET-011` 上行主导会话（外传）
  - `C2-NET-012` 直连 IP + 奇数端口 + 上行主导
  - `C2-NET-013` 直连 IP 明文低流量通道
- 特征：`interval_growth`（间隔倍率中位数）、`dst_is_ip`、`plaintext`。
- 8 个 `detect` 单测（含"无 TCP 不得判 benign"）。

### Changed
- `C2-NET-007` 增加 `any: [dst_is_ip, sni_missing]`，不再对微软长轮询误报。
- `C2-NET-011` 阈值收紧到 ratio≥50 / 总量≥1 MB，去掉 443 网盘上传误报。
- 规则数 17 → 21。

## 1.3.1 - 2026-11-19

### Fixed
- `C2-NET-010` 在合成良性集上的误报：新增 `growth_fit` 特征（相邻间隔比值落在
  [1.5,2.5] 的比例，阈值 ≥0.6），并要求连接数 ≥5；良性集回到 0 告警。
- `docs/REPORT.md` 因历史编码事故变成乱码，已整体重写为完整项目报告。

### Added
- 特征 `growth_fit`。

## 1.4.0 - 2026-12-29

### Changed
- 仓库清理为纯检测项目：移除样本分析/实验资产（VM 编排脚本、样本包、YARA、
  分析笔记与报告附件），这些内容归入独立的 sample-analysis 项目。
- 重写 README（安装、用法、判定语义、规则表、验证结果、边界）。
- 新增 LICENSE（MIT）与 GitHub Actions CI（3.11–3.13：pytest / validate / demo / detect）。
- 删除过期的 docs/REPORT.pdf、docs/REPORT.html 与 PROJECT_OVERVIEW.md。
