# C2Sentinel v1.4.0

[![ci](https://github.com/jieguo2006/C2Sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/jieguo2006/C2Sentinel/actions/workflows/ci.yml)
[![license](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**离线 C2 流量研判器：输入一份 pcap，输出一个判定 —— `malicious` / `suspicious` / `benign` / `insufficient`。**

不是实时 IDS，不是沙箱，也不是"分数越高越可疑"的黑盒：
每条判定都能追到「哪条规则、哪个条件、哪条 flow」，并且会告诉你**这一次到底看清了多少**
（`coverage` / `blind_spots`）。

```powershell
python -m c2sentinel detect --input samples\lab_beacon.tsv -v
```

```
input=samples\lab_beacon.tsv  rules=21  flows=14  tcp=14  dns=0
VERDICT: MALICIOUS  score=80  confidence=high
  C2 evidence found (score 80); strongest: C2-NET-001 on 127.0.0.1 -> 127.0.0.1:8443/tcp
  evidence:
    - C2-NET-001   127.0.0.1 -> 127.0.0.1:8443/tcp  (+80)
        interval_cv=0.003 lt 0.1; connections=14 gte 12; interval_mean=3.047 between [2, 300]
```

## 为什么用它

大多数规则引擎只会说"有告警"或"没告警"。真实场景恰恰卡在中间：
一份 208 包、**0 条 TCP** 的抓包，旧版只打印 `no alerts`，使用者会读成"安全"。
C2Sentinel 在这里明确回答 **`insufficient`（我没看清）**，并列出盲区。

## 安装

```powershell
pip install -r requirements.txt      # flask, PyYAML, pytest
# 可选：tshark（解析 .pcap/.pcapng 时需要；只喂 TSV 则不需要）
```

Python 3.11+，Windows / Linux 均可；`verify.ps1` 需要 Windows PowerShell 5.1。

## 快速开始

```powershell
python -m c2sentinel detect --input x.pcapng -v --json out.json   # 主入口
python -m c2sentinel detect --input x.tsv                          # 也接受已解析的 TSV
python -m c2sentinel demo                                           # 9 组合成数据集回归
python -m c2sentinel validate                                       # 21 条规则自检
python -m c2sentinel explain --input x.tsv --group "1.2.3.4:6666"  # 逐条件解释
python -m c2sentinel scan --input x.tsv                             # 逐组告警明细
python -m c2sentinel bench                                          # 重新生成 METRICS / BREAK_TESTS
python -m c2sentinel ui --open                                      # 本地 Web 面板
python -m c2sentinel watch --iface loopback                         # 实时抓包
python -m c2sentinel export --format sigma --out rules\export
```

Windows 一键验收：

```powershell
powershell -ExecutionPolicy Bypass -File .\verify.ps1
# 期望输出：checks=8 failed=0
```

## 判定语义

| 判定 | 含义 | 触发 |
|---|---|---|
| `malicious` | 高置信度 C2 | 至少一个流组落到 `HIGH`/`CRITICAL`（组分数 ≥60） |
| `suspicious` | 有 C2 特征但证据不完整 | 最高只到 `MEDIUM`（35–59） |
| `benign` | 已评估、未发现 C2 特征 | 无命中 **且** 覆盖率达标（有 TCP、flows ≥5） |
| `insufficient` | 无法判定 | 无 TCP 会话 / flows < 5 |

输出契约见 [`docs/DETECT.md`](docs/DETECT.md)。

## 21 条规则

| 组 | 规则 | 打什么 |
|---|---|---|
| 网络 | `NET-001/002` | 周期回连（低抖动 / 带抖动） |
| 网络 | `NET-003/004` | 等长心跳 / 低慢通道 |
| 网络 | `NET-005` | 稀有目的 + 周期接触 |
| 网络 | `NET-006` | 直连 IP 的 TLS 固定节奏 |
| 网络 | `NET-007` | 长连接低速率（仅直连 IP / 无 SNI） |
| 网络 | `NET-008/009` | SaaS 当通道 / 域前置 |
| 网络 | `NET-010` | 直连 IP 明文 + 间隔倍增（`growth_fit ≥0.6`、连接 ≥5） |
| 网络 | `NET-011` | 上行主导会话（ratio ≥50、≥1 MB、≥30 s） |
| 网络 | `NET-012` | 直连 IP + 奇数端口 + 上行主导 |
| 网络 | `NET-013` | 直连 IP 明文低流量通道（≥2 次连接） |
| DNS | `DNS-001/002/003` | 高熵子域 / NXDOMAIN 爆发 / TXT 密集 |
| 主机 | `HOST-001…005` | 隐藏 shell / RWX 页 / Run 键 / ntdll 改写 / 命名管道 |

每条规则在 YAML 里都必须写 `fp`（误报面）和 `break`（绕过面），否则 `validate` 报错。

**`NET-010…013` 是用真实恶意样本校准出来的**：原有 17 条规则瞄准"低抖动周期心跳"，
对在野样本（明文直连 + 指数退避 + 大上行）**零命中**；补上这四条后同一份抓包判定 `malicious`（score 100）。

## 验证结果

| 验证项 | 结果 |
|---|---|
| 单元/集成测试 | **50 passed** |
| 规则静态校验 | 21 条全部 valid |
| 合成数据集矩阵 | 9 组全部符合预期，**良性集 0 告警** |
| 一键验收 | `checks=8 failed=0` |
| 真实样本（本地实测，抓包不随仓库分发） | 6 份 C2 抓包全部 ≥ suspicious，5 份 malicious；1 份无 TCP 抓包判 `insufficient` |

> 真实恶意抓包涉及在野样本，仅保留在分析环境；仓库里只附带可直接公开的合成/实验室样本
> （`samples/*.tsv`）。复现方式见 `docs/DETECT.md`。

## 仓库结构

```
c2sentinel/        引擎：features / engine / detect / ingest / rules / watch / web
rules/             21 条 YAML 规则（net / dns / host）
tests/             50 个用例，含"无 TCP 不得判 benign"
scripts/           pcap2flows.py（pcap → flows TSV + DNS sidecar）
docs/              DETECT / REPORT / METRICS / BREAK_TESTS
samples/           合成与实验室流量 TSV + UI 截图
verify.ps1         一键验收（8 项）
```

## 已知边界

1. 不看载荷：无解密能力，判据全部来自元数据（节奏、字节、端口、SNI、上下行比）。
2. 小流量 C2（<100 KB）只能到 `suspicious`——阈值取舍，不是实现缺陷。
3. `NET-007` 对"无 SNI 的长连接"仍可能误报，需要目的 IP 白名单配合。
4. `DNS-002` 在 `in-addr.arpa` 反向解析密集时会误报。
5. 规则人工编写，不含机器学习；未知形态的 C2 不在覆盖范围内。

## 文档

- [`docs/DETECT.md`](docs/DETECT.md) —— 研判器定位、四态契约、实测表
- [`docs/REPORT.md`](docs/REPORT.md) —— 项目报告：架构、规则、评测、结果
- [`docs/METRICS.md`](docs/METRICS.md) —— 数据集矩阵与阈值扫描（`bench` 生成）
- [`docs/BREAK_TESTS.md`](docs/BREAK_TESTS.md) —— 规避手法与结论
- [`CHANGELOG.md`](CHANGELOG.md)

## License

MIT，见 [`LICENSE`](LICENSE)。
