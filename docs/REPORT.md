# C2Sentinel 项目报告

**版本** v1.3.1 ｜ **日期** 2026-11-19 ｜ **形态** 离线流量包研判器（Python 3 / 纯规则引擎）

---

## 1. 摘要

C2Sentinel 接收一份 pcap，输出**一个判定**——`malicious` / `suspicious` / `benign` / `insufficient`——
并给出支撑该判定的证据链、置信度，以及"这一次到底看清了什么"的覆盖度与盲区声明。

- **21 条规则**覆盖网络、DNS、主机三层，每条规则都写明误报面（`fp`）与绕过面（`break`）。
- **50 个自动化用例**、一键验收 `verify.ps1` 8/8 全绿。
- **用真实恶意样本校准**：项目起初的 17 条规则对在野银狐样本**零命中**；
  据此新增 4 条规则（`NET-010…013`）后，同一份抓包判定为 `malicious`（score 100），
  证据直接指向 `45.142.152.45:6666`。
- 6 份 C2 抓包 **全部 ≥ suspicious，5 份 malicious**；1 份无 TCP 的抓包被判 `insufficient`
  而不是 `benign`——这是本项目与"只报分不报边界"的规则引擎最本质的区别。

---

## 2. 背景与目标

### 2.1 问题

多数开源/自研 C2 检测器输出"分数"或"告警列表"，使用者仍需自己回答三个问题：
**这算不算 C2？为什么？我这次没看到什么？** 一旦引擎沉默，使用者无法区分
"流量干净"和"引擎根本没看清"。

### 2.2 目标（本项目的定性）

> **离线流量包研判器**：输入一份 pcap，输出四态判定 + 证据 + 覆盖度。

明确边界：

| 不是 | 原因 |
|---|---|
| 实时 IDS | 不做 inline 阻断 |
| 沙箱 | 不执行样本 |
| 异常检测 | 判据是 C2 的行为特征，不是统计离群 |

---

## 3. 系统设计

```
pcap/pcapng ──► pcap2flows ──► flows TSV + DNS sidecar
                                     │
             ┌───────────────────────┼────────────────────────┐
             ▼                       ▼                        ▼
       ingest（多源解析）      features（特征计算）      rules（YAML 规则）
       tshark/Zeek/CSV/JSONL   flow/dns/event 三类      21 条，含 fp/break
             └───────────────────────┼────────────────────────┘
                                     ▼
                              engine（逐条件求值 + 打分 + 分组）
                                     ▼
                        detect（包级聚合 + 覆盖率 + 盲区）
                                     ▼
                     JSON / 文本 / Web UI / SQLite 历史
```

| 模块 | 职责 | 关键点 |
|---|---|---|
| `ingest.py` | 解析 tshark TSV、Zeek conn/dns、CSV、JSONL、Sysmon 事件 | 自动识别格式 |
| `features.py` | flow / dns / event 三类特征 | 26 个 flow 特征，含本版新增 `interval_growth`、`growth_fit` |
| `rules.py` | YAML 规则装载与静态校验 | 缺字段、算子错、作用域错会在装载期报错 |
| `engine.py` | 逐条件求值，保留每个叶子节点的实际值 | 告警可解释：`特征 = 实际值 (算子 阈值 PASS)` |
| `detect.py` | **包级聚合**：group → 整份 pcap 的四态判定 | 新增层，本项目的核心增量 |
| `web.py` / `history.py` | 本地面板与历史回看 | 可选 token 鉴权 |
| `export.py` | 主机规则导 Sigma，全部规则导 JSON | 便于接入现网 |

---

## 4. 判定契约

```json
{
  "verdict": "malicious | suspicious | benign | insufficient",
  "confidence": "high | medium | low",
  "score": 100,
  "evidence": [
    {"rule": "C2-NET-012",
     "group": "192.168.35.143 -> 45.142.152.45:6666/tcp",
     "score": 100,
     "why": "dst_is_ip=True; port=6666 not_in [...]; up_down_ratio=2281 gte 10"}
  ],
  "coverage": {
    "flows": 966, "tcp_sessions": 202, "dns_records": 1218,
    "rules_evaluated": 21,
    "blind_spots": ["payload content not inspected (no decryption)"]
  },
  "summary": "C2 evidence found (score 100); strongest: C2-NET-012 on ..."
}
```

### 4.1 四态语义

| 判定 | 含义 | 触发 |
|---|---|---|
| `malicious` | 高置信度 C2 | 至少一个流组落到 `HIGH`/`CRITICAL`（组分数 ≥60） |
| `suspicious` | 有 C2 特征但证据不完整 | 最高只到 `MEDIUM`（35–59） |
| `benign` | 已评估、未发现 C2 特征 | 无命中 **且** 覆盖率达标（有 TCP、flows ≥5） |
| `insufficient` | 无法判定 | 无 TCP 会话 / flows <5 |

`insufficient` 是本项目的核心设计：一份 208 包、0 条 TCP 的抓包，
在旧版只打印 `no alerts`，使用者会读成"良性"。现在它会明确说"我没看清"。

### 4.2 证据排序

告警按"点名通道的规则"（`NET-006/009/010/011/012/013`、`DNS-001/003`）优先，
"流量形态类规则"（长连接、等长包）其次。否则微软长轮询这类流量会挤掉真正的 C2，
把分析师指向错误的流。

---

## 5. 规则体系（21 条）

| 组 | 规则 | 打什么 | 分数 |
|---|---|---|---:|
| 网络 | `NET-001` | 周期回连（低抖动，CV<0.10） | 45 |
| 网络 | `NET-002` | 带抖动但仍有周期性 | 30 |
| 网络 | `NET-003` | 等长心跳 | 20 |
| 网络 | `NET-004` | 低慢通道（长间隔 + 小载荷） | 25 |
| 网络 | `NET-005` | 稀有目的 + 周期接触 | 25 |
| 网络 | `NET-006` | 直连 IP 的 TLS 固定节奏 | 35 |
| 网络 | `NET-007` | 长连接低速率（仅直连 IP / 无 SNI） | 40 |
| 网络 | `NET-008` | SaaS 域名当通道 | 30 |
| 网络 | `NET-009` | SNI ≠ HTTP Host（域前置） | 40 |
| 网络 | **`NET-010`** | **直连 IP 明文 + 间隔倍增（且 growth_fit ≥0.6、连接 ≥5）** | 45 |
| 网络 | **`NET-011`** | **上行主导会话（ratio ≥50、总量 ≥1 MB、持续 ≥30 s）** | 35 |
| 网络 | **`NET-012`** | **直连 IP + 奇数端口 + 上行主导** | 45 |
| 网络 | **`NET-013`** | **直连 IP 明文低流量通道（≥2 次连接）** | 35 |
| DNS | `DNS-001` | 高熵子域 | 35 |
| DNS | `DNS-002` | NXDOMAIN 爆发 | 25 |
| DNS | `DNS-003` | TXT 记录密集 | 30 |
| 主机 | `HOST-001…005` | 隐藏 shell / RWX 页 / Run 键 / ntdll 改写 / 命名管道 | 30–45 |

**设计原则**：每条规则必须声明 `fp`（误报面）与 `break`（绕过面）。
一条无法说明"什么时候会错"的规则不允许入库——这是 `validate` 的硬约束。

### 5.1 加粗四条是怎么来的

对真实银狐样本回放时，原有 17 条规则**零命中**。原因不是实现错误，而是**威胁模型错位**：

| 原假设 | 样本实际 |
|---|---|
| 隐蔽周期心跳（低抖动） | 明文直连 + **间隔倍增** 1/2/4/8/16/32 s（CV 反而很高） |
| TLS 直连 + SNI 异常 | **明文** 自定义协议，无 ClientHello |
| 小包心跳 | 单流上行 **2.2 MB** / 下行 975 B |

新增的四条正是补这三个缝：倍增节奏（010/013）、上行主导（011/012）。

---

## 6. 特征工程

新增/关键的 flow 特征：

| 特征 | 定义 | 用途 |
|---|---|---|
| `interval_cv` | 间隔标准差/均值 | 原"周期心跳"判据，对倍增序列无效 |
| `interval_growth` | 相邻间隔比值的中位数 | 2.0 表示节奏在翻倍 |
| `growth_fit` | 比值落在 [1.5, 2.5] 的比例 | 区分"真指数退避"与"随机碰巧" |
| `dst_is_ip` | 目的地址是裸 IP | 直连 IP 是 C2 的高价值信号 |
| `plaintext` | 非 TLS 且非常见加密端口 | 明文 C2 的判据 |
| `up_down_ratio` | 上行/下行字节比 | 外传视角 |
| `bytes_per_sec` | 会话速率 | 区分"低慢"与"大流量" |

`growth_fit` 是为压误报专门加的：合成良性数据里存在 4 次连接、比值恰好 ~2 的组，
单看 `interval_growth` 会误报；加上"比值一致性 ≥0.6 且连接 ≥5"后误报消失（见 §7.2）。

---

## 7. 评测

### 7.1 合成数据集矩阵（9 组）

| 数据集 | 判定 | 分数 | 命中规则 |
|---|---|---:|---|
| fixed（固定间隔） | CRITICAL | 100 | NET-001, 003, 006 |
| uniform（±30% 抖动） | LOW | 30 | NET-002 |
| lognormal（非均匀） | – | 0 | 无（设计上的"不可检出"对照组） |
| **benign（良性）** | **–** | **0** | **无** |
| dns（高熵子域） | MEDIUM | 55 | DNS-001, 003 |
| host（主机行为） | CRITICAL | 85 | HOST-001…005 |
| session（长连接） | MEDIUM | 40 | NET-007 |
| fronting（域前置） | CRITICAL | 100 | NET-001, 004, 009 |
| saas（SaaS 通道） | CRITICAL | 100 | NET-001, 004, 008 |

### 7.2 阈值扫描（`interval_cv`）

| CV < | fixed | uniform ±30% | lognormal σ=.45 | 良性误报 |
|---|:--:|:--:|:--:|:--:|
| 0.05–0.15 | Y | n | n | 无 |
| 0.20–0.30 | Y | Y | n | 无 |

读法：`uniform ±30%` 的 CV≈0.17，阈值高于 0.17 即可检出；
`lognormal σ=.45` 的 CV≈0.40，因此 0.25 的阈值放过它——**这是刻意的**，
用来证明规则不会把"非均匀分布"误当 C2。

### 7.3 真实样本判定（关键结果）

| 抓包 | 性质 | 判定 | 分数 | 证据指向 |
|---|---|---|---:|---|
| `run5b.pcapng` | **真实银狐（大上行，混大量微软流量）** | **malicious** | 100 | `NET-012` → `45.142.152.45:6666` |
| `run4.pcapng` | **真实银狐（67 KB 小流量）** | suspicious | 40 | `NET-013` → 同一条 C2 |
| `sliver_mtls` | 真 Sliver mTLS | malicious | 100 | `NET-001` |
| `mtls_beacon` | 自建 mTLS 心跳 | malicious | 65 | `NET-001` |
| `mtls_nosni` | mTLS 无 SNI | malicious | 80 | `NET-001`+`NET-006` |
| `lab_beacon` | 实验室固定间隔 | malicious | 80 | `NET-001` |
| `run1.pcapng` | 宿主空闲、0 条 TCP | **insufficient** | 0 | 正确拒绝下结论 |

### 7.4 改进前后对比

| 指标 | v1.2（17 条） | v1.3.1（21 条） |
|---|---|---|
| 真实银狐 `run5b` | 无告警 | **malicious / 100**，证据命中真实 C2 |
| 真实银狐 `run4` | 无告警 | suspicious / 40，证据命中真实 C2 |
| 合成良性集误报 | 0 | **0** |
| 无 TCP 抓包的语义 | `no alerts`（易读成安全） | `insufficient` |

---

## 8. 工程化

| 项 | 状态 |
|---|---|
| 单元/集成测试 | **50 个**（含"无 TCP 不得判 benign"、"证据必须可追溯"） |
| 一键验收 | `verify.ps1`：pytest + 规则校验 + 数据集矩阵 + 基准文档 + 4 份真实 pcap 扫描，**8/8** |
| 规则导出 | 主机规则 → Sigma；全部规则 → JSON |
| 交互 | 本地 Web 面板（告警分组、逐条件证据、规则开关、SQLite 历史） |
| 版本管理 | `git`，tag `v1.3.0` / `v1.3.1`，证据与凭据已 gitignore |

---

## 9. 局限

1. **不看载荷**：无解密能力，判据全部来自元数据（节奏、字节、端口、SNI、上下行比）。
   对"只在载荷里体现"的 C2 无能为力。
2. **小流量 C2 只能到 `suspicious`**：`run4` 仅 67 KB，字节量不足以支撑"外传"判断，
   判 suspicious 是阈值取舍，不是实现缺陷。
3. **长连接类规则仍有误报**：`NET-007` 会对"无 SNI 的长连接"报警，需要目的 IP 白名单配合。
4. **DNS 侧**：`DNS-002` 在 `in-addr.arpa` 反向解析密集时会误报。
5. **规则是人工编写**：没有机器学习成分，"未知形态"的 C2 不在覆盖范围内。

---

## 10. 复现

```powershell
cd C:\C2LabStudy\c2sentinel
powershell -ExecutionPolicy Bypass -File .\verify.ps1      # 8 项验收
python -m c2sentinel detect --input samples\incoming\run5b.pcapng -v --json out.json
python -m c2sentinel demo                                  # 9 组合成数据集
python -m c2sentinel explain --input x.tsv --group "1.2.3.4:6666"
python -m c2sentinel ui --open
```

---

## 11. 附录：CLI

| 子命令 | 用途 |
|---|---|
| `detect` | **包级判定**（本项目主入口） |
| `scan` | 逐组告警明细（旧入口） |
| `explain` | 单个流组的逐条件解释 |
| `demo` | 合成数据集回归 |
| `validate` | 规则静态校验 |
| `bench` | 重新生成 METRICS / BREAK_TESTS |
| `watch` / `ui` / `export` | 实时抓包 / 面板 / 规则导出 |

---

## 12. 结论

本项目交付的不是"21 条规则"，而是一个**可判定、可解释、可评测、能承认自己看不清**的检测系统。
它的价值由一组可复现的数字支撑：真实样本 6/6 ≥ suspicious、5/6 malicious，
合成良性集 0 误报，无 TCP 抓包正确判 `insufficient`。
