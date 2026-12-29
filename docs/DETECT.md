# 流量包研判器（`detect`）—— 定位、契约与实测

## 1. 一句话定位

> 输入一份 pcap，输出**一个判定**：`malicious / suspicious / benign / insufficient`，
> 附带证据、分数、置信度，以及"这次到底看清了什么"（coverage / blind_spots）。

它不是实时 IDS（不做 inline 阻断），不是沙箱（不执行样本），也不是异常检测
（判据是 C2 的行为特征，不是统计离群）。

## 2. 判定语义

| 判定 | 含义 | 触发条件 |
|---|---|---|
| `malicious` | 高置信度 C2 | 至少一个流组落到 `HIGH`/`CRITICAL`（组分数 ≥60） |
| `suspicious` | 有 C2 特征但证据不足以下结论 | 最好只有 `MEDIUM`（35–59） |
| `benign` | 已评估且未发现 C2 特征 | 无命中，且覆盖率达标（有 TCP、flows ≥5） |
| `insufficient` | 无法判定 | 无 TCP 会话 / flows <5 —— **"没告警"不等于"安全"** |

`insufficient` 是这一层存在的理由：`run1`（208 包、0 条 TCP）在旧版只会打印
`no alerts`，用户会读成"良性"。

## 3. 输出契约

```json
{
  "source": "samples/incoming/run5b.pcapng",
  "verdict": "malicious",
  "confidence": "high",
  "score": 100,
  "evidence": [
    {"rule": "C2-NET-012", "group": "192.168.35.143 -> 45.142.152.45:6666/tcp",
     "score": 100, "why": "dst_is_ip=True; port=6666 not_in [...]"}
  ],
  "coverage": {"flows": 966, "tcp_sessions": 202, "dns_records": 1218,
               "rules_evaluated": 21, "blind_spots": ["payload content not inspected ..."]},
  "summary": "C2 evidence found (score 100); strongest: C2-NET-012 on ..."
}
```

`evidence` 的排序优先"点名的通道类规则"（直连 IP / 无 SNI / 奇数端口 / 上行主导），
其次才是"流量形态类规则"（长连接、等长包）——否则微软长轮询这类流量会挤掉真正的 C2。

## 4. 这次为真实样本新增的 4 条规则

| 规则 | 打什么 | 为什么原来的 17 条抓不到 |
|---|---|---|
| `C2-NET-010` | 直连 IP + 明文 + 连接间隔**倍增**（1/2/4/8/16/32 s，`growth_fit ≥0.6`、连接 ≥5） | `NET-001` 用 `interval_cv`（抖动），倍增序列的 CV 反而很高 |
| `C2-NET-011` | 单会话**上行 ≫ 下行**（ratio ≥50、总量 ≥1 MB、持续 ≥30 s） | 原来没有"外传"视角，只有"心跳"视角 |
| `C2-NET-012` | 直连 IP + 奇数端口 + 上行主导 | 真实样本 `45.142.152.45:6666` 恰好落在"非 443 明文"盲区 |
| `C2-NET-013` | 直连 IP + 明文 + 奇数端口 + ≥2 次连接（低流量也能报） | 小样本轮（67 KB）没有足够字节触发上行类规则 |

同时收紧 `C2-NET-007`（长连接）：加 `any: [dst_is_ip, sni_missing]`，
避免把微软长轮询判成 C2。

## 5. 实测（`python -m c2sentinel detect --input <pcap>`）

> 下表抓包来自分析环境，**不随仓库分发**（真实恶意流量）。仓库内可直接运行的是
> `samples/*.tsv` 中的实验室样本（见 §7）。

| 抓包 | 性质 | 判定 | 分数 | 置信度 | 是否指向真实 C2 |
|---|---|---|---:|---|---|
| `run5b.pcapng` | **真实银狐（大上行，混有大量微软流量）** | **malicious** | 100 | high | ✅ `NET-012 → 45.142.152.45:6666` |
| `run4.pcapng` | **真实银狐（小流量 67 KB）** | suspicious | 40 | medium | ✅ `NET-013 → 45.142.152.45:6666` |
| `sliver_mtls.pcapng` | 真 Sliver mTLS | malicious | 100 | high | ✅ `NET-001` |
| `mtls_beacon.pcapng` | 自建 mTLS 心跳 | malicious | 65 | medium | ✅ |
| `mtls_nosni.pcapng` | mTLS 无 SNI | malicious | 80 | high | ✅ |
| `lab_beacon.pcapng` | 实验室固定间隔回连 | malicious | 80 | high | ✅ |
| `run1.pcapng` | 宿主空闲（0 条 TCP） | **insufficient** | 0 | low | — 正确拒绝下结论 |

**读法**：6 份 C2 抓包全部 ≥ suspicious，5 份 malicious；
唯一没到 malicious 的是 `run4`——它只有 67 KB、3 次短会话，字节量不足以支撑
"外传"判断，判 `suspicious` 是诚实的。

## 6. 已知边界（写进报告，不藏）

1. **不看载荷**：无解密能力，判据全部来自元数据（节奏、字节、端口、SNI、上下行比）。
2. **长连接类规则仍有误报**：`NET-007` 会对"无 SNI 的长连接"报警，需要目的 IP 白名单配合。
3. **小流量 C2 只能到 suspicious**：这是阈值取舍，不是实现缺陷。
4. **DNS 侧**：`C2-DNS-002` 在 `in-addr.arpa` 反向解析密集时会误报，已知。

## 7. 用法

```powershell
# 单个包
python -m c2sentinel detect --input capture.pcapng -v --json out.json

# 已有 flows TSV 也可以直接喂（仓库自带实验室样本）
python -m c2sentinel detect --input samples\lab_beacon.tsv

# 带主机事件（可选）
python -m c2sentinel detect --input capture.pcapng --events events.jsonl
```

`-v` 额外打印 `blind_spots`；`--json` 输出上文契约里的结构。
