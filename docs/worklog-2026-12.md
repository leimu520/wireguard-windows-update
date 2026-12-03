# 工作记录 — 2026 年 12 月

项目：WireGuard 专版（fork wireguard-windows 1.1.1）
仓库：leimu520/wireguard-windows-update
本期版本：**v1.1.1-20261203**（已发布）

## 时间线

### 12-01 诊断日志 + 网络侧判定

- 新增隧道决策诊断日志 `Data\diagnostics-<隧道名>.log`：服务降权前打开、显式 DACL
  （SYSTEM/管理员全权 + Users 只读），5 MiB 轮转留一份 `.1`，只记决策事件。
  起因是环形日志被驱动与管理器挤占、`Data` 目录普通用户读不到，事后回溯实际不可行。
- 新增网络侧四信号判定 `reconnect.CheckNetwork`：路由表 / 网关 ICMP / TCP 字面地址
  （绑定接口源地址）/ 公共 DNS，`ReconnectNetCheck=all|any|off` 合并。
  断网期间不解析不重建，网络回来立即恢复；离线满 5 分钟有"盲"恢复保险阀。
- 隧道服务运行期配置失败不再退出（后台重试 2s→5min）+ SCM 恢复动作（非 0 退出码
  5s/30s/每 5 分钟）。症状"断网久后客户端直接断开要手动点连接"由这条根治。

### 12-02 第二轮全面代码审计

- 7 个问题，修复 6 个（1 高危：崩溃时删服务记录会架空 SCM 恢复动作）：
  metric 组合排序、多网卡信号并发、探测每拍一次、静默窗退避污染、
  NETWORK-BACK 事件配对、v6-only 解析目标。
- 14 种网络拓扑走查（有线/WiFi/双路由器/虚拟网卡/APIPA/split-tunnel 等），
  结论记录在 `docs/review-2026-12-01.md` 第 12 节。

### 12-03 检测项选择、UI 修正、发布

- 新配置键 `ReconnectNetCheckSignals`：四个检测项复选框，想跑哪几项勾哪几项；
  状态框可见"启用的检测"与实时 `信号=up/down (详情)`。
- UI 轮（用户截图驱动）：跨分组标签列同宽对齐、中文标签冒号统一半角
  （全角冒号字形导致"隧道自愈"行看起来没对齐）、标签恢复右对齐。
- 诊断日志查看器：修复打开即全选（walk 的 DLGC_HASSETSEL）、加滚动条、
  打开显示最新日志且刷新时保持阅读位置。
- 发布：CHANGELOG → push → CI 构建通过；自建 release `v1.1.1-20261203`
  （API 发布，说明文字自行控制）。

## 配置参数（`[Interface]` 段，只对该隧道生效）

| 键 | 默认 | 说明 |
|---|---|---|
| AutoReconnect | on | 隧道自愈总开关（off 时全部参数无效） |
| ReconnectMethod | http | 探测方式：http（任何状态码都算通）/ tcp |
| ReconnectProbe | 空 | 探测目标 `host:port`；为空时改用握手陈旧度判定（需 peer 配 PersistentKeepalive） |
| ReconnectInterval | 5s | 探测间隔 |
| ReconnectTimeout | 3s | 单次探测超时（自动夹到 ≤ 间隔） |
| ReconnectThreshold | 3 | 连续失败几次判定断线 |
| ReconnectWebhook | 空 | 企业微信机器人 URL，断线/恢复/放弃时推送 |
| ReconnectNetCheck | all | 网络判定合并方式：all=全部失败才判无网；any=任一失败即判无网；off=独立关闭 |
| ReconnectNetCheckTargets | 空 | TCP 检测目标列表，逗号分隔；空用内置集（含 IPv6） |
| ReconnectNetCheckSignals | 空 | 启用的检测项子集，逗号分隔（route/gateway/tcp/dns）；空=全部 |

导出只写非默认项；空白配置不会多出一行。**官方原版客户端不认识这些键会拒收
整份配置**，配置文件只在本改版客户端之间交换。

## 发布状态

- 正式发布：<https://github.com/leimu520/wireguard-windows-update/releases/tag/v1.1.1-20261203>
- CI 滚动构建：release `zhuanban-latest`（每次 push master 自动重建，说明固定）
- 发版流程：改 `CHANGELOG.md` → push → 本地组 dist 打 zip → GitHub API 创建
  release 并上传（说明文字自己写，几行为宜）。

## 已知限制

- gateway 信号只有 IPv4 ICMP：v6-only 上行 + `ReconnectNetCheck=any` 组合不可用
  （all 模式下 tcp/dns 兜住）；双栈且 v6 路由 metric 更低时 gateway 可能误测，
  同样由 tcp/dns 兜住。
- PPP/WWAN 类 on-link 默认路由上行会被路由信号判离线（5 分钟盲恢复兜底）；
  拨号场景已基本消失，暂不处理。
- 构建未签名：Defender 报 `Trojan:Script/Wacatac.H!ml` 为 ML 启发式误报，
  按 README 的 sha256 核对后还原/排除，或向 Microsoft 提交样本。
- `schtasks.exe` 在部分安全策略环境被拉黑时，`/dumplog` 不可用，现场日志只能
  走诊断日志文件（普通用户可直接读）。

## 相关文档

- 功能详细设计：`docs/autoreconnect.md`
- 审计与多环境走查：`docs/review-2026-12-01.md`
- 用户可见变更：`CHANGELOG.md`
- 构建方法：`docs/buildrun.md`
