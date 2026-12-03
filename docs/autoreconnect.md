# 端点地址变化后自动重连

## 上游为什么做不到

配置文件里 `Endpoint` 写的是主机名时，WireGuard 只在**隧道启动那一刻**解析一次
（`conf.Config.ResolveEndpoints()`，见 `conf/dnsresolver_windows.go`），把结果**就地覆盖**
掉主机名，然后这个 IP 就被写进驱动，一直用到隧道停止。

中心端是动态公网地址时，变化的是 DNS 里的 A 记录，不是我们的配置，所以本机侧没有任何东西会
察觉：会话继续往旧地址打握手，隧道一直不通，直到有人手动重启隧道。本版把这套检测与恢复做进 Windows 客户端本身。

功能是**客户端自身的能力，每个配置文件独立开关**：一切参数存在该隧道的 `.conf` 里，只对
它自己生效。

## 设计原则

实现的样子基本是被这四条约束推出来的，先说清楚它们，后面的细节才好读：

1. **只做客户端自己的事。** 不新增协议字段、不要求服务端配合、不碰 WireGuardNT 驱动。
   所有动作都走驱动本来就提供的能力（重新下发配置、替换 peer），所以对端跑原版 WireGuard 照样工作。
2. **参数属于隧道，不属于程序。** 隧道服务是**每条隧道一个进程**，它只读自己那一份配置文件。
   做成全局开关就得额外发明一套存储和同步机制，所以七个参数全部写在 `[Interface]` 段里，
   跟着隧道导出/导入走。
3. **只在有证据时动手。** 判定要求连续 N 次失败；恢复动作发出后，还要等下一次检查确认"隧道确实
   回来了"才算数。误判的代价是非对称的：把一条健在的隧道反复重建，比晚恢复一分钟糟糕得多。
4. **不放弃，但不假装知道。** 恢复动作永不停止（退避到 60 秒一次），可是**做不到的事情不做表态**：
   既没配探针、又没设 `PersistentKeepalive` 时，看门狗不去猜，而是在日志里说明缺什么。

### 数据流

```text
隧道服务进程（wireguard.exe /tunnelservice HOME.conf.dpapi）
  │
  ├─ 启动
  │    读配置 → 快照端点主机名（reconnectHosts）
  │            → ResolveEndpoints 就地把域名覆盖成 IP → 下发驱动
  │    （快照必须发生在覆盖之前：域名一旦被 IP 顶掉就再也找不回来了）
  │
  ├─ 看门狗 goroutine（每 ReconnectInterval）
  │    探测 ── 配了探针就 reconnect.Probe(探针)
  │         └ 没配就用驱动里 peer 的 LastHandshake 陈旧度
  │    连续 N 次不健康 → 判定断开
  │    恢复 ── resolveEndpointHost（三级解析，优先采纳与当前不同的地址）
  │         → config.Peers[i].Endpoint.Host = 新地址
  │         → adapter.SetConfiguration(config.ToDriverConfiguration())
  │         → 下一次检查确认是否真的恢复
  │
  └─ interfaceWatcher goroutine（网络变化时同样重下发配置）
       └─ 与看门狗共用同一个 conf.Config，靠同一把 configMutationLock 串行化

GUI 进程
  └─ 状态框：自己发探测 + 经 IPC 读驱动状态（RuntimeConfig），按同一套规则给结论
```

有一点是刻意如此、也值得使用者知道：**看门狗和界面之间没有状态通道**。状态框显示的是它自己
现场测出来的结果，不是服务端看门狗的内部计数。要打通就得让服务落状态文件再加一条 IPC，
那是另一件事；现在这样至少不会出现"界面显示的和实际发生的不一致"。

## 做了什么

| 层 | 位置 | 作用 |
| --- | --- | --- |
| 探测 | `reconnect/probe.go`（新包） | HTTP/TCP 探测、延迟测量、默认值、握手阈值。隧道服务与 UI 共用同一份，两边测的东西和判定规则不会跑偏 |
| 配置 | `conf/parser.go`、`conf/writer.go` | 认 7 个新键并原样回写，保证在 GUI 编辑器里改完保存不丢键 |
| 解析 | `conf/dnsresolver_windows.go` | 导出 `ResolveHostnameOnce`（单次、不重试）与 `FlushResolverCache`（`dnsapi.dll!DnsFlushResolverCache`） |
| 看门狗 | `tunnel/reconnect.go` | 健康判定、多级重解析、端点重下发、退避、告警 |
| 接入 | `tunnel/service.go` | 隧道 Up 之后启动看门狗，服务停止时优雅退出；解析前先快照原始主机名 |
| 并发 | `tunnel/interfacewatcher.go` | 网络变化回调也会重下发同一份 `conf.Config`，与看门狗共用一把锁 |
| 界面 | `ui/tunnelspage.go`、`ui/reconnectdialog.go` | 隧道页左下角两个按钮 + 状态框 + 参数框 |
| 高亮 | `ui/syntax/highlighter.go` | 登记 7 个新键，否则编辑器会把它们标红 |

## 界面

隧道列表页底部左侧（「编辑」按钮那一条的最左边）多两个按钮，选中某条隧道后可用：

**Reconnect status** —— 只读状态框，每 5 秒自动刷新一次，另有「Probe now」立即探一次：

| 行 | 含义 |
| --- | --- |
| Tunnel / Automatic reconnect / Probe method / Probe target / Probe interval / Probe timeout / Failures tolerated | 该隧道当前的探测配置（来自存储的配置，不是运行中的服务） |
| Current endpoint | 驱动里此刻实际在用的对端地址 |
| Last handshake | 上次完成握手距今多久（同样来自驱动） |
| Traffic | 收发字节 |
| Probe result | 本次探测结果，HTTP 时含状态码 |
| Latency | 本次探测往返毫秒数 |
| Failures in a row | **本框打开期间**连续失败次数 |
| Network check | 网络检测的配置（关闭 / 全部失败才判定 / 任一失败即判定） |
| Network | 现场跑一遍网络检测得到的结论：本机网络正常 / 没有可用网络 |
| Network detail | 四个信号各自的结果，出问题时靠这一行定位 |
| Assessment | 这一行说的不只是「好/坏」，而是**服务正在做什么**： |
| （按钮）查看日志 | 左下角，打开本功能的专属日志（见「诊断日志」一节） |
|  | 隧道正常 → 「隧道正常，正在转发流量」 |
|  | 偶尔失败 → 「暂未收到响应（第 2/3 次失败）：…」，还不到动作阈值 |
|  | 网络断着 → 「隧道不通，且本机没有网络：服务已暂停恢复，等网络恢复后会自动重建隧道」 |
|  | 网络正常但隧道不通 → 「服务正在恢复（重解析地址 → 重建 peer → 换源端口）」 |
|  | 网络检测被关掉 → 明确说明服务无法判断本机是否离线，只能一直重试 |

两点必须说清：

- 判定结果是在 **UI 进程里实测**出来的。隧道服务和 UI 之间没有状态通道，UI 拿到的是驱动里的
  实时状态（经管理服务 IPC）+ 自己发出的探测。好处是数字是现场测的；代价是
  「Failures in a row」是**这个框自己的计数**，不是服务端看门狗的内部计数。
- 状态框只读，不改任何东西。真正动手重连的是隧道服务里的看门狗。

**Reconnect parameters** —— 该隧道的功能总开关与全部探测参数：启用/停用、探测方式、探测地址、
探测间隔、探测超时、连续失败阈值、告警 Webhook，以及**网络检测开关**（关闭 / 全部失败才判定（推荐）/
任一失败即判定）和**检测目标**（逗号分隔，留空用内置目标）。数值留空表示用默认值（体现在输入框的灰色提示
里）。保存前会校验，探测地址的校验直接调用配置解析器的那一份规则（`conf.ValidateProbeTarget`），
不另抄一套。

**改完会重启该隧道** —— 隧道服务是启动时读一次配置，所以任何参数变更都必须重启隧道才生效。
这一步走的是与「编辑」按钮完全相同的保存流程。

原始配置文件里手写这些键也可以，编辑器接受它们并且不会丢。

状态框底部有一行说明加一个**最近检查时间戳**。说明写的是这个框的作用
（`显示隧道检测的结果。实际的检测与重连由隧道服务执行。`），**不写具体间隔**——5 秒只是默认值，
写进说明会让人以为它固定不变。时间戳则让"它在自己刷新"变成可以核对的事实，而不是要你相信的承诺。

### 标题与版本信息

窗口标题、托盘悬停提示、文件属性里的产品名统一是 **`WireGuard 专版`**（`ui/managewindow.go` 的
`ProductName`，一处定义）。它是写死的而不是走翻译表的：名字不是句子，切语言时不该跟着变。

**上游那个「未签名」提示已经去掉。** 官方构建会检查 exe 的代码签名证书，没有官方证书就判定为
非官方构建，于是把窗口标题改成 `WireGuard (unsigned build, no updates)`
（`ui/ui.go`，由 `manager/updatestate.go` 的 `IsRunningOfficialVersion()` 触发）。本专版必然未签名，
所以这个后缀必然出现；而它给出的信息（"你不会收到自动更新"）对使用者没有任何可操作的意义——
更新器本来就拒绝替换无法验证的 exe，这恰恰是应该的：换成原版会把自动重连功能一起丢掉。
现在那个分支只留注释，不再改标题。文件属性（`resources.rc`）里的 `ProductName` 也一并改成了
`WireGuard 专版`，简体中文块的描述是 `WireGuard 专版：端点自动重连`。

界面文案已随项目一起中文化（`locales/zh-CN`），新增的词条都有中文；非中文界面回落到英文原文。

## 本地化

新增字符串走的是上游那套 `gotext` 流程，但**只往 `locales/zh-CN` 里加**：

```bash
# 1. 提取新字符串（会顺带往所有语言包塞未翻译条目，见下面的注意事项）
go run -tags generate gotext.go
# 2. 在 locales/zh-CN/messages.gotext.json 里补 translation
# 3. 再次运行上面的命令，把翻译编进 zgotext.go
```

注意事项：

- 第 1 步会给**全部 40 个语言包**各加数百行未翻译条目（实测约 26000 行，还夹着一批 Go 标准库
  字符串如 `http2: Framer …`）。为保持改动可读，本仓库只保留 `zh-CN` 的变更，其余语言包已回退。
  将来若要重新生成，这部分噪声会再次出现。
- 词条在网表里是按**源码里的格式串**索引的（`"%s must be between 1 and 65535"`），不是
  `locales` 里 `{What}` 那种占位形式。`zgotext_autoreconnect_test.go` 会验证这一点。
- 字典注册的标签来自目录名 `zh-CN`，因此只有 UI 语言精确等于 `zh-CN` 才会命中；
  `zh-Hans`、`zh-Hans-CN` 都会回落到英文（`l18n.Sprintf` 的真实路径在本机是命中的，
  因为首选 UI 语言就是 `zh-CN`）。

## 配置键（写在 `[Interface]` 段）

```ini
[Interface]
PrivateKey = ...
Address = 198.51.100.2/24

AutoReconnect      = on                  # 总开关，默认 on；只有要关掉时才需要写
ReconnectMethod    = http                # http（默认）| tcp
ReconnectProbe     = 198.51.100.1:80      # 探测地址；http 方式可带路径，如 .../healthz
ReconnectInterval  = 5                   # 探测间隔（秒），默认 5
ReconnectTimeout   = 3                   # 单次探测超时（秒），默认 3，且被夹到不超过间隔
ReconnectThreshold = 3                   # 连续失败多少次才动作，默认 3
ReconnectWebhook   = https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=xxx   # 可选
ReconnectNetCheck  = all                 # all（默认）| any（任一失败即判）| off（关闭）
ReconnectNetCheckTargets = 223.5.5.5:443, 1.1.1.1:443   # 可选，覆盖 tcp 信号的目标
ReconnectNetCheckSignals = route, gateway, tcp, dns     # 可选，选用哪几个信号；不写 = 全部

[Peer]
PublicKey = ...
Endpoint = ddns.example.com:51829
PersistentKeepalive = 25
AllowedIPs = 198.51.100.0/24, 203.0.113.0/24
```

- `AutoReconnect` 接受 `on/off`（也认 `true/false`、`yes/no`、`1/0`）。键不存在 = 开启。
- 数值键留空/不写 = 用默认值。范围 1..65535。
- 只有 `Endpoint` 是**主机名**的 peer 会被监视；写字面 IP 的 peer 跳过。
- `ReconnectNetCheck` 只认 `all`/`any`/`off`，写别的会拒绝整份配置；不写 = `all`。
- `ReconnectNetCheckTargets` 是逗号分隔的 `host:port` 或裸地址（裸地址按 443 处理），
  会去空格、按 `, ` 归一化后回写；不写 = 用内置目标集。
- `ReconnectNetCheckSignals` 是逗号分隔的信号名子集（`route`/`gateway`/`tcp`/`dns`），
  大小写不敏感、去空格、按固定顺序归一化后回写；不写 = 四个全跑。判定只由**选中的**
  信号合并得出，没选的不参与投票；写未知名字或"有键但一个名字都没有"会拒绝整份配置。

## 判定与恢复

按 `ReconnectInterval` 周期检查；**连续 `ReconnectThreshold` 次**不健康才动手，
避免单次丢包就改端点。

健康判据二选一：

1. **配了 `ReconnectProbe`** —— 按 `ReconnectMethod` 探测：
   - `http`（默认）：GET `http://<地址><路径>`，不跟随跳转，
     任何 HTTP 状态码都算"通"，只有收不到响应才算失败。
     **这里与脚本有意不同**：脚本只认 200/403，那会把一个躲在 404 后面的健康隧道判成故障。
     隧道内能收到对方任何响应，就已经证明包过去了。
   - `tcp`：完成一次 TCP 连接即算通。
2. **没配探针** —— 用驱动里 peer 的 `LastHandshake` 陈旧度，阈值
   `max(180s, 3 × PersistentKeepalive)`（`reconnect.HandshakeThreshold`）。180 秒来自 WireGuard
   的 REJECT_AFTER_TIME。**这条判据要求 peer 上有 `PersistentKeepalive`**，否则空闲隧道和断掉
   的隧道无法区分；看门狗不会误判，而是在日志里明确告诉你需要设置它。

### 为什么探测方式只有 http 和 tcp

它们回答的是同一个问题——“隧道内那个地址现在还答不答”——只是问法不同：

| 方式 | 适合 | 例子 |
| --- | --- | --- |
| `http`（默认） | 目标上有 Web 服务；默认打 80 端口，可以带路径 | 隧道内任意 Web 服务 |
| `gateway` | 对**该接口自己的默认网关**发一次 ICMP echo（`IcmpSendEcho`，普通权限即可，不需要 raw socket）。网关在 on-link 网段上，路由比 `0.0.0.0/0` 更具体，所以这个包不会掉进隧道 | 一个 ICMP 往返 | 本地链路本身死了（交换机/AP/PPPoE 断了）；也用来区分「链路活着但上游不通」 |

加上第三种判据（握手时效，不需要任何目标，代价是需要 `PersistentKeepalive`），
日常能遇到的隧道内目标基本都覆盖了。

**什么情况下不够**：目标主机既不跑 HTTP，也不开放任何愿意拿来探测的 TCP 端口——那时只剩 ping，
而 ping 需要 ICMP raw socket（得额外用 `IcmpSendEcho` 实现一套）。实际上不需要：只要隧道里
*存在* 一个会应答的地址（网关、路由器、任何一台机器上的任何服务）就够了，探针要证明的是
"包还能过去"，不是"某台特定主机活着"。本机配置属 `http` 那条。

### 先判断"是本机没网"还是"隧道坏了"（客户端特有，2026-12-01 加）

路由器上的 WireGuard 底下永远有一条 uplink，"隧道不通"总是隧道的错。客户端不是：
笔记本的网会真的消失，而**断网期间一切隧道恢复动作都只有坏处**——DNS 每次卡几秒到几十秒、
给一条根本不存在的路径换源端口、把升级阶梯的配额烧光，最后在静默窗里把 peer 摘光，
恰好赶在网络回来之前。

更要命的是**死锁**。全隧道路由的客户端在会话断掉时，接口仍然占着默认路由和 DNS 配置，
于是本机解析不了任何域名——包括那条解析出来就能救回隧道的 endpoint 记录，
也包括我们用来兜底的解析器自己的域名。断几十秒看不出来（DNS 缓存里还有答案），
断久一点就卡死：隧道不回 → DNS 不回 → 解析不出 endpoint → 永远不重连。

所以每次准备动手之前，先问一个**不依赖 DNS**的问题：本机还有没有能上网的接口？
问法有**四个独立信号**（`reconnect.CheckNetwork`）：

| 信号 | 怎么问 | 代价 | 覆盖什么故障 |
| --- | --- | --- | --- |
| `route` | 读路由表，找**除本隧道外**持有默认路由、且 OperStatus Up 的接口。NextHop 非 0 才算——全隧道路由是 on-link（NextHop 为 0），它恰恰是不能用来探测的那个 | 纯读，0 包 | 网线拔了、Wi-Fi 断了、没有默认路由 |
| `tcp` | 向**字面 IP** 发 TCP 连接，**bind 到该接口自己的源地址**（Windows strong host 模型按绑定源地址选路，包不会掉进隧道那条已死的 `0.0.0.0/0`）；目标默认 `223.5.5.5:443`/`223.6.6.6:443`/`1.1.1.1:443`，v6 备用。挑 443 不挑 53：企业网常封出站 53，没人封出站 TLS | 一次握手，正常 <100ms | 有 IP 有网关但上不了网（死 AP、上游断、需认证的 Wi-Fi） |
| `tcp` | 目标只开放某个 TCP 端口 | SSH `:22`、DNS `:53`、RDP `:3389`、数据库端口 |
| `dns` | 用公共 DNS over UDP 直问**字面 IP**（223.5.5.5 等），解析一个固定域名 | 一个 UDP 往返 | 能通但解析链路坏掉——这正是本客户端断线时的状态 |

为什么 `gateway` 值得单独一个信号：它问的问题和前两个不一样——「本地链路还在不在」，
而不是「能不能上网」。有的网络会过滤发往网关的 ICMP，此时链路其实正常；默认的 `all`
模式下这不会造成误判（`tcp`/`dns` 通就仍然算有网），只有选了 `any` 才会敏感。

**为什么要多个信号、怎么合并**：单一探测目标是个单点故障——目标被封、目标自己挂了，
都会让判定错成"网络断了"，从而把自愈关掉。所以信号分开采、结果按配置合并：

- `ReconnectNetCheck = all`（默认）：**所有**信号都说"不通"才判网络中断。任一信号通就继续自愈，
  这是错的那一侧最安全的选法。
- `ReconnectNetCheck = any`：**任一**信号说不通就判网络中断。更敏感，也更容易被误判。
- `ReconnectNetCheck = off`：**完全关掉**网络检测，行为退回「只看隧道、每次都尝试」的老逻辑。
- `ReconnectNetCheckTargets` 可改 `tcp` 信号的目标列表（逗号分隔，`host:port` 或裸地址）。
- `ReconnectNetCheckSignals` 可只跑选中的信号（逗号分隔，`route`/`gateway`/`tcp`/`dns`）。
  比如 `ReconnectNetCheckSignals = tcp, dns` 就只做这两项。正常情况建议全跑——每个信号
  存在的意义就是补另一个的盲区；精简是给「某个信号在这台机器上永远失败」的场景留的
  后门（典型：网关禁 ICMP、DNS 被公司网络全劫持），此时宁缺毋滥比让那项常败更好。

**开关是独立的**：网络检测默认跟随隧道检测一起启用（`AutoReconnect` 开着就有），
但它有自己的键，可以单独关掉。关掉的理由只有一个——判定在这台机器上不可信
（比如所有探测目标都被防火墙封了）；正常情况不该关，因为它的全部价值就是
「避免对着一条不存在的网络反复尝试」。

**判定立即生效，不再等第二次**。原来"连续 2 次"是为了防单次抖动，现在这层保护已经前移到
信号组合里（一个信号正常就仍然认为有网），再等一轮只会拖慢唯一有用的动作——什么都不做。
目标并发探测，最坏情况（有网卡但什么都不可达）一次判定约 7–9 秒，正常 50 毫秒。

判为离线后：**不解析、不重建、不换端口、不开静默窗**，只每 5 秒重测一次，并推一条
`NETWORK DOWN` webhook。隧道保持现状（peer 若已被静默窗摘掉就让它空着，等重建时补回来）。
保险阀：离线满 5 分钟后，每 5 分钟仍做一次普通恢复尝试——万一判定本身错了（探针全被防火墙封），
自愈只会迟几分钟，而不是永久关掉。

网络回来（`NETWORK BACK`）后立刻做一次**完整重建**，不等退避：

1. `Reassert`：按配置重下适配器状态、地址、路由、metric、MTU、DNS（复用
   `configureInterface`，跑在 interfacewatcher 的锁下）。这一层是原来看门狗**从来不碰**的，
   它只重写 peer 配置——而长时间断网后真正可能坏掉的恰恰是这一层：Windows 会撤掉
   网络消失的适配器的地址配置、把适配器置 down、让路由表围着它重建。在这种状态下重写
   peer 配置会"成功"，然后什么也发不出去，日志里却全是 `endpoint re-applied`。
2. 换新源端口 + `REPLACE_PEERS` 重建 peer：断网这么久的 NAT 映射肯定没了。
3. 阶梯与退避清零：这次断线是网络的，不是隧道的，没道理让一个一小时没通的隧道从第 7 档开始。

### 隧道服务不再因为一次接口配置失败而退出（2026-12-01 加）

症状是"断网久了客户端直接变成断开状态，得手动点连接"，而不是"还连着但不通"。这两件事的
区别在于**服务进程还在不在**：进程不在了，看门狗也就没了，谁也救不回来。

原来的代码里，interfacewatcher 只要 `configureInterface` 或 `monitorMTU` 失败一次，
就往 `iw.errors` 发一条错误，`service.Execute` 收到后直接 return——隧道服务退出。
启动阶段这样做是对的（没有半条隧道可言），但**运行阶段不是**：配置网卡是这服务里最容易
失败的活（地址、路由、metric、MTU、DNS，每一个都是往正在被重排的网络栈里打 syscall），
一次网络变更风暴就足以让其中一个瞬时失败，然后一整条完好的隧道被丢掉。

现在分两种：

- 启动阶段失败 → 仍然退出（语义不变）。
- 启动之后失败 → 记日志 + 后台重试（2s→5min 退避，永不放弃），服务继续活着，
  看门狗那边同时也在 `Reassert`，两条路都在修同一件事。

另外给隧道服务加了 **SCM 失败恢复动作**（`manager/install.go`）：退出码非 0 时由 Windows
在 5 秒 / 30 秒 / 之后每 5 分钟重启一次。零退出码（用户点"断开"）不受影响。
5 分钟这个尾巴是刻意的：离线开机时服务会在启动阶段因解析失败退出，5 分钟一次的节奏
相当于"用户隔一会儿点一次连接"，网络一回来就自动接上，而不是拿着 DNS 查询死循环。

恢复动作（按顺序）：

1. 依次询问四个解析器：系统解析器（先刷 DNS 客户端缓存）→ **公共 DNS over UDP（字面 IP）** →
   DoH `dns.alidns.com` → `ip-api.com`。
   第二级是 2026-12-01 加的，专门用来破上面那个死锁：它直接问 `223.5.5.5` / `114.114.114.114`
   的字面地址，**不需要解析任何域名**，并把 socket bind 到 uplink 源地址，免得被隧道的默认路由吞掉；
   DoH 那一级也改成**连字面 IP 223.5.5.5:443、SNI 仍用 `dns.alidns.com`**（证书与 Host 头不变），
   否则它要先解析自己的域名，同样会死锁。只有最后一级 `ip-api.com` 仍需要系统解析器。
   **四级都会被问到**，并且**优先采纳与当前地址不同的答案**；只有当全部给出同一个地址时才用它。
   这样做的原因是"缓存里的旧记录不是错误，而是一次成功但过期的查询"——如果第一级没报错就停下，
   正好停在了需要被绕开的那个缓存上。几个解析器各自维护独立的缓存，谁先过期谁就能拿到新地址。
   仅在某一级查询**报错**时才轮到下一级、以及"全部一致"时的兜底，见第 3 条。
2. 把解析结果写回配置并下发给驱动（**light 档**）。
3. 结果与驱动里的旧地址不同就记录 `moved from X to Y`；全部都给同一个地址则记录
   `no resolver has a different address … the DNS record has probably not been updated yet`，
   然后**仍然重下发那个地址**——用来修复"地址没变、是会话坏了"的情况。
4. 下一次检查如果仍然不通，升级到 **force 档**：同一次调用里带上
   `WIREGUARD_INTERFACE_REPLACE_PEERS`，让驱动**先删掉所有 peer 再按新配置重建**，
   会话与握手状态一并作废。用一次调用完成"删除+重建"，就不会出现"接口里一个 peer 都没有"的窗口。
5. 还没修好就退避重试：15 秒 → 30 秒 → 60 秒，之后每 60 秒一次，永不放弃；期间保持 force 档。
   **退避依据的是"隧道有没有回来"，不是"写操作有没有报错"**：重下发成功只说明写进去了，
   真正的判据是下一次检查。所以退避在"上一次尝试之后仍然不健康"时才增长。
   上限刻意压到 60 秒——等的东西是一条还没被放开的 DNS 记录，记录通常几分钟内就更新，
   每分钟试一次意味着新地址出现后一分钟内就被抓到，而不是最多等五分钟。
   隧道断着的时候重试密集没有代价：写入是幂等的，重下发的就是配置里已有的地址。
6. 第 4 次尝试起再升一档：**换源端口**（force 档继续保留）。五元组
   (本机地址, ListenPort, 对端 endpoint) 在路径上的有状态设备（出口防火墙 / NAT 会话表）
   可能挂了一条**死映射**，而每 5 秒一次的重试流量恰好把这条坏会话一直续命——此时重建 peer、
   重启隧道服务都救不回来（五元组没变，匹配到的还是那条坏映射），只有换一个源端口新建映射
   才是出路。实测：整机重启无效的僵死会话，换源端口立刻恢复；
   Windows 客户端 2026-09-29 的故障（一小时零响应、五元组全程不变、重启整机才恢复，
   恰好因为关机-开机的约 80 秒静默超过了 UDP 会话超时）是同一机制的另一面。
   实现为把运行时配置的 `ListenPort` 换成随机新值（≥10240，避开当前值）后随同一次
   `SetConfiguration` 下发，驱动重绑 UDP socket；**存储配置不动**，手动 deactivate/activate
   或重启后回到原端口。客户端是握手发起方，对端 roaming 到新源端口，服务端无需任何改动。
7. 连续几轮换源端口仍然全部失败（第 7 次尝试起，此后每 6 次一轮），升到**静默窗档**
   （`reconnectSilenceWindow` = 120 秒）：把驱动里的 peer **全部摘除**（`REPLACE_PEERS` +
   零 peer 一次写入），让 UDP socket 彻底安静 120 秒，然后换新源端口重建会话。
   这等价于把整机重启的收益机制化，也就是"重启电脑为什么有效"的正面回答：
   只要有任何重试流量在发，路径上的有状态设备就永远不会过期它保存的坏状态——
   换端口解决"单条死映射"，静默窗解决"路径上更大范围的僵死 UDP 状态"（比如按源地址
   维度的会话表、被重试流量持续喂养的 connection tracking 表项）。120 秒刻意取在
   消费级防火墙/NAT 的 UDP 会话超时（30–120 秒）之上；当天真实故障里关机-开机之间
   约 80 秒的静默就足够让映射过期。静默窗同时伴随一次 `w32tm /resync`（尽力而为），
   覆盖"时钟倒拨后握手时间戳被对端回放窗口静默丢弃"的案例：force 档摘除重建 peer
   清掉本地已存的最大时间戳，重同步把时钟本身修正。
   注意静默窗期间健康检查必然失败（驱动里没有 peer 可承载流量），属预期；
   同样因为驱动里没有 peer，此期间"healthy"判定是假象，代码里已专门拦截。
   两个边界：摘除失败（如驱动拒绝零 peer 写入）同样消耗一轮触发配额，6 次后重试而不是
   每次都试；静默窗期间若物理接口闪断，interfacewatcher 的 down 恢复路径会把 peer 全量
   推回、静默被提前终结——但接口闪断本身就是一次路径状态重置，属可接受。
8. 配了 `ReconnectWebhook` 就往企业微信机器人地址推一条文本。**DOWN 只在状态变化时发一次**
   （`streak` 每轮尝试后都会重置，所以"连续失败达阈值"这条分支在一次断线里会被反复走到，
   不去重就会既重复告警、又把上报的 Duration 一直重置）；`RECOVERY ATTEMPTED` / `RECOVERED` /
   `FAILED` 按进度发，另有 `NETWORK DOWN` / `NETWORK BACK` 两个网络侧状态（各只发一次），

实测证据（2026-09-23，把探针临时指向隧道内的死地址来触发，隧道本身保持健康）：
三个解析器按上面的顺序各被调用一次，日志依次为
`the system resolver still returns the address the tunnel is already using, so asking the next resolver`
→ 同一句的 `DNS over HTTPS` 版本 → 同一句的 `ip-api.com` 版本。调用之间的时间差
（系统解析器 → DoH 135 ms → ip-api 768 ms）本身就说明后两级确实发出了网络请求。

### 各档"重建"的边界（问过的那个问题）

| 档 | 做什么 | 会话 | 接口（LUID/路由/地址/DNS） | 服务 |
| --- | --- | --- | --- | --- |
| network-back（网络回来后的第一次） | `Reassert`（重下地址/路由/metric/MTU/DNS + 适配器置 up）+ 换源端口 + `REPLACE_PEERS` | 彻底重建 | **重新下发**（LUID 不变） | 不动 |
| light（第 1 次） | 刷 DNS、重解析、重下发 `SetConfiguration` | 重建（重新握手） | 不动 | 不动 |
| force（第 2 次起） | 同上 + `INTERFACE_REPLACE_PEERS`，peer 整体重建 | 彻底重建 | **不动**（LUID 不变，路由不闪断） | 不动 |
| 换源端口（第 4 次起） | force 档全部 + `ListenPort` 换新值随同一次下发 | 彻底重建 + **UDP socket 重绑（五元组全新）** | 不动 | 不动 |
| 静默窗（第 7 次起，每 6 次一轮） | 摘除全部 peer，UDP socket 安静 120 秒，随后换源端口重建 | 重建（间隔超过 UDP 会话超时） | 不动 | 不动 |
| 重启隧道服务 | 停 `WireGuardTunnel$X` 再启 | 重建 | 会重建（地址/路由重新下发） | 重建 |
| 重启整机 | —— | 重建 | 重建 | 重建 + **物理网卡/WFP 状态全部重置** |

`network-back` 是唯一会动接口层的自动档，因为"断网很久"能破坏的正是那一层；
peers 那几档都假设接口是完好的，所以在接口被撤掉时表现为"每次都成功、就是不通"。

前五档都由隧道服务自己做主。后两档**隧道服务做不到**——它就是那个服务，没法重启自己；
只有管理器/UI 能通过 `Tunnel.Stop()` / `Tunnel.Start()`（IPC）做到，「参数编辑」保存时走的就是这条路。
换源端口档回答的是"路径上僵死的单条五元组映射"；静默窗档回答的是"路径上更大范围的僵死 UDP 状态"，
二者合起来覆盖了重启整机在**路径上**的全部作用。重启整机比它们多的只有一件事：**本机**网卡/WFP
过滤驱动的状态重置——那类故障（见下方案例表）只能靠重启服务或重启整机，本服务暂不自动升级到重启服务。

依据来自本地 WireGuardNT 头文件（`wireguard-nt-1.1`）：

```
WIREGUARD_INTERFACE_REPLACE_PEERS = 1 << 3   /**< Remove all peers before adding new ones */
WIREGUARD_PEER_REMOVE             = 1 << 6   /**< Remove specified peer */
WIREGUARD_ADAPTER_STATE_DOWN / UP            /**< Sets the specified adapter up or down */
```

日志前缀统一是 `Auto-reconnect: `，用 `wireguard.exe /dumplog /tail` 或 GUI 的日志页看。

## 外网案例与其它故障模式（2026-09-29 检索）

看门狗设计时对照过的外部案例。**症状都是"只有发送没有接收"或"怎么重启都不通"，
但根因和应对完全不同**——这也是为什么恢复要分档、而每一档的日志要能把根因区分开：

| 故障模式 | 典型症状 | 本看门狗的应对 | 客户端能不能自动修 |
| --- | --- | --- | --- |
| 中心端动态 IP 变化 | 突然全断；`wg show` endpoint 还是旧 IP | 三级解析 + light 档重下发（本功能的主场景） | ✅ 能 |
| 出口 NAT 单条死映射 | endpoint 正确、五元组不变、重建/重启服务均无效 | 换源端口档 | ✅ 能（实测换端口立通） |
| 路径上更大范围僵死 UDP 状态 | 连换多个源端口都失败 | 静默窗档（120 秒零流量让状态过期） | ✅ 能（等效于重启整机的路径效果） |
| 时钟倒拨/漂移超窗 | 握手包发出但被对端**静默**丢弃（回放窗口拒绝旧时间戳） | force 档清回放状态 + 静默窗伴随 `w32tm /resync` | ✅ 基本能 |
| 系统休眠唤醒后网卡楔死 | 唤醒后握手全失败，重开隧道才好（F-Secure 论坛 2025：Realtek USB 网卡 + WireGuard 唤醒后挂起） | 唤醒后握手陈旧自动触发恢复；真楔死需隧道服务重启 | ⚠️ 部分：提示用户「参数编辑」保存或重开隧道 |
| 第三方过滤驱动（SSL VPN/杀软 WFP）卡流表 | 特定五元组黑洞，机器重启才好（本机装着 SSL VPN 过滤驱动，属高危因素） | 同上；pktmon 可定位到丢包组件 | ❌ 不能，只能告警 |
| 出口网络封 UDP（企业/酒店网只放行 TCP 80/443） | 从任何源端口都握手不通 | 无解——**目的端口**必须变，需要服务端在 443/UDP 等另开监听 | ❌ 不能，webhook 告警 |
| MTU 黑洞（双 NAT/PPPoE/蜂窝封装） | **握手成功**但大数据挂起、ping 通 SSH 通而网页卡死 | light 档重握手无效；不是握手问题 | ❌ 不能，需手调 `MTU = 1420/1380` |
| 中心端自身卡死/防火墙没回 | 一小时零响应，客户端怎么折腾都没用（2026-09-29 本机实测） | 客户端无解，webhook 告警去查中心端 | ❌ 不能 |
| wireguard-windows 周发型握手僵死（zx2c4 邮件列表 2021，约百台机器，重启隧道即愈，官方未定位根因） | 运行中突然全 peer 握手失败，`ping` 对端公网 IP 却通 | force 档（等效重启隧道的会话效果）+ 换源端口档 | ✅ 大概率能 |

判读要领（写进 webhook 文本与日志的逻辑）：
- **握手新鲜但探针失败** → 隧道是好的，坏在隧道之外（探针目标挂了/中心端后端/MTU），
  日志会明确写出 `the handshake with X is fresh, so the tunnel itself is up and the failure is beyond it`；
- **握手陈旧 + 换源端口后恢复** → 坐实路径死映射，正是换源端口档的靶子；
- **换多个源端口 + 静默窗都失败** → 走到"本机过滤驱动或中心端"二选一，
  此时 webhook 已经把全部证据（各档尝试、时长、endpoint 变化）推送出去，人工介入。

## 构建

```bash
./build-amd64.sh                  # 出 amd64/wireguard.exe（带资源段，可直接替换安装目录里的 exe）
./build-amd64.sh --no-resources   # 快速构建，无 manifest / 无托盘图标，需把 wireguard.dll 放旁边
./build-amd64.sh --deps-only      # 只拉工具链
```

工具链落在 `.deps/`（已 gitignore），第一次跑要下约 300 MB：Go 1.27.1、llvm-mingw（windres）、
ImageMagick（SVG→ICO）、WireGuardNT（要嵌入的 dll/sys）。全部带 sha256 校验。

两点与上游 `build.bat` 不同，都是刻意的：

- **不加 `-overlay`**。本仓库里那份 overlay 把 `crypto/internal/fips140deps/cpu/cpu.go` 换成了
  只导出 `HasSHA512AVX2`/`HasSHA512ARM64` 的垫片，而 `crypto/internal/fips140/{aes,bigmod,sha256,sha3}`
  需要全套 `cpu.X86Has*` 再导出，对固定的 Go 1.27.1 必然编译失败（`undefined: cpu.X86HasADX`）。
- **不走 `build.bat`**。它在本机环境下 GNU tar 顶掉了 System32 的 bsdtar，zip 解不开。

资源段不能省：manifest 决定 GUI 用的是版本 6 的通用控件（否则界面退化成 Win95 观感），而
`ui/iconprovider.go` 的托盘图标是从**资源 id 7** 读的，没有资源就没有托盘图标。带资源构建的 exe
还把 `wireguard.dll` 嵌进了 RCDATA，所以不需要往安装目录丢 DLL。

## 部署与回滚

有两种方式，按需要选一种。

### 方式一：MSI 安装包

`installer/` 里有完整的 WiX 定义，`./installer/build-msi.sh` 产出
`installer/dist/wireguard-amd64-<版本>.msi`（CI 也会一并构建并发布）。它沿用官方的 UpgradeCode，
所以能**正常覆盖/升级官方版本**，装完出现在「应用」列表里，可以正常卸载。

实测（2026-09-23，在本机做了两轮覆盖安装：官方版 → 本版本，以及**重建出来的同版本 MSI 再装一次**，
两次都读了 `msiexec` 的完整日志）：

- **隧道配置完好**。`Data` 目录（含 `HOME.conf.dpapi`）两次都没被动、字节数不变；
  适配器也没被删，仍在 `Up`；开始菜单快捷方式已创建。
- **安装过程会重启三个进程，隧道断几秒**。`customactions.c` 的 `KillWireGuardProcesses`
  在安装事务里必然被设置（`WireGuardExecutable` 组件"将被安装"那一支），实测管理器 / 隧道服务 /
  托盘进程的创建时间都变成了安装那一刻；看门狗日志里 `stopping watchdog` 到 `watching …`
  相隔约 **2 秒**，隧道由服务控制器的故障恢复自己拉回来。**升级前知道这一点是必要的。**
- **每次重建出来的 MSI 都算"新产品"**。`<Product Id="*">` 意味着 ProductCode 每次自动生成，
  所以装一个新构建就是一次完整的升级事务（旧产品注销、新产品注册）。实测「应用」列表里
  始终只有 **1 条**，ProductCode 从 `{42A442DA…}` 变成 `{BFA67D05…}`。
- **升级为什么不删配置**（机制，从日志读出，不是猜）：新旧包用的是**同一批组件 GUID**，
  安装事务里新包执行 `RegisterSharedComponentProvider` 认领了 `WireGuardExecutable`，
  旧包卸载时只是 `UnregisterSharedComponentProvider` 交回份额，组件本身不会被移除。
  于是旧产品那一侧的组件动作既不是"将被安装"也不是"将被卸载"，
  `RemoveConfigFolder` / `RemoveAdapters` 虽按计划被调度，但 `CustomActionData` 是空的，
  等于什么都没做 —— 日志里可以直接看到这三种调度参数的差别。
- **`wg.exe` 也在包里**。命令行工具不在这个 Go 树里 —— 它是 **wireguard-tools** 项目的 C 代码，
  上游 `build.bat` 也是**下载**它（pin 的修订版 + pin 的 sha256）再用 llvm-mingw 编译的。
  本仓库的 `build-amd64.sh` 做同样的事：同一个 commit、同一个哈希、同一套工具链，
  编出 `amd64/wg.exe`。实测输出与官方的逐字一致，组件也沿用官方的 GUID
  （`540cf446-fcc3-4452-b9fb-eb4c02780251`），所以覆盖官方版时它的 `wg.exe` 会被**替换**成
  我们的构建，而不是被带走 —— 这一点修正过：最初这版 MSI 没带 wg.exe，实测覆盖安装后
  官方的 `wg.exe` 果然被移除了，后来才补上。
- **卸载会删配置**。`RemoveConfigFolder` 会递归删除 `<安装目录>\Data`，并删掉
  `HKLM\Software\WireGuard`（`customactions.c`，官方行为）。**这一条一定会执行**：
  卸载时组件状态是 `INSTALLSTATE_ABSENT`(2) 或 `INSTALLSTATE_REMOVED`(1)，
  两者都落在 `component_action >= INSTALLSTATE_REMOVED` 那一支里。卸载前先在 GUI 里导出隧道。
- **版本号固定为 1.1.1，而包上写着 `AllowDowngrades="no"`**。所以哪天官方出了 1.1.2 并装上了，
  这份 1.1.1 的 MSI 会被拒绝（`A newer version of WireGuard is already installed`）：
  要么把 `version/version.go` 的号往上抬，要么改用方式二（文件替换不受版本号约束）。

#### 全新机器上能用吗

能，能力和官方安装包一致。这不是推断，是三个可以核对的事实：

1. **官方 MSI 自己也不含驱动**。两个包做"管理安装"解包对比：官方 1.1.1 里是
   `wireguard.exe` + `wg.exe`，本仓库的 MSI 里也是这两样（`wg.exe` 由同一 pin 的
   wireguard-tools 快照编译）。也就是说，"装完就能用"这件事从来不靠安装包铺驱动。
2. **驱动是运行时按需安装的**。源码里没有任何 `SetupCopyOEMInf` / `DiInstallDriver` /
   `.inf` 处理；驱动由 `wireguard.dll`（以 named `RT_RCDATA` 内嵌在 exe 里）在首次创建适配器时
   装进系统。本机旁证：`C:\Windows\System32\drivers\wireguard.sys`（WireGuard Driver 1.1、
   WireGuard LLC 签名）存在，而 `C:\Windows\INF\oem18.inf` 指向 WireGuard —— 这是走标准驱动
   安装路径留下的，而两个 MSI 都不含 INF，所以只能是运行时装的。
3. **服务同样由程序创建**。安装包的自定义动作只是"枚举已有的 WireGuard 服务，在升级时停、
   在卸载时删"，它不创建服务；管理器服务由 `wireguard.exe /installmanagerservice` 创建，
   GUI 在发现服务不存在时会自动提权调用它（`main.go` 的 `execElevatedManagerServiceInstaller`）。

所以全新机器上的顺序是：双击 MSI → 打开 WireGuard（首次会提权把管理器服务装好并启动）→
导入隧道配置 → 激活（这一步装驱动，多花一两秒）→ 通。

另外三点：**卸载会删隧道配置**；**没有代码签名**，首次运行会有 SmartScreen 提示；
`CheckWinVer` 会在系统不支持时直接报错退出，不会装到一半。

> 这三条是"文件清单 + 代码路径"级别的证据，**没有在真正的全新机器上实测过**（本机是覆盖安装，
> 驱动早就存在）。要在全新机器上确信，装完照本文的验证清单看一眼日志即可。

### 方式二：替换可执行文件（不产生安装记录）

**已装官方版的机器，直接覆盖这个 exe 就行**，不需要卸载、不需要重装、配置文件与 WireGuardNT
驱动都不动：换掉的只有 `wireguard.exe` 一个文件，它跟驱动之间的接口和官方版完全一样。
这种方式不产生 Windows 的安装记录，也不会在卸载时删配置。

**最省事的做法是双击 `install.bat`**（它自己请求管理员权限）。有个常见误解值得先澄清：
`wireguard.exe` **不是安装程序**，双击它是"启动客户端"，不会注册服务、不会往别处复制文件。
"安装"在这里指的是**替换掉官方 MSI 已经装好的那个可执行文件**，而替换前必须停服务——
否则旧代码还在内存里跑着，看起来像换了其实没换（Windows 允许覆盖运行中的 exe）。
所以**前置条件是机器上已经装过官方 WireGuard**；本项目的产物不含驱动和服务的安装逻辑。

下面的脚本比手敲命令可靠（它会等进程真正退出、校验落地哈希、按原状态恢复服务）：

```powershell
# 在管理员权限的 PowerShell 里
.\deploy-zhuanban.ps1            # 安装（会先备份，并让你确认一次）
.\deploy-zhuanban.ps1 -Force     # 不确认，直接装
.\deploy-zhuanban.ps1 -Restore   # 回滚到备份的官方 exe
```

它做的事：检查管理员权限 → 检查已安装 → 备份原始 exe 为 `wireguard.exe.orig-<版本>`
（**已有备份就绝不覆盖**，所以 `-Restore` 永远回到同一个文件）→ 停服务并确认进程全部退出 →
替换 → **核对落盘哈希与源一致** → 按原状态起服务 → 打印服务与进程状态。

手工做的话：

```cmd
:: 0. 备份
copy "C:\Program Files\WireGuard\wireguard.exe" "C:\Program Files\WireGuard\wireguard.exe.orig-1.1.1"

:: 1. 停服务（管理器服务和隧道服务跑的是同一个 exe，不停会锁住文件）
net stop "WireGuardTunnel$HOME"
net stop WireGuardManager
taskkill /im wireguard.exe /f

:: 2. 替换
copy /y <仓库>\amd64\wireguard.exe "C:\Program Files\WireGuard\wireguard.exe"

:: 3. 起服务，然后在 GUI 里激活 HOME 隧道
net start WireGuardManager
```

回滚就是把第 2 步换成 `copy /y "...\wireguard.exe.orig-1.1.1" "...\wireguard.exe"`，再走一遍 1 和 3。
建议留一份官方 1.1.1 的 MSI/安装包，MSI 修复也能恢复原文件。

**为什么必须停服务再复制**：Windows 允许覆盖正在运行的 exe，所以复制会"成功"，但那个进程仍然跑着
旧代码，要等下一次服务重启才换成新的。这一步不核对进程启动时间，就会误判"新版本没效果"。
脚本里 `-Force` 之外的所有检查都是为了这个。

**注意**：官方 MSI 的"修复"或版本更新会把这个 exe 覆盖回官方版本，那之后重跑一次部署脚本即可。

### 配置的导入导出与版本间兼容

检测参数放在 `[Interface]` 段里，**跟着隧道配置文件走**，所以「导出隧道」出来的 `.conf`
自带这些参数，「导入」到另一台装了这个专版的机器就直接生效，不用重新配。实测（用真实的 HOME 隧道）：

- **导出带参数**。只写出**与默认值不同**的项：只改了探针，文件里就只有
  `ReconnectProbe = 198.51.100.1:80` 一行；把自动重连关掉才写 `AutoReconnect = off`。
  没写出来的项导入后取默认值，行为与导出前完全一致。
- **往返一致**。导出的文件再导入，七个参数原样回来。
- **兼容原版导出的配置**。官方版导出的 `.conf`（没有这些键）导入本专版：解析成功、
  重连功能**默认开着**、且**再次导出不会多出任何一行**——不会把文件改脏。
  导入后如果这个隧道没有 `PersistentKeepalive`，看门狗会用握手时效判定并在日志里提示；
  想要更快的判定就补一个 `ReconnectProbe`。
- **反向不成立**：把带这些键的配置交给**官方版**，官方版会拒绝加载整份配置
  （`conf/parser.go` 对未知键是报错而不是忽略）。这是可以接受的——专版之间互通即可。

### 回滚时的一个坑（务必先看）

**官方版不是"忽略"这 7 个键，而是直接拒绝整份配置。** `conf/parser.go` 对 `[Interface]` 里不认识的
键返回 `Invalid key for [Interface] section`，`LoadFromPath` 因此失败：官方版既起不了这条隧道，
GUI 也打不开它。而 GUI 保存配置时写的是 **DPAPI 加密**的 `.conf.dpapi`（`conf/store.go`），
所以**不能用记事本改**——删掉那 7 行需要先解密。

因此回滚前先做这一步：

1. 在 GUI 里**导出该隧道**（得到明文 `.conf`）。
2. 用记事本删掉这 7 行：`AutoReconnect` / `ReconnectMethod` / `ReconnectProbe` /
   `ReconnectInterval` / `ReconnectTimeout` / `ReconnectThreshold` / `ReconnectWebhook`，
   存成一份干净副本备用。
3. 之后任何时候回滚：GUI 里删除该隧道（删除只动文件，不依赖解析）→ 导入那份干净 `.conf`。

配置目录同时支持明文 `.conf` 和加密 `.conf.dpapi`（`conf/NameFromPath`），但 GUI 只会写加密的那种，
所以别在同一目录下同时放 `HOME.conf` 和 `HOME.conf.dpapi`——会出现同名的两条隧道。

## 测试与验证

```bash
./.deps/go/bin/go.exe test -count=1 ./conf/ ./reconnect/ .
```

### 自动化测试覆盖了什么

| 包 | 覆盖内容 |
| --- | --- |
| `reconnect` | 探测的 11 项：任何 HTTP 状态码都算通、**每次探测都必须新开一条连接**、带路径、不跟随跳转、TCP 成功与失败、超时被遵守、目标切分、方式解析、握手阈值、默认值回退 |
| `conf` | 解析、`ToWgQuick` 往返、非法值拒绝、`on` 的多种拼写、探针带路径、方式大小写不敏感、**不写新键的配置序列化后不会多出任何一行** |
| `main` | 中文字典查表 17 项，防止改了界面字符串却忘了同步词条 |

`reconnect` 里"每次探测都必须新开一条连接"那条测试是有来历的，它对应的 bug 是实测抓到的：
探针原来用带连接池的 `http.DefaultTransport`，于是隧道断了之后探针还骑着断线之前建立的
keep-alive 连接，把一条已经死掉的隧道报成健康（`Get-NetTCPConnection` 能看到隧道服务进程持有
一条到探针地址的 Established 连接）。

### 怎么在不弄断隧道的前提下测恢复

把探针临时指向隧道里的一个**死地址**（如 `198.51.100.99:9`），同时把阈值设为 1、间隔设为 2 秒。
看门狗会判定"隧道已断"并走完整条恢复链，但因为解析出来的仍然是真实地址，重下发是无害的
——**隧道全程保持连通**。这是验证判定、三级查询顺序、light→force 升级、退避节奏和日志格式最快的办法。

要测"解析结果真的变化"那条分支，只能靠下面验证清单的第 4 条（改 `hosts`），代价是隧道真的会断。

### 已经真机验证过的

- 从资源段加载内嵌 `wireguard.dll`（先验这条，因为它坏了隧道根本起不来）；
- 完整状态机：判定断开 → 三级解析 → light 重下发 → force 重建 → 之后 `wg show` 正常、握手持续刷新；
- 三级解析链全部执行（时间差 135 ms / 768 ms 证明后两级确实发了网络请求）；
- 退避节奏实测：31s → 61s → 61s → 60s → 61s，稳定在 60 秒；
- 反复重连后 `allowed ips` 不累积（`SetConfiguration` 是全量语义，写入幂等）；
- 配置导出带参数、导入回来一致、原版配置导入不产生多余行；
- 窗口标题、托盘提示、文件属性显示为「WireGuard 专版」。

### 还没验证的

只有一条：**`moved from X to Y`**——也就是"解析结果真的换成另一个地址、并且新地址握手成功"。
触发它必须让系统解析器返回一个不同的地址，唯一办法是改 `hosts` 指向假 IP，代价是隧道真的会断
约 20 秒，暂时没有执行。除它之外的每个分支都已在真机上跑过。

## 验证清单

1. **看门狗起来了**：隧道激活后日志里应有一行
   `Auto-reconnect: watching ddns.example.com, probing 198.51.100.1:80 over http every 5s (timeout 3s, 3 failures in a row before acting)`。
   没配探针时则是 `judging by handshake age every 5s`。
2. **状态框对得上**：打开 Reconnect status，`Current endpoint` 应与 `wg show` 的 endpoint 一致，
   `Latency` 是个合理的小数字，`Assessment` 与日志里看门狗的说法一致。
3. **判据可用**：`wg show` 里 `latest handshake` 是否在持续刷新。不刷新说明 peer 没设
   `PersistentKeepalive`，需要设上或改用探针。
4. **主动验证（不改中心端也能测）**：往
   `C:\Windows\System32\drivers\etc\hosts` 加一行把端点域名指到一个不存在的 IP：

   ```
   203.0.113.9   ddns.example.com
   ```

   隧道会断。观察日志依次出现 `tunnel looks unhealthy (1/3)` → `tunnel is down` →
   `moved from <真IP> to 203.0.113.9`，随后 light 档重下发、再升级 force 档。
   **这是唯一能实测 `moved from X to Y` 这条分支的办法**：系统解析器读 hosts 优先于 DNS，
   于是"解析结果 ≠ 当前地址"的条件成立，而其余分支（三级查询顺序、重下发、两级升级）都可以用
   下面第 6 条那种"探针指向死地址"的方式触发，且全程不弄断隧道。
   代价是隧道真的要断——**删掉 hosts 那行之后约 20 秒恢复**：下一次探测发现地址变回真值，
   走 `moved from 203.0.113.9 to <真IP>` 并重新握手。所以验完记得把那行删掉，
   然后确认 `latest handshake` 恢复刷新、状态框回到"carrying traffic"。
6. **不用弄断隧道的触发方式**：把探针临时指向隧道内的死地址（如 `198.51.100.99:9`）并把
   `ReconnectThreshold` 设为 1、`ReconnectInterval` 设为 2。看门狗会判定"隧道已断"并走完全部恢复逻辑，
   但因为解析出来仍是真实地址，重下发是无害的，**隧道全程保持连通**。
   这是验证三级查询顺序、light/force 升级、退避、日志格式最快的办法。
   本仓库 2026-09-23 就是这么验证的。
7. **无副作用**：反复触发几次后，`wg show` 的 `allowed ips` 不应重复累积。**已确认**，
   依据是数据流而不是猜测：`WireGuardSetConfiguration` 接收的是**一份完整配置**（没有"追加 peer"
   这种语义），而 `conf.Config.ToDriverConfiguration()` 每次都按 `len(AllowedIPs)` 重新预分配、
   从 `conf.Config` 重新构建 peer 列表，恢复动作只改 `Endpoint.Host`，从不碰 `AllowedIPs`。
   force 档用的 `INTERFACE_REPLACE_PEERS` 更是"先删掉所有 peer 再按传入的重建"，所以这个写入是
   幂等的。实测侧证：`HOME` 的 `allowed ips` 始终是 `198.51.100.0/24, 203.0.113.0/24` 两项，
   经死地址注入触发两轮 force 之后仍未出现重复条目。

## 真实 IP 变更时的验证（装机后待测）

上面第 4 条是**离线**模拟（改 hosts，故意让解析结果跳到一个错地址）。真正的场景是中心端换了公网
IP、DDNS 把新地址写进 DNS，此时要做的是"判断它多久恢复、有没有恢复"。

### 先看日志（正确的读法）

```bash
# 本功能的日志在这个文件里（普通用户即可读，不需要提权）
cat "C:\Program Files\WireGuard\Data\diagnostics-HOME.log" | tail -40
```

> 环形日志（`/dumplog`）里**没有**本功能的行，那是刻意的：见下面「诊断日志」一节。

老办法看环形日志仍然可用，只是看不到本功能：
```bash
cd "C:\Program Files\WireGuard"
MSYS_NO_PATHCONV=1 ./wireguard.exe /dumplog > dump.txt   # 需要系统权限
grep "Auto-reconnect" dump.txt | tail -20                # 只会有"日志文件打不开"这类回退行
```

- 不带 `/tail` 才是**一次性导出**（2048 行、带毫秒时间戳、跑完自己退出）；`/dumplog /tail` 是
  **持续跟随**，不会退出，要用 `timeout` 包起来。
- **不要直接 grep `Data\log.bin`**：那里面**没有时间戳**（条目形如 `[TUN] [HOME] …`），而且环形
  日志是循环覆盖的，文件物理顺序 ≠ 时间顺序，`sort -u` 会把先后关系彻底丢掉。要看时间线就用
  `dumplog`。
- 从 Git Bash 调这两个参数必须带 `MSYS_NO_PATHCONV=1`，否则 `/dumplog` 会被当成路径转换。
- `/dumplog` 要打开 `Data\log.bin`，而那个目录的 DACL 是**受保护**的（只有 SYSTEM/管理员），
  所以这条路实际上等于"以管理员/SYSTEM 身份运行"。拿不到权限时用下面的诊断日志。

### 诊断日志（2026-12-01 加）

环形日志有两个绕不过去的限制：**2048 行由管理器 + 所有隧道共享**（驱动日志还全开着），
一场几个小时的断网会把开头挤掉；而 `Data` 目录的 DACL 让普通用户根本读不到文件。
结果就是"事后想知道当时发生了什么"只能靠记忆。

所以本功能**改用自己的日志文件**：`Data\diagnostics-<隧道名>.log`。
**新增功能的日志只写这里**，不再进入环形日志——环形日志是管理器和所有驱动日志挤在一起的
2048 行，本功能的记录要么被冲掉、要么把别人的东西挤掉。唯一的例外是文件打不开的时候
（被占用、权限异常），那时退回环形日志一行，因为「记在拥挤的地方」也比「彻底丢掉」好。

**副作用要记住**：`/dumplog` 和 GUI 日志页里**不会再出现 `Auto-reconnect` 开头的行**。
排查本功能请直接看下面这个文件。

- **普通用户可读**。文件创建时显式设了 DACL（SYSTEM/管理员完全控制 + Builtin Users 只读），
  因为该目录的 DACL 是 protected，只会向下继承前两者。不需要提权、不需要 SYSTEM。
- **5 MiB 一份，按大小轮转**：写满后改名为 `diagnostics-<隧道名>.log.1` 并新建，
  两代合计不超过约 10 MiB，更老的自动覆盖。一行不到 200 字节，5 MiB 是几万条决策，
  足够覆盖任何一次断网（包括几天的那种）。
- **缺失会自动重建**：文件被删掉、或被别的程序占住导致写失败，下一次写事件时会重新创建；
  程序平时每 32 行还会核对一次文件是否还在（Windows 下删掉文件后已打开的句柄仍然能写，
  不核对就会出现"界面里没有文件、服务却一直在写"）。
- **入口**：GUI → 选中隧道 →「隧道检测状态」→ 左下角 **查看日志**，直接在对话框里看
  （等宽字体、500 行、2 秒自动刷新，另有「在文件夹中显示」「复制全部」）。
- **只记决策**，不记驱动噪声。格式：

```
2026-12-01 13:52:10.123 DOWN after="3 failed checks" detail="probe 10.122.10.1:80 failed: ..."
2026-12-01 13:52:11.001 NETWORK-DOWN mode=all verdict="route=down (...), gateway=down (...), tcp=down (...), dns=down (...)"
2026-12-01 14:03:11.500 NETWORK-BACK down_for=660s verdict="route=up (...), gateway=up (pinged 172.16.2.1 in 1ms), ..."
2026-12-01 14:03:12.900 REBUILD interface="addresses, routes, DNS and the adapter state were re-applied" peers="..."
2026-12-01 14:03:14.200 RECOVERED down_for=664s detail="HTTP 200, 12ms"
2026-12-01 14:20:00.000 EXIT reason=stopped
```

- 事件：`START` / `DOWN` / `NETWORK-DOWN` / `NETWORK-BACK` / `REBUILD` / `ATTEMPT` /
  `ATTEMPT-FAILED` / `SILENCE` / `RECOVERED` / `EXIT`；其余是带时间戳的普通说明行
  （启动摘要、每档动作的结果、接口层重下的结果），文字与原环形日志一致，
  只是去掉了 `Auto-reconnect: ` 前缀。
- 服务崩溃/被 SCM 重启时，下一行 `START` 就是证据（时间对得上 5 秒/30 秒/5 分钟的恢复节奏）。
- 同一目录下还有自带日志 `log.bin`（`Data\log.bin`），两者互不干扰：自带日志是
  2048 行环形缓冲、本功能不往里写；这份是我们自己的、可读、够长。
- 这是一份**纯文本**，可以直接附在问题反馈里；不需要导工具、不需要管理员。

### 预期时间线

若域名的权威 SOA `default TTL` 是 600 秒（10 分钟）这个量级，就**别指望十几秒恢复**。

| 时刻 | 发生什么 | 日志 |
| --- | --- | --- |
| t+15s | 连续 3 次探测失败（5s 一次） | `tunnel looks unhealthy (1/3)` → `(2/3)` → `tunnel is down: probe …` |
| t+15s | 第 1 次恢复，light 档 | DNS 还是旧值时会看到 `still resolves to <旧IP> … re-applying the endpoint to force a new handshake` |
| t+30s | 第 2 次，升 force 档 | `rebuilding the peer from scratch` → `endpoint re-applied and the peer rebuilt …` |
| 之后 | 退避重试：15s → 30s → 60s，之后每 60s 一次，永不放弃 | 每轮一条 `no resolver has a different address …`，随后仍重下发（light / force） |
| DNS 更新后的某一轮 | 拿到新地址 | `moved from <旧IP> to <新IP> (via system resolver / DoH / ip-api)` |
| 紧跟 | 重下发，会话重新握手 | `endpoint re-applied, waiting for a handshake`，之后**静默**（静默 = 健康） |

### 成功判据

```bash
./wg.exe show | grep -E "endpoint|latest handshake"
```

`endpoint` 变成新地址，且 `latest handshake` 是刚刚（探针模式下判定不依赖握手，但握手刷新说明
数据面确实通了）。

### 恢复慢是正常的，而且不是客户端的锅

从 IP 变化到恢复，**几分钟到十几分钟都属正常**：先是 DDNS 客户端要把新 IP 推到 DNS 服务商，
再等各级 DNS 缓存按 TTL（最长 600s）过期。三级查询（系统解析器 / DoH / `ip-api.com`）问的是
**同一条 DNS 记录**，记录没更新谁都拿不到新地址。所以看不到
"几分钟内恢复"，先去看 DNS 记录本身更新了没有（手机开热点查一次最准），而不是怀疑客户端。

那三级查询有什么用？它们维护的是**互相独立的三份缓存**（本机解析器、阿里云 DoH、ip-api 自己的
解析器），所以新记录一旦上线，**谁先过期谁先给出新地址**，客户端就在那一轮拿到它，
而不必再等本机那份额外的等待时间。

### 三种日志分别对应什么

- 每轮都是 `no resolver has a different address for <域名> … the DNS record has probably not been
  updated yet` → DNS 记录还没更新，继续等，属预期。
- `every resolution method failed for <域名>` → 三种查询全部失败（通常意味着完全没网），
  后面会跟具体错误原因。
- 出现 `moved from X to Y` 之后仍然 `tunnel is down` → 新地址拿到了但连不上：问题在中心端
  （端口未放通 / 服务没起 / 密钥变更），不是重连逻辑。

### 重试节奏，以及为什么是这个值

退避是 15s → 30s → 60s，之后每 60 秒一次（`tunnel/reconnect.go` 的 `reconnectMinBackoff` /
`reconnectMaxBackoff`）。上限选 60 秒是有意的：**等的东西是一条还没被放开的 DNS 记录**，
所以"多久试一次"直接决定了"记录更新后多久能恢复"。60 秒意味着最多一分钟。

配合判定侧的 5 秒探测、3 次确认（阈值在界面上可改），端到端的最坏情况是
"记录更新后约 75 秒恢复"。

如果觉得一分钟一次太密（长时间断网时日志会多），把 `reconnectMaxBackoff` 调大即可；
反方向就调小。改的是常量，需要重新构建部署。

### 关于权限：刷新 DNS 不需要管理员

`DnsFlushResolverCache` 刷的是**调用者的** DNS 客户端缓存，是用户级 API，不需要提权——
实测当前用户身份和 `LocalSystem` 身份都返回成功，现场日志里
`unable to flush the DNS resolver cache` 从未出现过（服务以 `LocalSystem` 运行，权限本身也最高）。

而且**这一步失败也不影响恢复**：真正兜底的是后两级查询（DoH 与 `ip-api.com`），
它们是自己发 HTTP 请求去问的，**完全不经过本机解析器**，所以本机缓存是不是旧的都无所谓。
这也是为什么三级都要问、而不是第一级成功就停。

顺带说明：**第三级之后的墙是记录本身的 TTL**（本域是 600 秒）。任何查询方式——系统解析器、
DoH、`ip-api.com`——问的都是同一条记录，记录没更新谁都拿不到新地址。
三个独立缓存的价值在于"谁先过期谁先给出新值"，而不是绕过 TTL 本身。

## 多网卡冗余（评估，未实现）

需求：宿主机同时接了多个可用网络时，指定主网卡，主网卡断了自动用备网卡把隧道拉起来。

**先说约束**：WireGuardNT 的 UDP socket 由驱动创建并 bind `0.0.0.0:ListenPort`，
没有 `SO_BINDTODEVICE` 的等价物——**客户端不能直接"把隧道绑在某张网卡上"**。
出口由路由决定，所以"指定主网卡"只能用路由来实现：

给 endpoint 的 **/32 主机路由**指定 InterfaceLUID 与网关（`CreateIpForwardEntry2`）。
/32 比 `0.0.0.0/0` 更具体，只影响"到中心端的那一跳"，其余流量照旧，天然不会把机器整体
切到备网。配合已有的**换源端口 + `REPLACE_PEERS`**，五元组也会整个换新，路径上不会残留
主网卡的旧映射。

Windows 自己已经覆盖了一部分：主网卡物理断开时它的默认路由会消失，流量自然走备卡。
它**不会**覆盖的是最讨厌的那类——主网卡还 Up、也有默认路由，但上不了网（Wi-Fi 关联到死 AP、
公司网断了上游、需要认证的门户）。这正是本项目反复遇到的故障形态，所以有做的价值。

可复用件已经齐了：`CheckNetwork` 可以按指定 LUID 单卡探测（把 `Exclude` 换成"只要这张卡"），
`Reassert`、换端口、`REPLACE_PEERS` 都是现成的。

设计草案：

1. 枚举候选网卡（有默认路由、Up、非隧道、非 loopback，过滤 Hyper-V/WSL 虚拟卡），
   每张卡单独跑一次网络判定，得到"哪几张卡真的能上网"。
2. 主/备由配置指定：`ReconnectPrimaryInterface = 以太网`（网卡别名；空 = 按 metric 自动选）。
3. 主卡判定不通 + 备卡判定通 → 给 endpoint 建 /32 主机路由指向备卡 → 换源端口重建 →
   webhook 推 `FAILOVER`。
4. **回切默认关**：回切是最容易把一条好隧道切坏的动件（路由抖一下就是一次断线）。
   第一版只在"备卡也不通"时才回到主卡。
5. 清理：/32 主机路由加在**物理网卡**上，不属于隧道适配器，`Destroy` 里不会自动清，
   要在服务退出、手动 Deactivate、以及路由失效时自己删。
6. DNS：切换后系统 DNS 的服务器顺序会变；我们的解析链已经绕过系统 DNS（见上一节），
   所以影响有限，但 `ReconnectProbe` 若用域名要改成字面 IP。

风险与工作量：约 300–400 行 + 两个配置键，需要"双网同时在线"的真机才能验证，
Hyper-V/WSL 虚拟网卡会混进候选列表需要过滤。**建议顺序**：先把上面那套网络判定在真机跑稳、
确认"断网→恢复"这条主链路可靠，再做冗余的第一版（只切换、不回切）。

## 审计记录（2026-12-01，三轮）

改完立刻自查不到位，这里记下审计发现的不变式，避免以后又踩回去。

**启动期 vs 运行期**——`interfaceWatcher.running` 只在 `Configure()` **回放完启动事件之后**置位。
置早了（第一版就是这样）会把启动期真正的失败当成瞬时失败：服务对外声明 running，
网卡上却没有地址。启动期失败必须致命，运行期失败才记日志+重试。

**一分钟定时器**——"适配器接口一分钟没出现"原本无条件往 `iw.errors` 发错误，等于随时能把
服务打死。现在也走 `fail()`：启动期致命，运行期重试。

**一拍一次检测**——`run()` 里网络判定按拍缓存（`cachedVerdict`）。离线分支和动手分支都要这个
答案，而"网络刚回来"那一拍恰好两边都要：问两次会把重建推迟一倍，还可能得到不一致的答案。

**判定的来源接口**——`CheckNetwork` 的 `Interface`/`Source` 取**真正应答的那个接口**
（网关或 tcp 谁先成功），候选列表按默认路由 metric 排序。取列表第一个会绑到已死网卡上，
后面解析又白费。

**配置的自我一致性**——`ReconnectNetCheckTargets` 必须是字面 IP、端口合法、最多 8 个。
理由不是洁癖：这个值由 UI 写进配置文件，而解析器对非法值会**拒绝整份配置**，
一个输错的字符就能让隧道起不来。UI 保存前调 `conf.ValidateNetCheckTargets`，
和 `conf.ValidateProbeTarget` 同一套路。

**通知不能漏**——RECOVERED 按"是否已经宣告过 DOWN"判断，不按失败计数。离线重建会把计数清零，
按计数判断就会出现"只报 DOWN、不报恢复"。

**停止要快**——网络检测接受 `Interrupt` 通道，服务关闭时不必等完一次完整检测（离线时可达数秒）。

## 已知限制

- **界面已中文化，但只做了 `zh-CN`**。其余语言包保持原样（上游那套生成器会给所有语言包塞进
  大量未翻译条目，实测约 26000 行噪声，已剔除）。另外目录名决定了字典标签，只有 UI 语言恰好是
  `zh-CN` 才命中翻译。界面确实显示中文，已用 `zgotext_autoreconnect_test.go` 验证。
- **状态框的判定是即时推算，不是服务端内部状态**。它读驱动状态 + 自己探测，按同一套规则给结论；
  服务端看门狗的内部计数器（连续失败次数、上次恢复时间）没有跨进程通道，看不到。
- **改参数会重启隧道**（服务启动时读一次配置），正在传的数据会断。
- **全隧道配置下 DoH 回退会失效**。若某些 peer 的 AllowedIPs 含 `0.0.0.0/0`，到
  `dns.alidns.com` 的请求会被路由进已经断掉的隧道。系统解析器仍可用，但它可能命中缓存。
  本机是分隧道（`198.51.100.x` + `203.0.113.0/24`），不受影响。
- **`ip-api.com` 回退走明文 HTTP**；它只是最后一道兜底。
- 看门狗活在隧道服务进程里。隧道没激活（服务停止）时它不工作——那时也不需要它工作。
- 构建产物**没有代码签名**，官方 MSI 的修复/更新会把这个 exe 覆盖掉（重跑一次部署脚本即可）。
  另外，**Windows 在首次运行未签名程序时的 SmartScreen/UAC 提示是操作系统行为，程序内部去不掉**，
  只能靠购买代码签名证书；界面标题里那个"unsigned build"后缀是另一回事，那个已经去掉了。
