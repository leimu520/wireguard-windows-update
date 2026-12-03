# Changelog

## 2026-12-01

新增：隧道决策诊断日志（`Data\diagnostics-<隧道名>.log`）。

起因：环形日志 2048 行由管理器与所有隧道共享，驱动日志还全开，长断网会把关键事件挤掉；
而 `Data` 目录是 protected DACL（仅 SYSTEM/管理员），普通用户读不到文件，`/dumplog` 等于要提权。
结果是"事后回溯"这条路实际上不通。

- 隧道服务在**降权之前**打开文件并显式设 DACL（SYSTEM/管理员完全控制 + Builtin Users 只读），
  句柄持有到退出，所以普通用户可直接打开、复制、发送。
- 1 MiB 按大小轮转、保留一份 `.1`；只记录决策事件（START/DOWN/NETWORK-DOWN/NETWORK-BACK/
  REBUILD/ATTEMPT/ATTEMPT-FAILED/SILENCE/RECOVERED/EXIT），一行一条 `key=value`。
- 状态框新增「诊断日志」按钮，在资源管理器里定位该文件。
- 打不开时只是记一条日志，绝不影响隧道启动。
- **本功能的日志只写这个文件**，不再写入环形日志（`/dumplog`、GUI 日志页里不会再出现
  `Auto-reconnect` 行）。唯一回退：文件打不开时该行退回环形日志，避免彻底丢失。
- 容量改为 **5 MiB 一份**，写满转存 `.1`（两代合计 ≤10 MiB，更老的自动覆盖）。
- 文件缺失/被占用导致写失败时**自动重建**；运行期每 32 行核对一次文件是否还在。
- 「隧道检测状态」左下角新增 **查看日志**：内置查看器（等宽字体、末 500 行、2 秒自动刷新、
  在文件夹中显示、复制全部），不再需要去 Program Files 里翻。

修复：电脑断网较久（分钟级）后网络恢复，客户端不再能自动恢复隧道，需手动断开重连。

原因（结构性）：全隧道路由的客户端在会话断掉时，接口仍占着默认路由和 DNS 配置，
本机因此解析不了任何域名——包括那条一旦解析出来就能救回隧道的 endpoint 记录，
也包括兜底解析器自己的域名（`dns.alidns.com`、`ip-api.com`）。短时间断网时 DNS
缓存里还有答案所以看不出问题；断久一点就死锁：隧道不回 → DNS 不回 → 解析不出
endpoint → 永远不重连。此外看门狗只重写 peer 配置，从不重下发接口层的地址/路由/DNS，
而长时间断网后 Windows 可能撤掉的正是这一层，此时每次恢复都"写成功"却不通。

改动：

- 新增网络侧（underlay）判定，**不依赖 DNS**：读路由表找除隧道外的默认路由接口，
  再向字面 IP（223.5.5.5:443 等）发 TCP 连接并 bind 到该接口源地址，避开隧道的
  已死 `0.0.0.0/0`。连续 2 次判为离线才生效。
- 离线期间不再解析、不再重建、不换端口、不开静默窗，只每 5 秒重测（webhook
  `NETWORK DOWN`）。
- 网络回来（`NETWORK BACK`）立刻做一次完整重建：`configureInterface` 重下地址/路由/
  metric/MTU/DNS、适配器置 up，再换源端口 + `REPLACE_PEERS` 重建 peer，阶梯与退避清零。
- 解析链从三级扩为四级，并给后两级摘掉对系统 DNS 的依赖：新增公共 DNS over UDP
  （字面 IP，bind uplink 源地址）；DoH 改为连字面 IP 223.5.5.5:443、SNI 仍用域名。
- `reconnect/underlay.go`、`reconnect/resolve.go` 新增；`interfaceWatcher.Reassert` 新增。

同日追加（针对"断网久了客户端直接变成断开状态，必须手动点连接"）：

- 隧道服务不再因为一次接口配置失败而退出：启动阶段失败仍然退出，**运行阶段**改为记日志 +
  后台重试（2s→5min 退避），服务继续活着，看门狗同时也在 `Reassert`。
- 隧道服务加 SCM 失败恢复动作：退出码非 0 时由 Windows 在 5s / 30s / 之后每 5 分钟重启，
  零退出码（用户点断开）不受影响。
- 网络判定改为**三信号**（route / tcp / dns）+ 可配置合并方式：
  `ReconnectNetCheck = all`（默认，全部失败才判无网）/ `any`（任一失败即判），
  `ReconnectNetCheckTargets` 覆盖 tcp 目标。判定**立即生效**，取消原来的连续 2 次确认；
  目标并发探测，最坏一次判定约 7–9 秒，正常 50 毫秒。
- 上游 wireguard-windows 已核到 2026-09-22 的 master（`6ece77b`，version 1.1.1）：
  我们已包含全部上游提交（0 落后），无需拉取。

同日再追加（按"检测方式 / 开关 / 提示文本"的反馈）：

- 网络检测加**第四个信号 `gateway`**：对上行接口的默认网关发 ICMP（`IcmpSendEcho`，
  普通权限即可）。网关在 on-link 网段上，不会被隧道的 `0.0.0.0/0` 吞掉，问的是
  "本地链路还活不活"，和前三个信号的问题不同。
- `ReconnectNetCheck` 增加 `off`：网络检测有**独立开关**，默认仍随隧道检测启用。
- 隧道检测状态框重写结论文案：明确区分"服务正在恢复 / 已暂停等待网络 / 网络检测被关闭"，
  并新增 Network check、Network、Network detail 三行（现场实测四个信号）。
- 参数编辑框新增"网络检测"三选一与"检测目标"，与配置文件双向对应。

同日审计修复（三轮：并发/生命周期、状态机、安全与健壮性）：

- `interfaceWatcher.running` 原本在启动回放**之前**置位，导致启动期配置失败被当成
  "瞬时失败"重试、服务却已经对外声明 running。改为回放结束后置位。
- 一分钟"接口未出现"定时器原本无条件杀服务；现改为走 `fail()`：启动期致命、运行期记日志+重试。
- `setup` 改为返回值，`fail/retrySetup` 不再依赖 `lastSetupOK` 这种共享状态；重试两个族。
- 网关 ping 每接口超时上限 1 秒（本地链路毫秒级应答），避免多网卡时把 tcp/dns 信号排在后面。
- `ResolveOverPlainDNSAny` 原本每次迭代新建定时器，最坏 4×超时；改为单一 deadline。
- 网络恢复的那一拍原本会跑两遍网络检测；现按拍缓存结果。
- `CheckNetwork` 的 Interface/Source 原本固定取候选列表第一个，可能绑到已死网卡；改为取
  真正应答的那个接口，并把候选按 metric 排序。
- 恢复链里公共 DNS 那一级改用 3 秒（UDP）而不是 5 秒（HTTP），最坏从 20 秒降到 12 秒。
- `ReconnectNetCheckTargets` 增加校验：必须是字面 IP、端口合法、最多 8 个。**否则 UI 里一个输入错误
  会写进配置文件，而解析器会拒绝整份配置，隧道直接起不来。**
- 状态框：网络检测超时上限 3 秒；关闭对话框后不再 Synchronize；自动重连关闭时给出单独结论。
- 恢复成功的 webhook 原本按失败计数判断，走离线/重建路径时计数已被清零，导致"只报 DOWN 不报
  RECOVERED"；改为按"是否已宣告 DOWN"判断。

## 2026-09-29

修复：endpoint 解析正确、配置未变，隧道仍单向不通（有发送无接收），
重建 peer 与重启隧道服务均无效，仅整机重启可恢复。

原因：出口防火墙/NAT 为该五元组保留的 UDP 会话映射失效，看门狗每 5 秒
的重试流量使其永不过期。

tunnel/reconnect.go 新增两档恢复：

- force 重建连续失败后（第 4 次尝试起），运行时 ListenPort 换为随机值
  并重绑 socket，以新五元组绕开失效映射。对端 roaming 自适应，存储配置
  不变，手动重连后恢复原端口。
- 换端口仍无效时（第 7 次尝试起），摘除全部 peer 并静默 120 秒，待路径
  上 UDP 状态过期后以新端口重建，效果等同整机重启。
- 进入静默窗时执行一次 w32tm /resync，规避时钟回拨导致握手被对端丢弃。
- 探针失败但握手新鲜时，日志与 webhook 标明故障在隧道之外。

## 2026-09-23

基于 wireguard-windows 1.1.1：

- 中心端动态 IP 变化后的自动重连：HTTP/TCP 探针与握手年龄判定、
  刷 DNS 缓存后三级解析、退避重试、企业微信 webhook 通知。
- 新增配置键 AutoReconnect、ReconnectMethod、ReconnectProbe、
  ReconnectInterval、ReconnectTimeout、ReconnectThreshold、
  ReconnectWebhook；导出仅写非默认值，与官方版配置文件兼容。
- GUI 新增「隧道检测状态」「参数编辑」。
