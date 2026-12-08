# dhttp 重构提案

**2026-12-02 恢复策略更新。** 回前台、唤醒、socket 补建及请求超时的实施以 [DHTTP 回前台与连接池恢复方案](foreground-recovery.md) 为准。下文的全量重建和 `ConnectionSet` 记录的是此前配套 dquic 改动的设计与验证结果。

**先让 Dock 完整拥有 socket 的生命周期，再删 dhttp 里的 NAT 状态机。** dhttp 对应用提供具名 HTTP/3 端点、匿名请求和双向服务。在网络侧，它只需决定本机要使用哪些网卡，以及何时重建这些绑定。把这条边界落下来，才能同时删代码、修复本地构建，并按会议决定处理休眠恢复。

本提案将跨产品方案的连接池、操作期限和业务恢复纳入同一条验收链路。两份方案对短休眠有一处取舍：**收到明确的系统唤醒通知后，按会议决定重建本轮网络；普通回前台、重新在线或局部换网时，保留经确认仍可用的连接。** 用户侧要分别验证恢复后首页能打开、原群页能继续收消息、丢回执的写入只提交一次。[AnySee 与 Pishoo 休眠恢复、连接池和超时修复方案](../../pishoo-projects/docs/network-resume-and-dquic-upgrade.md)

## 本轮实现范围

工作区现保留 `dhttp` 和 Node/Python SDK 桥 `dhttp-api`。删除 access、log、home 的实现及其专属测试，保留按名或目录装载已有凭据、OCSP 和对端校验、流式交换与监听。NAT 探测和心跳已交给相邻 dquic 的 Dock。匿名入站由连接任务持有；轻量刷新与系统唤醒重建有独立入口。下文的浏览器统一池、h3x 并发失败传播、产品超时及真机验收仍为跨仓设计。

具名入站和出站连接现在共用同一种池键，按本地身份名和远端目标复用。连接建立时取得本地名对应的服务槽，之后每条请求流只在槽内克隆当前服务。全局名字表只在寻找服务槽时加锁，Tower 服务在释放槽锁后执行。沿用注册锁并按名共享服务槽的依据来自监听表 issue；是否还需要分片，留给实际锁竞争数据决定。[issue #39](https://github.com/genmeta/dhttp/issues/39) · [连接和服务分发](../dhttp/src/network/connection.rs)

| 工作区组件 | 改动前（`19acfe4`） | 改动后 |
| --- | ---: | ---: |
| 核心库 | 2,095 | 1,756 |
| SDK，包括两种语言的包装、声明和构建脚本 | 2,965 | 2,979 |
| access | 3,436 | 0 |
| home | 1,670 | 0 |
| log | 881 | 0 |
| **合计** | **11,047** | **4,735** |

用 cloc 统计仓库内 Rust、JavaScript、TypeScript 和 Python 实现文件，含构建脚本，排除测试目录、Rust 测试模块、示例、注释、空行、文档及生成物。净减 6,312 行，约 57.1%。相邻 dquic 的 Dock 和 QUIC 生命周期改动另计，十个协议源文件从 1,720 行变为 1,843 行，净增 123 行。

## 重构前的现状与依据

分析基线为 dhttp `19acfe4`、dquic `4b8832cc`、h3x `bce9c88`。dhttp 迁移分支与 v0.7.1 的差异集中在 Cargo 清单和锁文件。对这组本地源码运行 `cargo check --locked --offline -p dhttp --lib`，dhttp 报出 18 个编译错误，涉及旧的 `AddressBook`、`BoundDevice`、`Dock::add/remove`、STUN 接口和服务登记查询。该结果适用于本地迁移组合。

| 现状 | 具体后果 |
| --- | --- |
| dhttp 的 `InterfacesCtx` 同时持有 watcher、socket、接收任务句柄、地址簿和每个绑定的 `Nat`。其 `poll` 每次唤醒都会扫描绑定，再逐个轮询探测。dquic 的 `Dock::use_socket` 已经启动接收、首探和心跳。 | 把旧接口逐个改名，会留下两个写映射和撤销路由的地方。dhttp 的 `interfaces.rs` 与 `nat.rs` 合计 817 行，这次可以整块移除 388 行的旧 NAT 实现。[网卡维护](../dhttp/src/network/interfaces.rs) · [原 NAT 实现](https://github.com/genmeta/dhttp/blob/469e4fa7be32e649427cd8340d64fbee5d9e4bdd/dhttp/src/network/interfaces/nat.rs) · [Dock 上游改动](https://github.com/genmeta/dquic/pull/835) |
| `listen` 为每次入站握手构造池键、安装淘汰回调、尝试入池，再启动接收请求的任务。匿名入站使用 `(本地名, None)`，出站查询始终有远端目标。 | 同一本地端点的匿名来客争用一个无法按目的名称借出的条目。服务端完全可以只持有活跃连接，直接处理其请求。[入站路径](../dhttp/src/network.rs) · [池键与请求驱动](../dhttp/src/network/connection.rs) |
| 每个入站请求流都锁进程级监听表并克隆服务，之后才执行 `poll_ready/call`。注册、注销和 OCSP 更新还需协调 qconn 的 SNI 登记。 | issue #39 提出锁竞争时可考虑分片，未提供锁竞争数据。现有请求执行已在表锁外。更有价值的是让连接按本地身份看到当前服务，同时保留停服、重挂和反向请求语义。[issue #39](https://github.com/genmeta/dhttp/issues/39) · [真实双向请求用例](../dhttp/tests/quic_roundtrip.rs) |
| `Endpoint::new` 已接受内存凭据，但 `load*`、`reload*` 又管理目录和 staple。URI 规范化、请求的 owner hash 校验、SDK 和日志也直接依赖 home。 | 删除 workspace member 之前，需要为文件布局、纯身份类型和凭据装载分别安排归属。[Endpoint](../dhttp/src/endpoint.rs) · [请求身份校验](../dhttp/src/endpoint/request.rs) · [SDK 加载和更新](../api/src/client.rs) · [原日志依赖](https://github.com/genmeta/dhttp/blob/469e4fa7be32e649427cd8340d64fbee5d9e4bdd/log/Cargo.toml) |

## 模块和调用路径

建议保留一个 dhttp crate。会议中的四个名字先作为 Rust 模块。网卡监听沿用 `network::interfaces` 的私有位置，通过 dquic 的 Dock 操作 socket。保留已有的根路径导出，公开入口以 `dhttp::endpoint::Endpoint` 为主。

| 模块 | 它负责的决定 |
| --- | --- |
| `endpoint` | 接受准备好的本地凭据，构造具名或匿名请求，解析目标 URI，按请求校验对端身份，提供监听入口。具名端点可出站和监听，匿名入口只发请求。 |
| `axum` | 把 HTTP/3 请求交给调用方的 Tower Service 或 Axum Router，处理请求体、响应体、取消、握手扩展和 authority 不匹配的 421。保留通用 Tower 入口，Axum 专用便利接口可按需启用。 |
| `pool` | 每个运行 DHTTP 的进程由 `DhttpNetwork` 持有一个 `h3x::Pool`。dhttp 统一提供借连接入口、构造池键、决定入池和失效。条目、并发拨号和结果传播沿用 h3x 的实现。 |
| `quic` | 把 qconn 的 `connect/listen` 和收发流适配给 h3x，统一配置 ALPN、握手身份和双端空闲超时，保留流错误码。 |
| 网络绑定（`network::interfaces` 调用 `qprotocol::Dock`） | dhttp 监听网卡变化，选出需要绑定的地址和 ifindex，保留 IPv6 scope。Dock 按这些参数创建和关闭 UDP socket，负责收包、NAT 探测、保活和路由登记。dhttp 通过绑定句柄提供 `active_bindings()` 快照。 |

`DhttpNetwork` 保留 `init/global/active_bindings/resume`。冷启动先完成本地绑定，本机和 LAN 服务即可使用。宿主提供 STUN 节点配置，dhttp 网络维护任务通过系统 DNS 解析域名，按地址族去重后交给 `Dock::bootstrap`。同一轮查询可共享，失败、空集或缺少目标地址族时安排下一次实际查询。已有绑定也能收到新节点并重新首探。DNS、STUN 和握手等待都在状态锁外执行。

### Dock 和网卡的交接

例如 Wi-Fi 网卡还在，但它的 NAT 心跳已经超时。Dock 关闭旧 socket，清理登记并调用 `on_socket_error`。dhttp 收到通知后检查该网卡地址是否仍在当前快照中。仍然需要它，就请 Dock 重新绑定；地址已经消失，这次恢复就结束。

1. 在已有 `use_socket` 基础上提供可定向关闭、可等待清理完成的常驻绑定句柄，绑定时显式传入 ifindex。当前常驻接收任务持有 socket，单独 drop 返回的 `Arc` 不足以关闭它。普通网卡增删只协调有差异的绑定。[Dock 实现与临时 socket 约定](https://github.com/genmeta/dquic/blob/4b8832cc0752f3895e09d5c9673d6be16e713a85/qprotocol/src/dock.rs#L79)
2. Dock 选择同地址族的 agent，负责拿外部映射、分类、定期 Binding Request 和更新 Direct / Mediate / Candidate。当前 `pave_out` 在没有同族节点或首次映射探测普通失败时结束，接收任务仍存活。给已有 socket 补节点更新和首探重试；回环和仅链路可达的绑定按现有策略跳过公网探测。初始化失败重试与已建立映射的超时分开处理。[首探分支](https://github.com/genmeta/dquic/blob/4b8832cc0752f3895e09d5c9673d6be16e713a85/qprotocol/src/dock.rs#L188)
3. 会议中的 `at` 按 NAT 理解，`recv` 建议取**这个 socket 从当前 agent 最后一次收到有效 STUN 映射响应的单调时间**。现有心跳每 20 秒发一次，单次等待 3 秒，连续失败三次会撤下映射并继续收包。新行为按实际经过的时间判断。超过容忍窗口，Dock 终止该 socket 的接收和探测，撤销所属登记，然后回调。成功发包、普通 QUIC 数据、迟到的旧事务均不能刷新此时钟。容忍窗口先作为 Dock 内部策略，沿用现有容错量级做边界测试。[现有心跳逻辑](https://github.com/genmeta/dquic/blob/4b8832cc0752f3895e09d5c9673d6be16e713a85/qprotocol/src/dock.rs#L239)
4. 将现有 `on_socket_closed(addr)` 的异常通知演进为 `on_socket_error(binding_id, bound_addr, cause)`。区分接收 I/O 失败和 NAT 心跳超时。保证旧实例清理完毕后、锁外、每个失败实例至多一次。正常关闭由句柄完成。dhttp 的回调只把事件投给网卡维护任务，由它核对绑定实例和当前网卡、合并重试并退避。旧回调即使在地址和端口复用后到达，也只能指向旧实例。

### 入站、复用和停止监听

| 场景 | 处理 |
| --- | --- |
| 入站，握手给出已验证的远端名 | 以本地名和已验证远端名尝试入池，同时启动请求驱动。对端发来的同一条连接可用于反向请求。池已满时仍服务这条连接。 |
| 入站，远端匿名 | 由这条连接的服务任务持有 H3，直到关闭。跳过入池、池淘汰回调和出池操作。网络重启时由 QUIC 连接所属的集合关闭传输，服务任务从收流操作取得终止错误并退出。 |
| 出站，本端匿名或具名 | 两种本地身份分别按目标复用。普通 DNS 目标保留显式端口，DHTTP URI 中的证书序号沿用已有路由规则。每次借到连接后、开流前检查该请求要求的 owner hash。 |

服务登记按本地名保留一个可更新的服务槽，连接驱动持有该槽，在每条新流到达时短暂读取并克隆当前服务。这样，出站建连后再开始监听也能接反向请求。停止监听清空槽，后续入站流收到 `H3_REQUEST_REJECTED`，该连接仍能出站；同名重新监听可服务原连接上的新流。监听句柄只撤销自己那次登记，未轮询就 drop 也生效。握手和更新 staple 仍由 qconn 的登记处理。先保留简单的按名注册锁，按实际争用决定是否分片。[监听生命周期](../dhttp/tests/listener_lifecycle.rs) · [双向和重挂监听](../dhttp/tests/quic_roundtrip.rs)

### 确认唤醒、回前台和局部换网

普通回前台调用 `resume()` 增量刷新，明确的 OS 唤醒调用 `restart_after_wake()` 重建网络。两个入口共用同一网卡维护任务。这样现有前台调用方继续工作，平台能确认唤醒时再明确选择重启。现有“调用 resume 后同一上传继续”的测试归入前台刷新；另加真正唤醒的中断与重连用例。[当前 API 契约](../dhttp/src/network.rs) · [网络生命周期测试](../dhttp/tests/network_lifecycle.rs) · [上传测试](../dhttp/tests/quic_roundtrip.rs)

| 收到的事件 | 网络动作 | 对正在使用的连接意味着什么 |
| --- | --- | --- |
| OS 明确报告从休眠恢复 | 对该进程本轮 DHTTP 网络执行一次完整重启。同轮还有前台或网卡通知时合并，以重启为准，并采用最新网卡快照。 | 即使地址和端口相同，旧连接也结束。监听保留，下一次请求使用新网络。 |
| 应用回前台、重新在线、默认出口或 IP 变化 | 调用 `resume()` 重新枚举。即使内网 IP 相同，出口变更也要刷新 NAT 映射和分类。对仍存疑的路径，在剩余期限内共享一轮 QUIC 路径验证。 | 已验证的健康路径可继续传输。某个 socket 或别名退出，只退役使用该注册的路径。最后一条可用路径确定失效时终止该连接，唤醒等开流、读写和借连接的请求。单个打洞候选撤销只更新候选。 |
| 单个 socket 接收失败或有效 NAT 心跳超时 | Dock 清理该绑定，按实例回调一次；dhttp 按网卡现状决定是否重绑。 | 其他网卡和可用路径继续工作。短暂丢包在容忍窗口内允许恢复。 |

AnySee 在实际运行 DHTTP 的 Chromium Network Service 消费事件。Android 从应用生命周期转发前台通知，另接系统网络变化；桌面接电源恢复和网络通知。Android 要用新枚举结果核对 Wi-Fi → 蜂窝 → 同一 Wi-Fi，防止 watcher 的缓存快照漏掉最后一次切换。Pishoo 在宿主进程消费 OS 恢复事件，只有定时任务长时间未运行这一条线索时先增量刷新并检查续租。两个进程各自恢复，覆盖只有浏览器睡眠、只有宿主睡眠两种情况。

**完整重启的完成条件**

1. 网卡维护任务取走当前连接池。池随即关闭所属的 QUIC 连接集合，正在等待 DNS 或 TLS 的出站连接、已借出的连接和没有入池的匿名入站都会收到传输关闭结果。出站拨号绑定发起时的池；入站在 ClientHello 选定本地监听身份时登记。旧池的等待者只能使用原来的拨号工厂。普通请求与收流循环都直接等待各自的 I/O。
2. 关闭本轮 DHTTP 网络的全部 socket，包含常驻绑定和本轮打洞持有的临时 socket，等待 Dock 撤销接收、STUN 事务、地址簿和路由。按所有者和实例关闭，允许同进程里其他 Dock 使用方独立运行。
3. 重建 watcher，先订阅再重新枚举网卡，按新快照绑定，本轮扫描成功后创建新池，恢复接纳并启动后台探测。端点身份、监听服务与 scopes 跨网络重启存续。局部绑定失败交给网卡维护任务重试；枚举失败则报告本轮失败，旧网络保持失效。恢复返回表示本地重建这一轮完成。已发送的 HTTP 写请求由调用方处理失败结果，传输层不会自动重放。

### 一个进程一个 H3 请求连接池

**现状。** `h3x::Pool` 是通用 Rust 类型。dhttp 在进程级 `DhttpNetwork::init` 中创建一个实例。AnySee 的 `ClientEndpoint::new` 又直接创建该类型的实例，浏览器按隔离上下文缓存这些端点。因此两处用了相同的池实现，但持有不同的连接集合。[dhttp 建池](../dhttp/src/network.rs) · [AnySee 建池](../../thorium/src/third_party/dquic/chromium_dhttp/src/client.rs) · [浏览器上下文缓存](../../thorium/src/third_party/dquic/chromium_dhttp/src/init.rs)

**目标。** 统一调用路径为“AnySee 或 Pishoo → dhttp → `DhttpNetwork` 持有的 `h3x::Pool`”。每个进程只有一个 DHTTP 请求池。AnySee 与 Pishoo 分属独立进程，各由本进程的 `DhttpNetwork` 管理连接。dhttp 的 `pool` 模块封装复用策略，实际条目与在途拨号都存在 h3x 的这一份池中。

**隔离需求来自 AnySee 的网页请求。** 例如，两个顶层站点带着不同的 Chromium 网络匿名化键访问同一服务，分别使用不同的 H3 连接，可避免服务端仅凭同一连接就关联这两次访问。浏览器文档明确保留这项复用限制，并允许共享 DNS 解析器、DNS 缓存和匿名 DNS 查询连接。普通 dhttp 调用者和 Pishoo 沿用本地身份与目标的复用规则，无需提供浏览器参数。浏览器的额外限制只影响能借到哪条连接，一个池即可执行。[AnySee 的兼容约定](../../thorium/src/third_party/dquic/chromium_dhttp/README.md) · [隔离键测试](../../thorium/src/third_party/dquic/chromium_dhttp/src/isolation.rs)

| 迁移点 | 方案 |
| --- | --- |
| 借连接和开流 | 普通 HTTP 与 WebSocket 都通过 dhttp。扩展现有入口以支持分区、截止时间、读取握手对端证书及在同一连接上检查 peer SETTINGS 并发起 Extended CONNECT。保留双向流取消和 Chromium 错误映射。完成迁移后删除 AnySee 的 `Pool::new`、独立 QUIC 拨号及按分区 `pool.drain()`。[HTTP 入口](../../thorium/src/third_party/dquic/chromium_dhttp/src/stream.rs) · [WebSocket 握手](../../thorium/src/third_party/dquic/chromium_dhttp/src/websocket.rs) |
| 池键和作用域 | 键为「复用分区、本地身份或匿名、目标 authority」。现有 SDK 和 Pishoo 默认使用默认分区，保留具名正反向复用。AnySee 按既有隐私模式、Secure DNS 策略、NetworkAnonymizationKey 和身份上下文取得专属分区句柄，该句柄内的普通 HTTP 与 WebSocket 可复用同一连接。dhttp 只识别不透明分区，浏览器继续在调用前校验 DNS 策略。DHTTP 的 owner hash 仍在每次开流前校验。[现有隔离键](../../thorium/src/third_party/dquic/chromium_dhttp/src/isolation.rs) |
| 入站和关闭 | 已验证的具名入站可在监听所属的默认分区反向复用，匿名入站由服务任务持有。浏览器分区只接受本地主动发起的交换，对端主动开请求流仍收到拒绝。销毁浏览器上下文或替换身份快照时，dhttp 退役对应旧分区及其在途拨号，其他分区继续工作。系统确认唤醒时，dhttp 统一处理本进程所有分区和仍活跃的旧连接。 |

- **一次拨号，把结果交给同轮等待者。** 当前 `Pool::get` 使用 `watch::Receiver<()>`，握手失败后等待者知道这一轮已结束，却取不到错误，可能接着逐个重拨。由 h3x 保存这一次拨号的成功或有类型的失败，交给已经加入该轮的请求。下一次独立请求可以重新拨号。保留令入站具名连接参与复用的既有行为。[Pool::get](../../h3x/src/pool.rs)
- **取消按请求生效。** 首个等待者到期时，其他等待者可在自己的期限内继续等同一次拨号。全部离开后释放无主拨号。h3x 将同轮结果交给 dhttp，DNS、TLS、QUIC、H3 错误保留原分类，供 AnySee 映射为 Chromium 错误。
- **淘汰按连接实例生效。** GOAWAY 停止该连接接纳新流，已接纳的流按 H3 规则排空。连接终止或最后路径确定失效时移除该实例。单流取消、反向监听已停、HTTP 4xx/5xx 和单请求超时仅结束本次交换。同一键下的新连接和其他健康流继续使用。

### 请求期限、重试与业务结果

每次操作由入口创建单调时钟截止时间。从身份准备、OCSP、DNS、池等待、路径复核、开流到首个响应头，各阶段可用时间取「阶段上限」与「总剩余时间」中的较小值。已有 dhttp 30 秒借连接上限继续作为默认上限，带较短预算的调用可以提前退出。产品进程分别执行本地预算。协议空闲超时、NAT 心跳和业务等待各用自己的时钟。[dhttp 借连接](../dhttp/src/network.rs) · [原方案的时间预算](../../pishoo-projects/docs/network-resume-and-dquic-upgrade.md#62-时间预算与错误语义)

| 用户操作 | 本次拟议处理 |
| --- | --- |
| AnySee 打开 Workspace、加载 HTML/JS/CSS | 现有 30 秒响应头定时器覆盖不到之前的身份准备。建议普通请求从进入网络桥计 30 秒到响应头。响应头之后继续检查有限正文完成和读取进度。上传允许提前收到拒绝；WebSocket 的建连、peer SETTINGS、Extended CONNECT 共用握手期限，握手成功后按长连接规则运行。[HTTP 请求](../../thorium/src/third_party/dquic/chromium_dhttp/src/stream.rs) · [WebSocket](../../thorium/src/third_party/dquic/chromium_dhttp/src/websocket.rs) |
| Pishoo WASI HTTP、群历史第二跳、转发 | 保留普通操作 15 秒总预算和显式审批等待 300 秒的契约。Group 普通请求当前建连/首字节为 2/3 秒，远端邀请为 5/10 秒。先测冷建连和暖复用再调整。宿主已有等待响应头却映射为 `ConnectionTimeout` 的分支，应改为 `HttpResponseTimeout`；写入停滞单独归类。`/std/forward` 的探测、上传和下游等待也要能被入口 deadline 取消。[WASI 宿主](../../pishoo-projects/pishoo/src/sandbox/host/http.rs) · [Group 时间预算](../../pishoo-projects/group/wasm/src/transport.rs) |
| 消息 SSE、附件和持续上传 | 建流有期限。建流成功后，SSE 按实际收到的事件或心跳判断活性，持续传输按进度判断停滞。Workspace 只保留一条订阅，从最后已提交的游标补拉；成员宿主在群历史页落库后推进游标。附件查询对端已确认的偏移续传，完成后核对摘要。 |

仅当借到的旧连接在发送前已确定失效、并能证明请求头和正文均未交给发送方时，允许在剩余预算内换新连接一次。同轮拨号已有明确失败时交付该错误。写入可能已经发出而回执丢失时，传输层报告“结果未知”。有幂等契约的业务用原业务键和相同内容核对或重试；同一次操作只由一层调度。401/403、主体不符、签名和版本拒绝直接返回。验收以对端提交次数为准。[操作语义](../../pishoo-projects/docs/api-resource-paths-and-acl/operation-semantics.md)

### mDNS、DDNS 与身份

dyns 和 AnySee 的 mDNS 接口跟随 dhttp 的实际活动绑定，按接收网卡 IP 选择 socket，保留真实 ifindex 与 IPv6 scope。Pishoo 按身份和监听范围将 `ArcAddrBook` 的最新地址交给既有 DDNS 发布任务。地址稳定时仍按 20 秒续租，失败后 5 秒重试，单次上限 3 秒；进程醒来发现错过租期则立即安排一轮。只有权威 DNS 接收发布才更新成功租期。[地址簿](../../dquic/qprotocol/src/addr_book.rs) · [Pishoo 发布调度](../../pishoo-projects/pishoo/src/dns.rs)

两个产品的候选构建均核对 `ocsp-must-staple`、ALPN、证书链与身份绑定。重建 socket 后使用相同身份策略，OCSP 失败保留原错误。AnySee 切到 dhttp 拨号后，核对它与宿主实际协商的 idle timeout。dhttp 0.7.1 配置的五分钟 QUIC 空闲时间只管连接生命周期。

### 删除 dhttp-home

现有 `dhttp-identity 0.3.0` 已有 `DhttpName`、`CertificateSequence`、`OwnerHash` 和 SKI 提取函数。优先让 dhttp、日志和 DNS 共用这份实现，用现有用例比对名称缩写、普通域名、证书序号和错误行为。用户目录、全局目录、证书文件权限、staple 获取与缓存由 SDK 或宿主的凭据加载代码负责，继续原位读取用户已有目录。宿主在内存中准备凭据后调用已有的 `Endpoint::new`。续签时向活跃监听提交新 staple，校验名称、证书链和 staple 有效性，失败时保留上一个可用注册。

迁移 Rust 的 `Endpoint::load/load_from/load_from_with_ocsp/reload*`、公开错误和 `online-identity` feature。SDK 在自身边界承接原有加载方法，Node/Python 用户可继续按名字或路径加载。仓内同时迁移 `api` 和 `log`，仓外覆盖 Pishoo、gmutils、dyns/DDNS 服务、Whoami、AnySee、certserver 等直接消费者。最后从工作区、依赖清单和发布流程移除 home，并更新 README 和领域词表。已发布的旧版本仍可供尚未升级的调用方使用。[原 home 的 feature 与依赖](https://github.com/genmeta/dhttp/blob/469e4fa7be32e649427cd8340d64fbee5d9e4bdd/home/Cargo.toml) · [现有 SDK 接口](../api/src/client.rs)

## 实施顺序和合入依据

本地联调以开头列出的三个提交为基线。AnySee 网络桥的锁文件使用 dhttp 0.7.0，Pishoo 的锁文件使用 0.7.1。固定源码提交、feature 和两端构建产物后再做对照；真机记录实际安装的构建号。Rust 公共签名、池的错误类型或冻结接口有变化时，列明调用方及迁移方式。[AnySee 锁文件](../../thorium/src/third_party/dquic/chromium_dhttp/Cargo.lock) · [Pishoo 锁文件](../../pishoo-projects/pishoo/Cargo.lock) · [既有 Rust 接口约定](../../pishoo-projects/pishoo/design/dhttp-interfaces.md)

| 顺序 | 可单独审查的交付 | 合入时验证 |
| --- | --- | --- |
| 1 | dquic 完成 Dock 的 ifindex、按实例关闭、节点更新、首探重试、心跳超时回调和路径退役。 | 可控时钟覆盖丢一包、超过窗口、迟到回调及同端口重用。实测两条路径撤销一条后传输继续，撤销最后一条后挂起请求结束，只撤候选仍可通信。 |
| 2 | dhttp 接新 Dock 和 `ArcAddrBook`，适配 qconn 具名查询，删除 `interfaces/nat.rs` 及重复登记。dyns 迁移 mDNS 来源与地址簿调用方。 | 本地组合通过 `cargo check --locked -p dhttp --lib`。断网启动后 LAN 可用，上线后系统 DNS 确实再查、原 socket 可以首探。验证双网卡 IPv6 scope、同内网 IP 换 NAT 和 DDNS 续租。 |
| 3 | h3x 修同轮拨号结果传播。dhttp 拆出 `quic/pool/axum`，在唯一请求池中支持分区。AnySee 的 HTTP 和 WebSocket 均迁到 dhttp 后移除浏览器自建池。 | 同分区同身份同目标的 HTTP 与 WebSocket 在连接可用时只握手一次，换分区或身份则单独握手。关闭一个分区不会打断另一个，唤醒后任何分区均借不到旧连接。20 个同键等待者共享一次拨号结果，分别测首个、部分和全部取消。验证具名反向复用、匿名入站零池项、匿名出站复用、端口隔离、监听重挂、owner hash、421 和流取消。 |
| 4 | 实现轻量刷新和确认唤醒两条路径，两端接系统事件，并传递操作期限、阶段错误及发送状态。 | 普通回前台时健康上传继续；确认唤醒时即使端口复用，旧实例和匿名连接均退出，迟到握手无法交付，监听恢复后新读成功。延迟身份、DNS、握手、开流、响应头和分块，逐项检查超时与取消。 |
| 5 | 完成身份类型和下游加载迁移，移除 home。此项可与网络工作并行。 | 核心和工作区依赖树去掉 `dhttp-home`。用原身份目录验证 SDK、宿主、浏览器和 CLI 的凭据加载、私钥权限、OCSP 刷新和拒绝，编译直接消费者。 |
| 6 | AnySee 与 Pishoo 候选制品联调，核对浏览器网络桥和身份注册两个 Rust 构建根。按 dquic → h3x → dhttp → dyns → 产品发布有变化的依赖。 | 同时覆盖新浏览器/旧宿主、旧浏览器/新宿主、新新组合，已发布组合做对照。验证 Direct、经 agent 的 Mediate、跨 NAT、正反向 H3 和 TLS/OCSP。身份误放行、重复提交或混合版本失败时停止放量，按出错产品回退到原制品及原锁定依赖。 |

首个跨仓里程碑用一次端到端测试验收。按真实 ifindex 创建 socket 并取得映射，停止 STUN 回包直到超时，再恢复回包。预期 Dock 彻底关闭旧实例，dhttp 收到一次通知，在仍存在的网卡上重绑，下一次 HTTP 请求成功。

**产品验收跑两跳。** 在 Android 手机保留原群标签，分别执行普通切回、Wi-Fi → 蜂窝 → Wi-Fi。桌面分别让浏览器设备和 Pishoo 宿主确认休眠后唤醒。每次同时打开同身份的只读首页，记录 HTML、JS、CSS 的响应头与正文是否收齐；在原标签接收一条真实群消息，沿“浏览器 → 成员宿主 → 群主”核对两跳。再分别丢弃一次写回执、在历史页落库前中断、在附件分块提交后断开。检查原键只提交一次、游标只推进到已提交页、附件按确认偏移续传并通过摘要校验。

用浏览器 NetLog、QUIC 连接/路径实例和宿主请求记录串起同一次恢复。记录系统事件、路由可用、本地刷新完成、首次成功只读响应及首条群事件的时间，同时记录真实 DNS 次数、每个目标的握手次数及重复提交数。冷热连接分别给出成功数/样本数和 P50/P95。目前已核对源码与锁文件；上面的候选互通、真机恢复和性能数据均待实施后取得。[原方案的验收矩阵](../../pishoo-projects/docs/network-resume-and-dquic-upgrade.md#8-验收矩阵)
