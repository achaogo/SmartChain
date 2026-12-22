# SmartChain

在 AnyTLS 入口和固定 SOCKS5 出口之间自动选路。每个候选都是独立的两跳组合，使用同一出口。Python 调度本机 Mihomo，无需管理员权限，不改系统代理。

    应用 → 本机鉴权代理 → 选中的 AnyTLS 入口 → 固定 SOCKS5 → HTTPS 目标

[实测结果和局限](REPORT.md) · [输入示例](example.yaml)

## 快速开始

需要 Python 3.10+、PyYAML 6 和已安装的 Mihomo。已在 Windows、Python 3.13 和 Mihomo 1.19.33 测试。把 example.yaml 复制到仓库外，替换为本人获授权的节点和固定出口。示例用于调度器输入，不能直接作为客户端订阅。不要把真实数据放进 Git。

以下 PowerShell 命令使用已安装依赖的环境。必要时可在自己的虚拟环境安装 requirements.txt。

~~~powershell
$common = @('--source','D:\private\input.yaml','--work','D:\private\run','--core','D:\tools\mihomo.exe')
python -B smartchain.py check @common
python -B smartchain.py serve @common
~~~

在应用的 HTTP 代理设置中填写 127.0.0.1、18791、用户名 local 和终端显示的一次性随机密码。等待“出口已核验”。保持窗口运行，用 Ctrl+C 退出。停止后撤销应用中的代理设置。勿将终端输出发布到 GitHub。端口可用 --port 更改。

- 可附加 `--cache 文件路径`，读取本地 Mihomo provider 缓存中的 proxies 列表，替代内置 payload。每次启动读取一次，不下载订阅。外部客户端更新缓存后需重启调度器。仅支持一个提供器、一个 SOCKS5 出口、AnyTLS 入口和示例所列结构。仅加载可信的本地配置和内核。
- 默认预期出口为 SOCKS5 的 IPv4 地址。若服务端与出口不同，用 --expected-ip 指定已核实的固定 IPv4。出口核验依赖 www.cloudflare.com/cdn-cgi/trace，返回值只在内存中比较。
- serve 模式只接收主动配置到该端口的应用流量，全部强制双跳。它不提供 TUN 或 UDP 接管，也不修改系统 DNS。未使用此端口的请求不受保护。原分流规则仅用于下面的独立导出。

## 可选预连接

~~~powershell
python -B smartchain.py serve @common --warm chatgpt.com --warm api.openai.com
~~~

启用后本地前端仅支持 HTTP CONNECT 到域名或 IPv4 的 443 端口。精确匹配的主机在收到上游首批字节后额外建立一条双跳 TCP 隧道，最多保留 12 秒。下次连接命中时省去部分等待。应用仍自己完成 TLS 验证。不会解密 HTTPS、安装证书、复制请求或重放数据。普通模式默认关闭此功能。

预连接会额外消耗连接和流量，入口、出口和目标可能观察到额外的连接时间与目标信息。低频访问或隧道提前关闭时可能没有收益。预连接命中仅表示取到了本地隧道，远端握手可能仍在进行。切换路线或核验失败时清空闲置池。已发出的应用数据不会自动重试。

## 如何选路

常驻服务先从最近 24 小时的 recent.json、warm.json、benchmark.json 取历史优胜编号，按入口列表分散补足最多三个。每个候选并发测两轮，仅允许两次都成功且通过服务内核出口核验的路线临时上线。历史记录只影响顺序，不跳过验证。首次没有合格候选就保持拒绝，等待完整测速。随后后台持续执行以下流程。

1. 每个入口通过 dialer-proxy 拨同一出口。四路并发请求 https://www.gstatic.com/generate_204，计时从连接本机代理到收到 HTTPS 首字节，校验证书和 204 状态码。
2. 首轮成功者中选前六名再测两次，保留最近五次样本。评分为中位数 + 0.35 × (P95 − 中位数) + 7000 毫秒 × 失败率。最近三次至少成功两次，末次必须成功。当前路线在最快评分的 108% 加 20 毫秒以内则保留，减少抖动。
3. 按评分依次核对出口。服务内核通过独立密码的 AUDIT 端口再次核验，成功后才切换应用路径。候选失败时复核当前路径。默认每轮完成 300 秒后再扫描，每 30 秒核验服务出口，可调 --period 和 --guard。服务出口异常时清空预连接、拒绝新连接、断开该服务内核的存量连接并重选。单纯换优选节点时保留旧会话。核验站点暂时不可达也会触发断开。周期检查无法保证每个请求的实际出口。

预连接前端同时处理上限为 128 个连接，CONNECT 头部限制为 8192 字节、8 秒，超限关闭。授权只适用于本机应用代理。不要将端口转发到公网。

## 测试与独立配置

~~~powershell
python -B -m unittest -v
python -B smartchain.py bench @common --pairs 30 --export
python -B smartchain.py warm-bench @common --pairs 30
~~~

报告在工作目录的 benchmark.json 和 warm.json。bench 使用相同节点快照模拟原版 10 秒入口优选，交替执行 AB、BA。warm-bench 单列首次冷请求，随后每对先测基线，利用间隔准备下一条隧道。两种测试均会使用真实代理流量。check 也会启动内核并可能触发自动探测。

--export 生成含密钥的 private-smartchain.yaml，适用于原有分流结构和带 GEOSITE、GEOIP 数据的客户端。AI 规则优先，保留国内和私有直连，其他默认双跳。独立版只用已复测候选和内核每 60 秒 url-test，不含 Python 的出口监测、预连接或订阅刷新。候选里的每条路径都使用同一个配置出口，但只有选中路线及基线做了外部 IP 验证。请勿与常驻服务混淆。

## 边界与许可

普通 SOCKS5 用户名密码认证可能在第一跳至第二跳间明文传输。端口 443 不代表 TLS。继承原有设置，未替服务商启用未知的加密方式。请参阅 [RFC 1929](https://www.rfc-editor.org/rfc/rfc1929) 和 [SOCKS 设置](https://wiki.metacubex.one/config/proxies/socks/)。工作目录中会短暂生成含密钥的内核配置，使用受限的私有目录，异常断电后检查残留。不能防御同一账户下的恶意程序。

原创代码按 MIT 许可发布。调用独立安装的 [Mihomo](https://github.com/MetaCubeX/mihomo)（GPL-3.0），未捆绑其二进制或地理库。参考其 [SOCKS5 拨号实现](https://github.com/MetaCubeX/mihomo/blob/Meta/adapter/outbound/socks5.go) 和 [URL 测试](https://wiki.metacubex.one/config/proxy-groups/url-test/)。比较过 [mihomo_speedtest](https://github.com/0x10240/mihomo_speedtest) 的节点测速思路，本项目自行实现固定出口校验和配对测量。
