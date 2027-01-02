# deployvera-ip-probe
IP probe demo for DeployVera free tier
在原来的基础增加了IP 类型&来源 欺诈值 网络类型 综合评分 等等.
# deployvera-ip-probe · IPTest

现代 IP 检测工具箱，单文件零依赖（`server.js`），适合 DeployVera 免费层 / Docker 直接部署。

## 页面

- `/` IP 检测：IPv4 / IPv6 双出口、查任意 IP 或域名；地理位置中文显示（国家/省/市）、经纬度、ASN 与所有者、ISP/组织、IP 类型&来源（IDC 机房/广播 IP/住宅等）、欺诈值、网络类型、综合评分（渐变刻度条）、CIDR、注册时间、时区、查询耗时。IP 类型&来源、欺诈值、网络类型、综合评分四项各带风险提醒，卡片顶部有风险提醒汇总。IP 可隐藏/复制，可重新检测。
- `/routing` 分流测试：28 个常用站点（ChatGPT、Claude、Gemini、Google、YouTube、Netflix、GitHub、百度、哔哩哔哩等）的出口 IP 与延迟，汇总站点数与出口 IP 数。标「实测」的由站点 trace 接口返回出口，标「推定」的站点不返回出口、按主出口显示。
- `/dns` DNS 泄露检测：通过唯一子域名（第三方 bash.ws 记录）探测实际 DNS 服务器，与出口 IP 国家对比给出结论。

深色/浅色主题可切换，手机端自适应。无广告。

## 接口（站内使用）

- `GET /api/ip` 当前出口 IP 信息；`GET /api/ip?q=1.1.1.1` 或 `?q=google.com` 查询指定 IP/域名
- `GET /api/dns-leak/id`、`GET /api/dns-leak/result?id=` DNS 泄露探测
- `GET /health` 健康检查，含版本标记 `iptest-v2`

数据来自免费接口 ip-api.com + ipquery.io + RDAP/ipapi.is，欺诈值与综合评分为启发式估算（规则：满分 100，机房 -40、代理 -30、VPN -25、Tor -50、广播 IP -10，风险分按 0.3 倍扣、上限 -30）。同一 IP 结果缓存 5 分钟。CIDR/注册时间依赖 RDAP，上游慢或不可达时显示 `-`，不拖住主结果。

## 部署

Docker：`docker build -t iptest . && docker run -p 3000:3000 iptest`

或直接 `node server.js`（Node 18+）。环境变量：`PORT`（默认 3000）、`APP_LABEL`（默认 IPTest）。
