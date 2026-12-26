# frpweb — 给 DeepTutor 加一层公网访问校验

DeepTutor 默认以单用户模式运行：没有登录，打开就是管理员。直接把它用 frp 映射到
公网等于把整个应用敞开。`frpweb` 是叠在它前面的一个独立容器——访问者先输入一个
共享密钥，校验通过后才被反向代理到 DeepTutor。

```
浏览器 ──► frps（公网） ──► frpc ──► 127.0.0.1:3800 ──► frpweb（nginx + 校验服务）
                                                              │ 校验 cookie
                                                              ▼
                                                     deeptutor:3782（前端）
                                                              │ /api、/ws 同源转发
                                                              ▼
                                                     deeptutor:8001（后端）
```

只守前端 3782 就够了：浏览器用的全是同源相对路径（`/api/*`、`/ws/*`、`/files/*`），
由前端的 `web/proxy.ts` 在服务端转发到后端。所以 **8001 不要映射到公网**。

## 快速开始

1. **确认密钥**：编辑 `frpweb/.env` 里的 `FRPWEB_KEY`（初始值是随机生成的，建议换掉）。

   ```bash
   python3 -c "import secrets; print(secrets.token_urlsafe(32))"
   ```

2. **先起主服务**（如果还没起）。它负责创建 `deeptutor-network`：

   ```bash
   cd .. && python scripts/docker_compose.py up -d
   ```

3. **起网关**：

   ```bash
   cd frpweb
   docker compose -f docker-compose.frpweb.yml up -d --build
   docker compose -f docker-compose.frpweb.yml logs -f
   ```

4. **本地验证**：浏览器打开 <http://127.0.0.1:3800/>，应看到密钥输入页。
   输对后进入 DeepTutor；输错会提示并留在登录页。

5. **接上 frp**：让 frpc 把公网端口指向宿主 `127.0.0.1:3800`（`frpc.toml`）：

   ```toml
   [[proxies]]
   name = "deeptutor"
   type = "tcp"
   localIP = "127.0.0.1"
   localPort = 3800          # 与 .env 里的 FRPWEB_PORT 一致
   remotePort = 8080         # frps 上的公网端口
   ```

   用 HTTPS 域名的话在 frps 侧配 `vhostHTTPSPort` + 证书，并把 frpc 的
   `type` 改成 `https`、加上 `customDomains`；同时给 `.env` 设
   `FRPWEB_COOKIE_SECURE=true` 和 `FRPWEB_FORWARDED_PROTO=https`。

## 配置项（`frpweb/.env`）

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `FRPWEB_PORT` | `3800` | 网关监听端口，宿主绑在 `127.0.0.1`；frpc 指向它 |
| `FRPWEB_KEY` | — | **访问密钥**，唯一凭证，务必改掉 |
| `FRPWEB_SESSION_HOURS` | `168` | 登录后 cookie 有效期（小时），默认 7 天 |
| `FRPWEB_SESSION_SECRET` | 从 key 派生 | 会话签名密钥 |
| `FRPWEB_COOKIE_SECURE` | `false` | 走 HTTPS 时设 `true` |
| `FRPWEB_FORWARDED_PROTO` | 由 nginx 判断 | frps 终止 TLS 时设 `https` |
| `UPSTREAM_HOST` / `UPSTREAM_PORT` | `deeptutor` / `3782` | 下游前端地址 |
| `FRPWEB_DOCKER_DNS` | `127.0.0.11` | Docker 内置 DNS；非 Docker 运行时需改 |
| `DEEPTUTOR_NETWORK` | `deeptutor_deeptutor-network` | 要接入的 Docker 网络名 |

> 主服务容器被重建（例如 `docker_compose.py up -d` 更新镜像）后，网关**不用重启**：
> nginx 每个请求都会重新解析 `deeptutor` 的地址。

## 工作方式

- **校验服务**（`gate/server.py`，仅用标准库）只监听 `127.0.0.1:9000`，只有 nginx
  能访问。它负责：
  - `/auth` — nginx `auth_request` 的判定端点，返回 200/401；
  - `/login` — 常数时间比对密钥，签发**无状态签名 cookie**（`HttpOnly`、`SameSite=Lax`、
    7 天），换容器/重启都不丢；
  - `/logout` — 清除 cookie；
  - `/deny` — 生成带回跳地址的登录页跳转（对原始 URI 做百分号编码，查询参数不丢）。
- **nginx** 负责所有真实流量：WebSocket 升级、大文件流式上传、长连接流式输出、
  不限体积的请求体。拦截发生在 `auth_request`，所以 **HTTP、`/api`、WebSocket
  一视同仁**——没有 cookie 一律 302 到登录页。
- 密钥错误会按来源 IP 递增延时（最多 5 秒），用来拖慢爆破；登录页与 `/auth`
  请求不写日志，密钥也不会出现在任何日志里。

## 安全提醒

- **改掉默认 `FRPWEB_KEY`**，并在公网只开 `remotePort` 那一个端口。
- **不要把 8001、8090 映射到公网**：后端不校验、PocketBase 自带登录但没必要外露。
  当前 `docker-compose.yml` 把 8001/3782 发布在 `0.0.0.0`，只要 frp 不映射它们即可；
  想更保险可以把这两行改成 `127.0.0.1:...` 前缀。
- 网关是**单密钥**方案，适合私人自用。要按人分账号，就直接用 DeepTutor 自带的多用户
  认证（`data/user/settings/auth.json` 里 `enabled: true`），两者互不冲突。
- frps 若走 HTTPS，记得设 `FRPWEB_COOKIE_SECURE=true`，否则 cookie 会明文传输。

## 排错

| 现象 | 处理 |
| --- | --- |
| `network deeptutor_deeptutor-network not found` | 主服务没起，或网络名不同：`docker network ls` 后写进 `DEEPTUTOR_NETWORK` |
| 登录成功但仍被踢回登录页 | cookie 没带上：检查浏览器是否禁用了 Cookie，或 `FRPWEB_COOKIE_SECURE=true` 却在用 HTTP 访问 |
| 502 Bad Gateway | 网关起在 `deeptutor` 之前，或主服务容器没在跑：`docker compose -f docker-compose.frpweb.yml restart frpweb` |
| 改了 `.env` 不生效 | 需要 `docker compose -f docker-compose.frpweb.yml up -d` 重建容器 |
| 想强制所有人重新登录 | 改 `FRPWEB_KEY`（或 `FRPWEB_SESSION_SECRET`）后重建容器 |
