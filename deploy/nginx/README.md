# SkillWall HTTPS 反向代理（华为云 ECS）

目标拓扑：`浏览器 --443--> nginx --127.0.0.1:8000--> uvicorn(app.main:app)`

## 已在 ECS 120.46.211.230 落地的内容

| 路径 | 说明 |
|---|---|
| `/etc/nginx/conf.d/skillwall.conf` | 本目录 `skillwall.conf` 的副本：80 → 301 跳 443，443 反代 8000 |
| `/etc/nginx/tls/skillwall.{crt,key}` | 自签证书，SAN `IP:120.46.211.230`，有效期 825 天，私钥 0600 |
| `/etc/nginx/nginx.conf.bak-skillwall` | 原始配置备份；默认 server 的 80 已改到 8099 以消除 `server_name` 冲突 |
| `/etc/systemd/system/skillwall.service.d/bind-loopback.conf` | 把 uvicorn `--host` 从 `0.0.0.0` 改为 `127.0.0.1`，8000 不再对外 |
| `/opt/skillwall/.env`（备份 `.env.bak-skillwall`） | `SKILLWALL_PUBLIC_BASE_URL=https://120.46.211.230` |

## 重放到另一台 ECS

```bash
dnf install -y nginx
mkdir -p /etc/nginx/tls
openssl req -x509 -newkey rsa:2048 -nodes -days 825 \
  -keyout /etc/nginx/tls/skillwall.key -out /etc/nginx/tls/skillwall.crt \
  -subj '/O=SkillWall/CN=<公网IP>' -addext 'subjectAltName=IP:<公网IP>'
chmod 600 /etc/nginx/tls/skillwall.key
scp deploy/nginx/skillwall.conf root@<公网IP>:/etc/nginx/conf.d/skillwall.conf
# 再把 nginx.conf 里默认 server 的 80 改到 8099，避免同名 server 冲突
nginx -t && systemctl enable --now nginx
```

## 验证

```bash
bash deploy/nginx/verify_https.sh    # 需先 scp 到 ECS，内部验证 healthz / 443 / 登录 / 审计
curl -k -I https://<公网IP>/         # 期望 200
curl -I  http://<公网IP>/            # 期望 301 -> https
```

## 已知限制

- 自签证书：浏览器首次访问需手动信任；换正式证书只需替换 `tls/` 下两个文件并 reload。
- 若安全组放行了 8000，现已无进程监听，等同关闭；仅在需要回退时才改回 Drop-in 中的 `--host 0.0.0.0`。