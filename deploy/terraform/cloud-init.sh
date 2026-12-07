#!/bin/bash
# cloud-init：安装 Docker（承载 SkillWall 非 root 容器）与 Nginx（TLS 反代）
# 兼容 EulerOS / CentOS / Ubuntu；安装失败不阻塞实例启动，便于 SSH 手动补装。
set -uo pipefail

echo "[skillwall] start cloud-init"

# 1U2G 机型构建镜像时 pip 安装可能触顶内存，先挂 2G swap 兜底
if [ ! -f /swapfile ]; then
  fallocate -l 2G /swapfile 2>/dev/null || dd if=/dev/zero of=/swapfile bs=1M count=2048 2>/dev/null
  chmod 600 /swapfile 2>/dev/null
  mkswap /swapfile >/dev/null 2>&1 && swapon /swapfile >/dev/null 2>&1 || true
  grep -q '^/swapfile' /etc/fstab 2>/dev/null || echo '/swapfile none swap sw 0 0' >> /etc/fstab
fi

if command -v dnf >/dev/null 2>&1; then
  dnf install -y docker git nginx >/dev/null 2>&1 \
    || dnf install -y docker-engine git nginx >/dev/null 2>&1 \
    || echo "[skillwall] dnf install fallback needed"
  systemctl enable --now docker >/dev/null 2>&1 || true
  systemctl enable --now nginx  >/dev/null 2>&1 || true
elif command -v yum >/dev/null 2>&1; then
  yum install -y docker git nginx >/dev/null 2>&1 \
    || yum install -y docker-engine git nginx >/dev/null 2>&1 \
    || echo "[skillwall] yum install fallback needed"
  systemctl enable --now docker >/dev/null 2>&1 || true
  systemctl enable --now nginx  >/dev/null 2>&1 || true
else
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -y >/dev/null 2>&1 || true
  apt-get install -y docker.io git nginx >/dev/null 2>&1 \
    || echo "[skillwall] apt install fallback needed"
  systemctl enable --now docker >/dev/null 2>&1 || true
  systemctl enable --now nginx  >/dev/null 2>&1 || true
fi

mkdir -p /opt/skillwall
echo "[skillwall] cloud-init done"