#!/bin/bash
# SkillWall ECS 运维脚本：start | stop | status
# 只控制 ECS 上的应用层；云资源计费（RDS/DCS/EIP）需在华为云控制台操作。
set -u
APP=skillwall
U=/opt/skillwall

case "${1:-status}" in
  stop)
    echo "[1/3] 停止 nginx（关闭 80/443 入口）"
    systemctl stop nginx
    echo "[2/3] 停止应用（127.0.0.1:8000）"
    systemctl stop "$APP"
    sleep 1
    echo "[3/3] 检查残留监听"
    if ss -lntp | grep -qE ':8000|:443|:80 '; then
      ss -lntp | grep -E ':8000|:443|:80 '
      echo "WARN: 仍有端口在监听"
      exit 1
    fi
    echo "OK: 应用已停，外网入口已关闭"
    echo "提醒: 此操作不改变计费。RDS 需在控制台「停止实例」，DCS 关机电量照收、只能删除。"
    ;;
  start)
    echo "[1/3] 启动应用"
    systemctl start "$APP"
    for i in $(seq 1 30); do
      curl -fsS --max-time 2 http://127.0.0.1:8000/healthz >/dev/null 2>&1 && break
      sleep 1
    done
    echo -n "  healthz: "; curl -s --max-time 5 http://127.0.0.1:8000/healthz || echo FAIL
    echo "[2/3] 启动 nginx"
    systemctl start nginx
    sleep 1
    echo "[3/3] 自检"
    for p in / /healthz /app.js; do
      printf "  %-8s -> %s\n" "$p" "$(curl -sk -o /dev/null -w '%{http_code}' "https://127.0.0.1$p")"
    done
    curl -sI http://127.0.0.1/ | head -1
    ;;
  status)
    echo "app:   $(systemctl is-active "$APP") / $(systemctl is-enabled "$APP" 2>/dev/null)"
    echo "nginx: $(systemctl is-active nginx) / $(systemctl is-enabled nginx 2>/dev/null)"
    ss -lntp | grep -E ':8000|:443|:80 ' || echo "（无监听）"
    echo -n "healthz: "; curl -s --max-time 5 http://127.0.0.1:8000/healthz || echo "（应用未运行）"
    echo
    echo "计费提醒: ECS 计算≈0.06/h, EVS≈0.02/h, RDS≈0.40/h, DCS 关机电量照收, MaaS 按 Token"
    ;;
  *)
    echo "用法: $0 {start|stop|status}"; exit 2
    ;;
esac