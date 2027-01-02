#!/usr/bin/env bash
# Starts or removes the two outdated servers used in docs/samples/.
# They are vulnerable on purpose and get addresses on a Docker network only;
# no port is published. Remove them when you are done.
set -euo pipefail
cd "$(dirname "$0")"
net=auditlight-lab
case "${1:-}" in
up)
  work=$(mktemp -d)
  trap 'rm -r "$work"' EXIT
  openssl req -x509 -newkey rsa:2048 -nodes -days 20 -subj "/CN=auditlight-lab" \
    -keyout "$work/lab.key" -out "$work/lab.crt" 2>/dev/null
  docker network create --subnet 172.31.250.0/24 "$net" >/dev/null
  docker run -d --name auditlight-lab-httpd --network "$net" --ip 172.31.250.10 httpd:2.4.50 >/dev/null
  docker create --name auditlight-lab-nginx --network "$net" --ip 172.31.250.20 nginx:1.10.3 >/dev/null
  docker cp "$work" auditlight-lab-nginx:/etc/nginx/lab >/dev/null
  docker cp nginx-old-tls.conf auditlight-lab-nginx:/etc/nginx/conf.d/default.conf >/dev/null
  docker start auditlight-lab-nginx >/dev/null
  echo "Targets: 172.31.250.10 (Apache httpd 2.4.50) and 172.31.250.20 (nginx 1.10.3)"
  ;;
down)
  docker rm -f auditlight-lab-httpd auditlight-lab-nginx
  docker network rm "$net"
  ;;
*)
  echo "usage: $0 up|down" >&2
  exit 2
  ;;
esac
