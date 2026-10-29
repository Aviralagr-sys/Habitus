#!/usr/bin/env bash
# One-shot backend deploy on a Docker host:  ./deploy/deploy.sh https://api.example.com
set -euo pipefail
cd "$(dirname "$0")/.."
python3 deploy/set_backend.py "$1"
python3 deploy/preflight.py
docker compose -f deploy/docker-compose.yml --env-file deploy/.env up -d --build
sleep 10; curl -fsS "$1/api/health" && echo && echo "backend up. Now: vercel --prod"
