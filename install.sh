#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT"
echo "==> Python venv"
if [[ ! -d .venv ]]; then
  uv venv .venv
fi
uv pip install --python .venv/bin/python -r requirements.txt
echo "==> PATH tools"
export PATH="/workspace/go/bin:/usr/local/bin:$PATH"
echo "nmap: $(command -v nmap || echo MISSING)"
echo "nuclei: $(command -v nuclei || echo MISSING)"
echo "httpx: $(command -v httpx || echo MISSING)"
echo "katana: $(command -v katana || echo MISSING)"
echo "nikto: $(command -v nikto || echo MISSING)"
echo "whatweb: $(command -v whatweb || echo MISSING)"
echo "testssl: $(command -v testssl.sh || echo MISSING)"
echo "cloudflared: $(command -v cloudflared || echo MISSING)"
if command -v nuclei >/dev/null; then
  echo "==> Nuclei templates update"
  nuclei -update-templates -silent || true
fi
chmod +x start.sh scripts/tunnel.sh install.sh
mkdir -p data reports logs
echo "Готово. Запуск: ./start.sh && ./scripts/tunnel.sh"
