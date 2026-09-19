#!/usr/bin/env bash
# Sovereign AI SOC - Ubuntu 22.04/24.04 bootstrap. Run from the project root: bash scripts/setup_ubuntu.sh
set -euo pipefail

echo "[1/6] System packages"
sudo apt-get update
sudo apt-get install -y python3 python3-venv python3-pip git curl ufw sqlite3 ca-certificates

echo "[2/6] Docker (for Qdrant)"
if ! command -v docker >/dev/null; then
  curl -fsSL https://get.docker.com | sudo sh
  sudo usermod -aG docker "$USER"   # log out/in once for group membership
fi

echo "[3/6] Ollama (native, loopback only)"
command -v ollama >/dev/null || curl -fsSL https://ollama.com/install.sh | sh
sudo mkdir -p /etc/systemd/system/ollama.service.d
sudo tee /etc/systemd/system/ollama.service.d/override.conf >/dev/null <<'CONF'
[Service]
Environment="OLLAMA_HOST=127.0.0.1:11434"
Environment="OLLAMA_NUM_PARALLEL=4"
Environment="OLLAMA_MAX_LOADED_MODELS=2"
Environment="OLLAMA_KEEP_ALIVE=30m"
CONF
sudo systemctl daemon-reload
sudo systemctl enable --now ollama
sudo systemctl restart ollama

echo "[4/6] Pull models (needs internet ONCE; afterwards you can cut egress)"
ollama pull qwen2.5:14b        # Director (report writing / planning)  ~9 GB
ollama pull llama3.1:8b        # Specialists (fast structured votes)   ~5 GB
ollama pull nomic-embed-text   # Embeddings for semantic memory        ~0.3 GB

echo "[5/6] Python environment"
python3 -m venv .venv
# shellcheck disable=SC1091
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt

echo "[6/6] Local services + config"
[ -f .env ] || { cp .env.example .env; echo "Created .env - set SOC_CEO_PASSPHRASE and SOC_PROTECTED_IPS!"; }
mkdir -p var/qdrant
sudo docker compose up -d qdrant

cat <<'MSG'

Done. Next:
  source .venv/bin/activate
  python -m pytest -q                                          # offline test-suite (mock LLM)
  python -m soc.daemon --replay samples/events.jsonl           # terminal 1 (add --tail /var/log/auth.log for live logs)
  streamlit run dashboard/app.py --server.address 127.0.0.1    # terminal 2 -> http://127.0.0.1:8501

Optional hardening once models are pulled (deny ALL outbound traffic; loopback keeps working):
  sudo ufw default deny outgoing && sudo ufw allow out on lo && sudo ufw --force enable
MSG
