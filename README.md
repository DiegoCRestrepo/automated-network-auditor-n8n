# automated-network-auditor-n8n
# 🛡️ Automated Attack Surface & Port Monitor (Nmap + Python + n8n)

An automated security auditing pipeline built on **Linux (CachyOS)** that scans authorized targets using **Nmap**, parses network changes with **Python**, and triggers real-time AI-analyzed alerts via **n8n** webhooks.

---

## 🏗️ Architecture & Workflow

1. **Scheduled Scan (Python + Nmap):** A Python wrapper executes `nmap` service and port discovery scans on defined targets.
2. **Diff & Parsing:** The script compares current open ports/services against a baseline JSON state to detect unexpected exposure.
3. **Webhook Trigger (n8n):** When anomalies are detected, Python sends a structured JSON payload to an **n8n** webhook.
4. **AI Triage & Alerting:** n8n processes the scan data through an LLM node to summarize security risks and dispatches an instant alert via Telegram/Email.

---

## 🛠️ Tech Stack

* **OS Environment:** CachyOS (Arch Linux)
* **Scripting & Scanning:** Python 3.12+, `python-nmap`, `requests`
* **Automation & Orchestration:** n8n (Self-hosted via Docker)
* **Frontend Dashboard (Optional):** React.js

---

## 🚀 Installation & Setup (CachyOS / Arch Linux)

### 1. Install System Dependencies
Update your system and install `nmap`, `python`, and `docker` using `pacman`:

```bash
sudo pacman -Syu nmap python python-pip docker docker-compose
sudo systemctl enable --now docker
```

### 2. Clone the Repository & Configure Python Environment
```bash
git clone https://github.com
cd automated-network-auditor-n8n

python -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

### 3. Import the n8n Workflow
1. Start your local n8n instance (`docker compose up -d`).
2. Open n8n at `http://localhost:5678`.
3. Import the workflow file located at `/n8n-workflows/security-alert-workflow.json`.
4. Copy the generated **Webhook URL** and paste it into your `.env` file.

### 4. Configure Environment Variables
Create a `.env` file in the root directory:
```env
TARGET_HOST=192.168.1.1
N8N_WEBHOOK_URL=http://localhost:5678/webhook/nmap-alert
```

### 5. Run the Scanner
```bash
python scanner.py
```

---

## 📸 Screenshots & Workflow Preview
> *[Add a screenshot of your n8n node flow and terminal output here]*

---

## ⚠️ Legal Disclaimer
This tool is intended strictly for educational purposes and authorized security auditing on networks you own or have explicit permission to test.

---

## 👨‍💻 Author
**Diego Andrés Carmona Restrepo**  
* **GitHub:** [@DiegoCRestrepo](https://github.com/DiegoCRestrepo)
* **LinkedIn:** [Diego Carmona](https://www.linkedin.com/in/diego-andres-c-085b24125/)
