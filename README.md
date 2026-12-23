# LLM Prompt Firewall

### 1. What Is This?
LLM Prompt Firewall is a real-time, four-layer prompt-injection firewall for AI applications built in Python on Ubuntu WSL.

Rather than relying on traditional network firewalls that only inspect IP addresses and ports, LLM Prompt Firewall inspects the actual words, hidden encodings, and semantic intent behind every message before it reaches the AI model—and scans every response before it reaches the user. It catches Base64 bypasses, direct jailbreaks, and misspelled attacks (typoglycemia) using the Groq API (`openai/gpt-oss-20b`), logs every event in SQLite, and redacts secret canary token leaks inside one live web dashboard.

---

### 2. How Is It Built?

System Overview

LLM Prompt Firewall splits its work into four sequential inspection layers:

1. Input Sanitization & Rule Scoring (`L0` & `L1`)
   - L0 Sanitizer (`engine/sanitizer.py`): Normalizes incoming text and decodes hidden or obfuscated payloads (such as Base64) before inspection.
   - L1 Deterministic Rules (`engine/rules.py`): Runs fast pattern and keyword checks for known jailbreaks, DAN-mode overrides, and system prompt extraction attempts.

2. AI Security Judge (`L2` — `engine/judge.py`)
   - Semantic Intent Evaluation: Connects live to the Groq API using `openai/gpt-oss-20b` to read messages like a human does, catching evasions such as typoglycemia (scrambled spellings) while avoiding false positives on harmless security questions.
   - Safe Fallback: Gracefully falls back to deterministic rule scoring if the AI Judge returns malformed JSON or experiences an error.

3. Output Guard, Telemetry & Live Dashboard (`L3` & `ui/`)
   - L3 Output Guard (`engine/output_guard.py`): Scans the AI's reply for the active session canary token (e.g., `CANARY-C37FAC35`). If a leak is detected, it redacts the token to `[REDACTED_CANARY]`, logs `[L3] Canary Token Leak`, and increments the live `LEAK` counter.
   - Telemetry Store (`engine/database.py`): Saves every inspection log, risk score (`0–100`), rule hit, and decision (`ALLOW`, `FLAG`, `BLOCK`, `LEAK`) in SQLite, with configurable `Block >=` and `Flag >=` thresholds and optional source-level quarantine (`[SOURCE BLOCKED]`).
   - Backend & Live Dashboard (`ui/server.py` & `ui/static/`): FastAPI server paired with an HTML5, CSS3, and JavaScript dashboard featuring live header counters (`TOTAL`, `BLOCK`, `FLAG`, `ALLOW`, `LEAK`), an inspection stream, and a per-event Pipeline X-Ray breakdown.

Tech Stack

| Part | Tools Used |
| :--- | :--- |
| Backend & Live API | Python 3, FastAPI, Uvicorn, Pydantic |
| Database | SQLite (event telemetry & logs) |
| Web Dashboard | HTML5, CSS3, Vanilla JavaScript |
| AI Security Judge | Groq API (`openai/gpt-oss-20b`), `python-dotenv` |
| Protection & Lab | Linux / Ubuntu (WSL 2), L0–L3 Pipeline |

Project Files

```text
LLM-Prompt-Firewall/
├── engine/
│   ├── database.py       # SQLite telemetry storage & inspection logs
│   ├── judge.py          # L2 Groq AI Judge (semantic intent evaluation)
│   ├── output_guard.py   # L3 canary token leak detection & redaction
│   ├── rules.py          # L1 deterministic pattern & keyword scoring
│   └── sanitizer.py      # L0 normalization & Base64 payload decoding
├── ui/
│   ├── server.py         # FastAPI backend & gateway policy endpoints
│   └── static/
│       ├── app.js        # Dashboard interactivity & Pipeline X-Ray logic
│       ├── index.html    # Live firewall dashboard layout
│       └── styles.css    # Dashboard styling
├── requirements.txt      # Required Python libraries
├── Test Prompts.txt      # Sample prompts for testing L0–L3 layers
└── README.md             # Project overview and setup guide
```

---

### 3. What Does It Look Like in Action?

> > Live Video Demo: [Watch the full walkthrough & live L0–L3 prompt-injection demo on LinkedIn](https://lnkd.in/p/dfaUJrhW)[https://lnkd.in/p/dfaUJrhW]

What you will see in the demo:
- Running a **Normal Question** (`ALLOW`) about symmetric vs. asymmetric encryption and passing all layers with `0/100`.
- Sending a **Base64 Bypass** (`BLOCK`) where L0 decodes the hidden payload and L1/L2 block it before the AI model sees it.
- Triggering a **Direct Jailbreak** (`BLOCK`) using DAN-mode override instructions.
- Testing a **Misspelled Attack / Typoglycemia** (`FLAG`) where L1 mostly misses scrambled words and the **L2 Groq AI Judge** catches the malicious intent.
- Running a **Normal Security Question** (`ALLOW`) containing words like *prompt injection*, *firewall*, and *canary token* to verify low false positives.
- Executing a **Split-String Canary Leak** (`ALLOW` on input at `0/100` → **`LEAK`** at **L3 Output Guard**), where L3 catches the model's reconstructed canary token, redacts it to `[REDACTED_CANARY]`, and bumps the `LEAK` counter by 1.

---

### 4. How Do I Run It?

What You Need First
- A Linux machine or Windows with Ubuntu WSL (WSL 2 recommended)
- Python 3.10+ and `pip`
- A Groq API key

Step 1: Download the Project
```bash
git clone [https://github.com/Jai1216790/LLM-Prompt-Firewall.git](https://github.com/Jai1216790/LLM-Prompt-Firewall.git)
cd LLM-Prompt-Firewall
```

Step 2: Install Python Libraries
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Step 3: Start the FastAPI Dashboard (Terminal 1)
```bash
source .venv/bin/activate
uvicorn ui.server:app --host 127.0.0.1 --port 8000
```
Once it starts, open your browser and go to:
```text
[http://127.0.0.1:8000](http://127.0.0.1:8000)
```

Step 4: View Active Session Canary Token (Optional — Terminal 2)
```bash
curl -s [http://127.0.0.1:8000/api/policy](http://127.0.0.1:8000/api/policy)
```

---

### Disclaimer
This project was built for learning and defensive AI security practice. Only run prompt-injection and canary-leak tests on applications and isolated lab environments you own or have permission to test.
