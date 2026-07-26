<div align="center">

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:1a1a2e,100:0f3460&height=200&section=header&text=Lumina%20Shield&fontSize=46&fontColor=ffffff&animation=fadeIn&fontAlignY=38&desc=AI-Powered%20Misinformation%20Detection%20%26%20Cyber%20Forensics%20Platform&descAlignY=58&descSize=15" width="100%" />

<img src="https://img.shields.io/badge/Python-3776AB?style=for-the-badge&logo=python&logoColor=white" />
<img src="https://img.shields.io/badge/Streamlit-FF4B4B?style=for-the-badge&logo=streamlit&logoColor=white" />
<img src="https://img.shields.io/badge/Gemini_2.0-4285F4?style=for-the-badge&logo=google&logoColor=white" />
<img src="https://img.shields.io/badge/Groq_Llama_3.3-orange?style=for-the-badge" />
<img src="https://img.shields.io/badge/scikit--learn-F7931E?style=for-the-badge&logo=scikitlearn&logoColor=white" />

<br/><br/>

<i>Detect fake news, phishing scams, manipulated content, and malicious URLs — with multilingual support,<br/>real-time threat intelligence, and an AI-powered email phishing scanner trained on 18,650 real-world samples.</i>

</div>

<br/>

<div align="center">

<img src="https://img.shields.io/badge/agents-9_specialized-2ea44f?style=flat-square" />
<img src="https://img.shields.io/badge/intel_sources-30%2B-blue?style=flat-square" />
<img src="https://img.shields.io/badge/languages-EN·UR·AR·ES-critical?style=flat-square" />
<img src="https://img.shields.io/badge/license-MIT-yellow?style=flat-square" />

</div>

<br/>

<div align="center">

<h2>🛰️ Overview</h2>

</div>

Lumina Shield is a multi-agent AI platform that analyzes viral messages, suspicious URLs, and social media content to detect misinformation, phishing campaigns, and manipulation tactics. It combines large language model reasoning with real-time threat intelligence feeds and a multi-layer verification pipeline.

Built for a global audience — supports **English, Urdu (Roman & Nastaliq), Spanish, Arabic**, and extends to any language Gemini understands.

<br/>

<table>
<tr><th align="left">Problem</th><th align="left">Lumina Shield's Approach</th></tr>
<tr><td>Viral fake news (WhatsApp, Telegram, social media)</td><td>AI decomposition into verifiable claims + LLM fact-checking</td></tr>
<tr><td>Phishing / scam URLs</td><td>12+ concurrent enrichment checks (VirusTotal, AbuseIPDB, WHOIS, DNS, SSL)</td></tr>
<tr><td>Phishing emails</td><td>RAG index of 18,650 labeled emails + LLM classifier, forensics & campaign fingerprint</td></tr>
<tr><td>Manipulation tactics in content</td><td>Pattern detection: urgency, fear, fake authority, suppression, social proof</td></tr>
<tr><td>Multilingual misinformation</td><td>Automatic language detection, transliteration, localized verdicts</td></tr>
<tr><td>Domain impersonation</td><td>Typosquatting detection, domain age checks, DNS genealogy graphs</td></tr>
</table>

<br/>

<div align="center">

<h2>✨ Key Features</h2>

</div>

<table>
<tr>
<td width="50%" valign="top">

**🔍 Multi-Layer Fact Checking**
<br/>5-layer verification pipeline from whitelist matching to LLM knowledge fallback

**📧 Email Phishing Scanner**
<br/>LLM + RAG classifier trained on 18,650 real phishing emails; 4 analysis features

**🦠 IOC Enrichment**
<br/>Async parallel enrichment of IPs, domains, hashes, and emails via 30+ sources

**🧠 Manipulation Detection**
<br/>Identifies 6 psychological tactics — urgency, fear, fake authority, suppression, religious framing, social proof

</td>
<td width="50%" valign="top">

**🗺️ Domain Genealogy**
<br/>Interactive network graph of DNS records, subdomains, registrar, typosquatting neighbors

**🔬 Deep Mode**
<br/>Full OSINT pivot, passive DNS, BGP/ASN intel, threat actor profiling, MITRE ATT&CK mapping, kill-chain reconstruction, YARA/Snort forge

**🌍 Community Intel**
<br/>Geographic heatmap, trending campaigns, shared deduplicated verdict feed with upvotes

**📄 Branded PDF Reports**
<br/>Forensic reports with shareable PNG verdict cards and QR codes

</td>
</tr>
</table>

<br/>

<div align="center">

<h2>🗂️ App Tabs</h2>

</div>

<table>
<tr>
<td width="33%" valign="top" align="center">

**🌍**
<br/>
**Basic Mode**

Paste a message, URL, screenshot, or voice note. 5-layer fact-check pipeline returns a plain-language verdict, manipulation tactics, and multilingual output. Includes a dedicated **📧 Email Phishing** sub-mode.

</td>
<td width="33%" valign="top" align="center">

**🔍**
<br/>
**Cyber Analyst**

Basic/Deep toggle. **Basic** = rapid VirusTotal + IOC scan with AI executive summary. **Deep** = full OSINT — passive DNS, ASN/Shodan pivot, threat-actor profiling, kill-chain reconstruction, YARA/Snort forge.

</td>
<td width="33%" valign="top" align="center">

**📊**
<br/>
**Global Dashboard**

Folium heatmap of misinformation density, Plotly trend charts by verdict, and a filterable/sortable community intelligence feed.

</td>
</tr>
</table>

<br/>

<div align="center">

<h2>📧 Email Phishing Scanner</h2>

</div>

A dedicated mode inside Basic Mode — paste a raw email (headers + body) and it runs four sequential analyses:

| # | Feature | What it does |
|---|---|---|
| 1 | 🎯 **AI Email Classifier (LLM + RAG)** | TF-IDF RAG index over 18,650 labeled emails; retrieves top-6 similar examples, then Groq `llama-3.3-70b-versatile` returns verdict, confidence, risk level, red flags & safe signals |
| 2 | 🧬 **Phishing DNA: Campaign Fingerprint** | Matches against 12 worldwide phishing archetypes (Credential Harvesting, BEC, Romance Scam, etc.) with campaign name, tactics, target profile, and region |
| 3 | 🔬 **Header & Link Forensics** | From/Reply-To mismatch detection, sender trust score, URL suspicion scoring, 20+ phishing keyword hits |
| 4 | 🛡️ **Personalised Safety Report** | Attacker's goal, consequences of compliance, action steps, and a ready-to-forward WhatsApp warning in the email's own language |

<p align="center"><sub>⚙️ Primary inference: Groq <code>llama-3.3-70b-versatile</code> · Fallback: Gemini <code>gemini-2.0-flash</code></sub></p>

<br/>

<div align="center">

<h2>🏗️ Architecture</h2>

</div>

```
Viral Message / URL
        │
        ▼
┌───────────────┐
│  Translator   │  Language detection, transliteration, IOC extraction
└───────┬───────┘
        │
        ▼
┌───────────────┐
│  Decomposer   │  Extract claims, CTAs, entities, dates, locations (Gemini)
└───────┬───────┘
        │
   ┌────┴────┐
   │         │
   ▼         ▼
┌──────────────────┐   ┌──────────────────────┐
│ Misinfo          │   │ Threat Investigator   │
│ Investigator     │   │ (12 async tasks)      │
│ (5-layer check)  │   │ VT · WHOIS · DNS      │
│                  │   │ AbuseIPDB · OTX · SSL │
└────────┬─────────┘   └──────────┬───────────┘
         │                        │
         └──────────┬─────────────┘
                    │
                    ▼
         ┌──────────────────┐
         │ Tactic Analyser  │  6 manipulation patterns
         └────────┬─────────┘
                  │
                  ▼
         ┌──────────────────┐
         │    Narrator      │  Persona-specific output cards
         └────────┬─────────┘
                  │
        ┌─────────┼──────────────┐
        ▼         ▼              ▼
   Citizen    Cyber Card    Researcher /
    Card      (Basic)       Deep Mode
                             (OSINT + ATT&CK
                             + Kill Chain
                             + YARA/Snort)
```

<br/>

<div align="center">

<h2>🧠 Agent System</h2>

</div>

Nine specialized agents operate in a coordinated pipeline:

| # | Agent | Responsibility |
|---|---|---|
| 1 | **Translator** | Language detection, transliteration of non-Latin scripts, IOC extraction from raw text |
| 2 | **Decomposer** | Gemini-structured breakdown into claims, CTAs, and metadata (entities, dates, amounts) |
| 3 | **Misinfo Investigator** | 5-layer verification — whitelist → structural red-flags → similarity scoring → domain age → LLM fallback |
| 4 | **Threat Investigator** | 12 concurrent enrichment tasks (VT, AbuseIPDB, OTX, WHOIS, passive DNS, SSL, geo/ASN, Shodan, PhishTank, URLhaus, URLScan, crt.sh) + threat-actor profiling, kill-chain reconstruction, YARA/Snort generation |
| 5 | **Tactic Analyser** | Detects 6 manipulation patterns — URGENCY, FEAR, FAKE_AUTHORITY, SUPPRESSION, RELIGIOUS_FRAMING, SOCIAL_PROOF |
| 6 | **Narrator** | Renders persona-specific output cards — Citizen, Cyber, Researcher |
| 7 | **Cartographer** | Builds the interactive domain genealogy graph (DNS, subdomains, registrar, typosquatting) via Pyvis/NetworkX |
| 8 | **Searcher** | Two-pass web verification — Gemini grounded search → Groq structures the verdict |
| 9 | **Email Phishing Agent** | TF-IDF RAG index (20k features) + classification, campaign fingerprinting, forensics, safety report generation |

<br/>

<div align="center">

<h2>🌐 Threat Intelligence Integrations</h2>

</div>

<table>
<tr>
<td width="50%" valign="top">

**Paid / API-Keyed**

| Service | Provides |
|---|---|
| VirusTotal | Vendor detections, category |
| AbuseIPDB | IP abuse confidence score |
| AlienVault OTX | Threat pulses, malware families |
| URLScan.io | Live screenshot, DOM snapshot |
| Google Safe Browsing | Malware/phishing classification |
| Shodan | Open ports, banners, CVEs |

</td>
<td width="50%" valign="top">

**Free / No Auth**

| Service | Provides |
|---|---|
| WHOIS | Registrar, creation/expiry |
| dnspython | A/AAAA/MX/NS/TXT/CNAME/SOA |
| crt.sh | Subdomain discovery |
| ThreatFox / URLhaus | Malware C2s, distribution URLs |
| PhishTank | Crowdsourced phishing URLs |
| CIRCL PDNS · BGPView | Passive DNS, ASN intel |

</td>
</tr>
</table>

<br/>

<div align="center">

<h2>⚖️ Verdict System</h2>

</div>

<table>
<tr>
<td width="55%" valign="top">

**Final Verdicts**

| Verdict | Meaning |
|---|---|
| ✅ TRUE | Accurate, safe to share |
| ❌ FALSE | Fabricated content |
| 🚫 FAKE | Fraudulent / scam site |
| ⚠️ SCAM | Real scheme, fake official link |
| 🔶 MANIPULATED | True facts, deceptive framing |
| 🔀 MIXTURE | Mix of true and false claims |

</td>
<td width="45%" valign="top">

**Risk Score (0–10)**

| Score | Severity |
|---|---|
| 0–2 | 🟢 LOW |
| 3–5 | 🟡 MEDIUM |
| 6–7 | 🔴 HIGH |
| 8–10 | 🚨 CRITICAL |

<sub>Derived from URL red-flags, domain age, VT detections, AbuseIPDB score, and trusted-domain similarity.</sub>

</td>
</tr>
</table>

<br/>

<div align="center">

<h2>⚙️ Getting Started</h2>

</div>

**Prerequisites:** Python 3.10+, a Groq API key (primary LLM), a Gemini API key (fallback + search grounding). Everything else is optional.

```bash
# Clone & set up environment
git clone https://github.com/your-username/lumina-shield.git
cd lumina-shield
python -m venv venv
source venv/bin/activate      # Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt
```

**Configure `.env`:**

```env
# ── Required ──────────────────────────────────────────────────────────────────
GROQ_API_KEY=your_groq_api_key
GEMINI_API_KEY=your_google_gemini_api_key

# ── Threat Intelligence (optional but recommended) ────────────────────────────
VIRUSTOTAL_API_KEYS=["your_vt_key_1", "your_vt_key_2"]
ABUSEIPDB_API_KEY=your_abuseipdb_key
ALIENVAULT_OTX_API_KEYS=["your_otx_key"]
URLSCAN_API_KEY=your_urlscan_key
SAFE_BROWSING_API_KEY=your_google_safe_browsing_key
SHODAN_API_KEY=your_shodan_key

# ── Feature Flags ─────────────────────────────────────────────────────────────
ENABLE_VIRUSTOTAL=true
ENABLE_WHOIS=true
ENABLE_ABUSEIPDB=true
ENABLE_ALIENVAULT_OTX=true
LOG_LEVEL=INFO
```

<sub>💡 Multiple API keys can be passed as JSON arrays for automatic rotation under rate limits.</sub>

**Run it:**

```bash
streamlit run app.py
```

Available at `http://localhost:8501`.

<br/>

<div align="center">

<h2>🗂️ Project Structure</h2>

</div>

```
lumina-shield/
│
├── app.py                        Streamlit application entry point
├── requirements.txt
│
├── agents/                       9 specialized AI agents
│   ├── translator.py
│   ├── decomposer.py
│   ├── misinfo_investigator.py
│   ├── threat_investigator.py
│   ├── tactic_analyser.py
│   ├── narrator.py
│   ├── cartographer.py
│   ├── searcher.py
│   └── email_phishing_agent.py
│
├── utils/
│   ├── api_clients.py            HTTP client wrappers for all integrations
│   ├── cache.py                  In-memory cache utilities
│   ├── disk_cache.py             Persistent namespace-based cache
│   └── report_generator.py       PDF reports — basic forensic + deep intelligence
│
├── data/
│   ├── db.py                     SQLite schema & operations
│   ├── source_whitelist.json     Curated trusted global source list
│   └── email_csv/
│       └── Phishing_Email.csv    18,650-email RAG training corpus
│
├── lib/                          Bundled frontend libs (vis-network, Tom Select)
│
└── scripts/                      Developer utility scripts
```

<br/>

<div align="center">

<h2>🎭 Persona Modes</h2>

</div>

| Persona | Audience | Output |
|---|---|---|
| **Citizen** | General public | Plain-language verdict, WhatsApp-ready reply, action guide |
| **Cyber** | Security analysts | Risk score, severity badge, IOC table, WHOIS/SSL details |
| **Researcher** | Journalists / academics | Domain genealogy graph, campaign archetype, PDF report |

<br/>

<div align="center">

<h2>🛠️ Tech Stack</h2>

</div>

| Category | Technology |
|---|---|
| UI Framework | Streamlit |
| Primary LLM | Groq — Llama 3.3 70B Versatile |
| Fallback LLM | Google Gemini 2.0 Flash |
| RAG / ML | scikit-learn TF-IDF (20k features) |
| Database | SQLite |
| Async Execution | Python `asyncio` + `concurrent.futures` |
| Graph Visualization | NetworkX + Pyvis + vis-network.js |
| Map / Data Viz | Folium, Plotly |
| PDF Generation | ReportLab |
| Image / QR | Pillow, qrcode |
| Web Scraping | requests + BeautifulSoup4 |
| DNS Resolution | dnspython |

<br/>

<div align="center">

<h2>🤝 Contributing</h2>

</div>

Contributions are welcome — please open an issue first to discuss significant changes.

1. Fork the repository
2. Create a feature branch: `git checkout -b feature/your-feature`
3. Commit your changes: `git commit -m "feat: add your feature"`
4. Push and open a Pull Request

<br/>

<div align="center">

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:0f3460,100:1a1a2e&height=100&section=footer" width="100%" />

**Lumina Shield** © 2026 · AI-Powered Misinformation Defense<br/>Built to protect communities from digital deception.

</div>
