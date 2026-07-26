"""Cyber Analyst tab — Basic (rapid scan) and Deep (full OSINT) modes.

Split out of the old app.py monolith. Owns IOC scanning, VirusTotal /
AlienVault / Shodan enrichment display, threat-actor profiling, kill-chain
reconstruction, and YARA/Snort rule generation.
"""
from datetime import datetime

import streamlit as st

from agents.threat_investigator import investigate_threat, normalize_investigation_input, investigate_threat_cached
from agents.narrator import generate_cyber_card, generate_researcher_card
from agents.cartographer import build_genealogy_graph
from utils.cache import get_cached_result, submission_hash
from utils.report_generator import generate_deep_pdf


def get_mock_threat_result(url):
    """Canned response used when Demo Mode is on, to bypass live API calls."""
    return {
        "ips": ["192.168.1.100", "10.0.0.5"],
        "domains": [url.split("/")[2] if "://" in url else url, "malicious-cdn.net"],
        "hashes": ["e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"],
        "emails": ["admin@phishing.com"],
        "risk_score": 9.5,
        "details": {
            "whois": {"registrar": "Namecheap", "creation_date": "2024-01-01"},
            "domain_age_days": 15,
            "phishtank": "known phishing",
            "safe_browsing": "flagged",
            "abuseipdb": {"abuseConfidenceScore": 100}
        },
        "vt_vendors": {
            "Kaspersky": {"category": "malicious", "result": "phishing"},
            "BitDefender": {"category": "malicious", "result": "malware"}
        },
        "vt_categories": {"Forcepoint ThreatSeeker": "phishing"},
        "vt_reputation": -50,
        "vt_stats": {"malicious": 15, "suspicious": 5, "harmless": 60, "undetected": 10},
        "geo": {"country": "Russia", "city": "Moscow", "isp": "BadHost LLC"},
        "tech_stack": {"server": "nginx", "powered_by": "PHP", "security_headers": []},
        "dns_records": {"A": ["192.168.1.100"], "MX": ["10 mail.phishing.com"]},
        "threatfox": [{"ioc_value": "192.168.1.100", "threat_type": "botnet_cc"}],
        "dom_heuristics": "Detected highly obfuscated JavaScript and a hidden iframe loading an external credential-harvesting form from a suspicious Russian IP. This is a severe Zero-Day phishing heuristic.",
        "redirect_chain": [url, "http://bit.ly/3xyz22", "http://compromised-site.com/redirect", "http://attacker-login.ru/fb/login.php"],
        "subdomains": ["login." + (url.split("/")[2] if "://" in url else url)]
    }


def _cyber_ai_session_key(target: str) -> str:
    return f"cyber_ai_{submission_hash(target)}"


def _restore_cached_cyber_result(target: str) -> dict | None:
    try:
        from utils.disk_cache import cache_get

        restored = cache_get("investigate_threat", target)
    except Exception:
        return None

    if restored is not None:
        restored["_from_cache"] = True
    return restored


def _generate_cyber_ai_payload(target: str, result: dict) -> dict:
    from agents.threat_investigator import generate_threat_summary, generate_narrative_intelligence

    try:
        narrative_result = generate_narrative_intelligence(target, result)
    except Exception:
        narrative_result = {}

    try:
        summary_result = generate_threat_summary(target, result, narrative_hint=narrative_result)
    except Exception:
        summary_result = "AI summary unavailable."

    payload = {
        "summary": summary_result,
        "narrative": narrative_result,
    }

    try:
        from utils.disk_cache import cache_set

        cache_set("cyber_ai", payload, 3600 * 12, target)
    except Exception:
        pass

    return payload


def _render_cyber_basic_mode():
    st.markdown("""
    <div class='info-card'>
        <div class='ls-section-header' style='margin:0 0 0.3rem;'>
            <div class='icon-box'>🔬</div>
            <span>Cyber Analyst — Basic Mode</span>
        </div>
        <p style='margin:0; color:#7a7268; font-size:0.88rem;'>
            Submit any URL, domain, IP address, or file hash for multi-engine enrichment:
            multi-source intelligence feeds, domain & network analysis, passive DNS, SSL analysis, and AI threat profiling.
        </p>
    </div>
    """, unsafe_allow_html=True)
    url = st.session_state.get("cyber_input", "")
    cyber_target = normalize_investigation_input(url, {"url", "domain", "ip", "hash"}) if url.strip() else None

    if "cyber_result" not in st.session_state and cyber_target and cyber_target["value"]:
        restored_result = _restore_cached_cyber_result(cyber_target["value"])
        if restored_result is not None:
            st.session_state.cyber_result = restored_result
            st.session_state.cyber_target = cyber_target["value"]
            st.session_state.cyber_last_scan_notice = {
                "from_cache": True,
            }
            st.rerun()

    if "cyber_result" not in st.session_state:
        url = st.text_input("🎯 Target — URL, domain, IP, or file hash", key="cyber_input",
                            placeholder="e.g. malware-site.ru · 192.168.1.1 · d41d8cd98f00b204e9800998ecf8427e")
        cyber_target = normalize_investigation_input(url, {"url", "domain", "ip", "hash"}) if url.strip() else None
        if cyber_target and cyber_target["extracted"]:
            st.info(cyber_target["message"])

        if st.button("🔍 Run Investigation", key="cyber_btn"):
            if not url.strip():
                st.warning("⚠️ Please enter a URL, domain, IP, or file hash first.")
            elif not cyber_target or not cyber_target["value"]:
                st.warning(cyber_target["message"] if cyber_target else "No valid target found.")
            else:
                target_value = cyber_target["value"]
                target_kind = cyber_target["kind"]

                _progress = st.progress(0, text="Initializing threat scan…")
                _status = st.empty()
                _steps_ca = [
                    "Initializing multi-engine threat scan",
                    "Querying global threat intelligence",
                    "Cross-referencing reputation databases",
                    "Mapping network topology & IP data",
                    "Enriching with network intelligence",
                    "Gathering passive DNS & subdomain data",
                    "Running AI-powered forensic analysis",
                ]
                def _ca_step(n, total=7, label=""):
                    step_idx = min(n, len(_steps_ca) - 1)
                    frac = min(1.0, n / len(_steps_ca))
                    _progress.progress(frac, text=_steps_ca[step_idx])
                    items = "".join([
                        "<li class='ls-step done'>✅ " + s + "</li>" if i < n
                        else "<li class='ls-step running'>⏳ " + s + "</li>" if i == n
                        else "<li class='ls-step pending'>○ " + s + "</li>"
                        for i, s in enumerate(_steps_ca)
                    ])
                    _status.markdown("<div class='info-card' style='padding:0.9rem 1.2rem;margin:0;'><ul class='ls-steps'>" + items + "</ul></div>", unsafe_allow_html=True)

                _ca_step(0)
                try:
                    if st.session_state.get('demo_mode'):
                        result = get_mock_threat_result(target_value)
                        _ca_step(len(_steps_ca))
                    else:
                        result = investigate_threat_cached(
                            file_hash=target_value if target_kind == "hash" else None,
                            url=target_value if target_kind != "hash" else None,
                            progress_callback=_ca_step,
                        )
                except Exception as _inv_err:
                    _progress.empty()
                    _status.empty()
                    st.error(f"❌ Investigation failed: {_inv_err}")
                    st.stop()

                _progress.empty()
                _status.empty()

                st.session_state.cyber_result = result
                st.session_state.cyber_target = target_value
                st.session_state.cyber_last_scan_notice = {
                    "from_cache": bool(result.get("_from_cache")),
                }

                try:
                    from data.db import log_ioc
                    sub_id = log_submission(target_value, "Cyber", "app")
                    for ip in result.get("ips", []):
                        log_ioc(sub_id, "IP", ip)
                    for d in result.get("domains", []):
                        log_ioc(sub_id, "Domain", d)
                except Exception:
                    pass

                # Fresh rerender is noticeably faster than finishing the whole result page
                # in the same run, and cache restoration keeps Streamlit Cloud resilient.
                st.rerun()

    # ---- Display results if we have them ----
    if "cyber_result" in st.session_state:
        notice = st.session_state.pop("cyber_last_scan_notice", None)
        if notice:
            if notice.get("from_cache"):
                st.toast("⚡ Result loaded from disk cache (12h TTL)", icon="💾")
            else:
                st.toast("✅ Investigation complete", icon="🛡️")

        # New Search button — lets user clear results and analyse a different target
        if st.button("🔄 New Search", key="cyber_clear_btn", help="Clear current results and scan a new target"):
            for _k in list(st.session_state.keys()):
                if _k.startswith("cyber_"):
                    del st.session_state[_k]
            st.rerun()

        result = st.session_state.cyber_result
        current_target = st.session_state.get("cyber_target", url)
        from datetime import datetime

        # ===== RISK SCORE + AI SUMMARY TOP ROW =====
        risk = result.get("risk_score", 0)
        severity = "LOW" if risk < 3 else "MEDIUM" if risk < 6 else "HIGH" if risk < 8 else "CRITICAL"
        sev_emoji = "🟢" if risk < 3 else "🟡" if risk < 6 else "🔴" if risk < 8 else "🚨"
        risk_color = "#4CAF50" if risk < 3 else "#FF9800" if risk < 6 else "#f44336" if risk < 8 else "#b71c1c"
        risk_pct = risk * 10

        # AI summary/narrative — keep the session-state key short and stable for cloud deployments.
        _ai_cache_key = _cyber_ai_session_key(current_target)
        if _ai_cache_key not in st.session_state:
            try:
                from utils.disk_cache import cache_get

                cached_ai = cache_get("cyber_ai", current_target)
                if cached_ai is not None:
                    st.session_state[_ai_cache_key] = cached_ai
            except Exception:
                pass

        ai_payload = st.session_state.get(_ai_cache_key) or {}
        summary_text = ai_payload.get("summary", "")
        narrative_data = ai_payload.get("narrative", {}) if isinstance(ai_payload.get("narrative", {}), dict) else {}

        # Convert AI markdown bold (**text**) and newlines to HTML so they render correctly
        def _md_to_html(text: str) -> str:
            import re as _re
            text = _re.sub(r'\*\*(.*?)\*\*', r'<strong>\1</strong>', text)
            text = text.replace('\n', '<br>')
            return text

        c_risk, c_summary = st.columns([0.35, 0.65])
        with c_risk:
            # Confidence interval from narrative (if available)
            ci_low  = narrative_data.get("risk_confidence_low",  round(max(0, risk - 1.0), 1)) if narrative_data else round(max(0, risk - 1.0), 1)
            ci_high = narrative_data.get("risk_confidence_high", round(min(10, risk + 1.0), 1)) if narrative_data else round(min(10, risk + 1.0), 1)
            st.markdown(f"""
            <div class='verdict-card' style='text-align:center; border-left:4px solid {risk_color};'>
                <div style='font-size:0.78rem;font-weight:600;color:#7a7268;text-transform:uppercase;letter-spacing:1px;margin-bottom:6px;'>Risk Score</div>
                <div style='font-size:3rem;font-weight:900;color:{risk_color};line-height:1;'>{risk}<span style='font-size:1.2rem;color:#b0a99c;'>/10</span></div>
                <div style='font-size:1rem;font-weight:700;color:{risk_color};margin:4px 0 6px;'>{sev_emoji} {severity}</div>
                <div class='risk-gauge'><div class='risk-fill' style='width:{risk_pct}%;background:{risk_color};'></div></div>
                <div style='font-size:0.74rem;color:#a09585;margin-top:8px;font-weight:600;'>
                    Confidence range: <span style='color:{risk_color};'>{ci_low}–{ci_high}</span>/10
                </div>
            </div>
            """, unsafe_allow_html=True)

        with c_summary:
            st.markdown("<div class='ls-section-header'><div class='icon-box'>🤖</div><span>AI Executive Summary</span></div>", unsafe_allow_html=True)
            if not summary_text:
                st.markdown(
                    "<div class='info-card' style='margin-top:0;'><p style='margin:0;line-height:1.65;font-size:0.9rem;'>"
                    "AI summary generation is now on-demand in Basic Mode so the initial threat scan can render reliably on Streamlit Cloud."
                    "</p></div>",
                    unsafe_allow_html=True,
                )
                if st.button("🤖 Generate AI Executive Summary", key=f"cyber_ai_btn_{submission_hash(current_target)}"):
                    with st.spinner("Generating AI threat intelligence…"):
                        ai_payload = _generate_cyber_ai_payload(current_target, result)
                    st.session_state[_ai_cache_key] = ai_payload
                    summary_text = ai_payload.get("summary", "")
                    narrative_data = ai_payload.get("narrative", {}) if isinstance(ai_payload.get("narrative", {}), dict) else {}

            if summary_text:
                st.markdown(f"<div class='info-card' style='margin-top:0;'><p style='margin:0;line-height:1.65;font-size:0.9rem;'>{_md_to_html(summary_text)}</p></div>", unsafe_allow_html=True)
            else:
                st.caption("Raw threat intelligence results are available below even without the AI summary.")

        # ===== NARRATIVE INTELLIGENCE SCORE =====
        if narrative_data and not narrative_data.get("error") and narrative_data.get("scenarios"):
            st.markdown("<div class='ls-section-header'><div class='icon-box'>🧠</div><span>Narrative Intelligence Score</span></div>", unsafe_allow_html=True)

            scenarios = narrative_data.get("scenarios", [])
            top_scenario = scenarios[0] if scenarios else {}
            top_prob = top_scenario.get("probability", 0)
            archetype = narrative_data.get("campaign_archetype", "Unknown")
            target_profile = narrative_data.get("target_profile", "Unknown")
            narrative_text = narrative_data.get("narrative", "")

            # Headline narrative banner
            arch_color = (
                "#b71c1c" if any(k in archetype.lower() for k in ["credential", "phishing", "malware", "c2", "botnet", "espionage"])
                else "#e65100" if any(k in archetype.lower() for k in ["fraud", "scam", "impersonation"])
                else "#4CAF50"
            )
            st.markdown(f"""
            <div style='background:linear-gradient(135deg,{arch_color}11,{arch_color}06);
                        border:1.5px solid {arch_color}33; border-left:5px solid {arch_color};
                        border-radius:16px; padding:1.2rem 1.5rem; margin:0.5rem 0 1rem;
                        position:relative; overflow:hidden;'>
                <div style='font-size:0.72rem;font-weight:700;text-transform:uppercase;
                            letter-spacing:1px;color:{arch_color};margin-bottom:6px;'>
                    🧠 AI NARRATIVE INTELLIGENCE
                </div>
                <div style='font-size:1.05rem;font-weight:700;color:#1a1714;line-height:1.5;'>
                    {narrative_text}
                </div>
                <div style='margin-top:8px;font-size:0.8rem;color:#7a7268;'>
                    Campaign Archetype: <strong style='color:{arch_color};'>{archetype}</strong>
                    &nbsp;·&nbsp; Target: <strong>{target_profile}</strong>
                </div>
            </div>
            """, unsafe_allow_html=True)

            # Scenario probability bars
            sc_col, tp_col = st.columns([0.65, 0.35])
            with sc_col:
                st.markdown("<div style='font-size:0.85rem;font-weight:700;color:#1a1714;margin-bottom:10px;'>Attack Scenario Probabilities</div>", unsafe_allow_html=True)
                bars_html = ""
                for sc in scenarios:
                    sc_prob  = sc.get("probability", 0)
                    sc_name  = sc.get("name", "Unknown")
                    sc_desc  = sc.get("description", "")
                    _raw_icon = sc.get("icon", "❓")
                    try:
                        _raw_icon.encode("utf-8")
                        sc_icon = _raw_icon
                    except (UnicodeEncodeError, UnicodeDecodeError):
                        sc_icon = "❓"
                    sc_color = (
                        "#b71c1c" if sc_prob == top_prob and arch_color == "#b71c1c"
                        else "#e65100" if sc_prob == top_prob and arch_color == "#e65100"
                        else "#4CAF50" if "benign" in sc_name.lower()
                        else "#E5A100" if sc_prob == top_prob
                        else "#9E9E9E"
                    )
                    bar_w = max(2, sc_prob)
                    bars_html += f"""
                    <div style='margin-bottom:10px;'>
                        <div style='display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:2px;margin-bottom:3px;'>
                            <span style='font-size:0.85rem;font-weight:600;color:#1a1714;'>{sc_icon} {sc_name}</span>
                            <span style='font-size:0.85rem;font-weight:800;color:{sc_color};'>{sc_prob}%</span>
                        </div>
                        <div style='background:#f0ede6;border-radius:20px;height:10px;overflow:hidden;'>
                            <div style='width:{bar_w}%;height:100%;border-radius:20px;
                                        background:{sc_color};
                                        transition:width 1s cubic-bezier(.22,1,.36,1);'></div>
                        </div>
                        <div style='font-size:0.75rem;color:#a09585;margin-top:2px;'>{sc_desc}</div>
                    </div>"""
                st.markdown(bars_html, unsafe_allow_html=True)

            with tp_col:
                st.markdown(f"""
                <div style='background:#fffdf5;border:1px solid rgba(229,161,0,0.15);border-radius:14px;
                            padding:1rem 1.1rem;height:100%;'>
                    <div style='font-size:0.72rem;font-weight:700;text-transform:uppercase;
                                letter-spacing:1px;color:#a09585;margin-bottom:10px;'>Target Profile</div>
                    <div style='font-size:0.88rem;font-weight:600;color:#1a1714;line-height:1.5;
                                margin-bottom:14px;'>{target_profile}</div>
                    <div style='font-size:0.72rem;font-weight:700;text-transform:uppercase;
                                letter-spacing:1px;color:#a09585;margin-bottom:6px;'>Risk Confidence Range</div>
                    <div style='font-size:1.4rem;font-weight:900;color:{risk_color};'>
                        {ci_low}–{ci_high}<span style='font-size:0.85rem;color:#b0a99c;font-weight:500;'>/10</span>
                    </div>
                </div>
                """, unsafe_allow_html=True)

        # ===== VIRUSTOTAL DETECTION OVERVIEW =====
        vt_stats = result.get("vt_stats", {})
        if vt_stats:
            st.markdown("<div class='ls-section-header'><div class='icon-box'>🛡️</div><span>Threat Detection Overview</span></div>", unsafe_allow_html=True)
            mal = vt_stats.get("malicious", 0)
            sus = vt_stats.get("suspicious", 0)
            harm = vt_stats.get("harmless", 0)
            undet = vt_stats.get("undetected", 0)
            total = mal + sus + harm + undet
            flagged = mal + sus

            # Detection ratio bar
            det_color = "#4CAF50" if flagged == 0 else "#FF9800" if flagged < 5 else "#f44336"
            st.markdown(f"""
            <div class="info-card">
                <div class="ls-ioc-flex-row" style="display:flex; align-items:center; gap:16px; flex-wrap:wrap;">
                    <div class="ls-ioc-ratio" style="text-align:center; min-width:100px;">
                        <div style="font-size:2.5rem; font-weight:800; color:{det_color};">{flagged}/{total}</div>
                        <div style="font-size:0.85rem; color:#666;">vendors flagged</div>
                    </div>
                    <div style="flex:1; min-width:200px;">
                        <div style="display:flex; gap:4px; height:18px; border-radius:9px; overflow:hidden;">
                            <div style="width:{mal/max(total,1)*100}%; background:#f44336;" title="Malicious: {mal}"></div>
                            <div style="width:{sus/max(total,1)*100}%; background:#FF9800;" title="Suspicious: {sus}"></div>
                            <div style="width:{harm/max(total,1)*100}%; background:#4CAF50;" title="Harmless: {harm}"></div>
                            <div style="width:{undet/max(total,1)*100}%; background:#9E9E9E;" title="Undetected: {undet}"></div>
                        </div>
                        <div class="ls-vendor-count-row" style="display:flex; gap:10px 16px; margin-top:8px; font-size:0.8rem; color:#666; flex-wrap:wrap;">
                            <span>🔴 Malicious: {mal}</span>
                            <span>🟠 Suspicious: {sus}</span>
                            <span>🟢 Harmless: {harm}</span>
                            <span>⚪ Undetected: {undet}</span>
                        </div>
                    </div>
                </div>
            </div>
            """, unsafe_allow_html=True)


        # ===== ZERO-DAY DOM HEURISTICS =====
        if result.get("dom_heuristics"):
            st.markdown("<div class='ls-section-header'><div class='icon-box'>🧠</div><span>Zero-Day DOM Heuristics</span></div>", unsafe_allow_html=True)
            st.info(f"**AI Code Review:** {result['dom_heuristics']}")

        # ===== REDIRECT CHAIN =====
        if result.get("redirect_chain"):
            st.markdown("<div class='ls-section-header'><div class='icon-box'>🔀</div><span>Redirect Chain</span></div>", unsafe_allow_html=True)
            chain_html = "<div style='display:flex; flex-direction:column; gap:6px; margin-bottom:16px;'>"
            for idx, link in enumerate(result["redirect_chain"]):
                chain_html += f"<div class='redirect-step'>{link}</div>"
                if idx < len(result["redirect_chain"]) - 1:
                    chain_html += "<div class='redirect-arrow'>↓</div>"
            chain_html += "</div>"
            st.markdown(chain_html, unsafe_allow_html=True)

        # ===== PER-VENDOR VERDICTS TABLE (like VT website) =====

        vt_vendors = result.get("vt_vendors", {})
        if vt_vendors:
            with st.expander(f"🔬 Per-Vendor Verdicts ({len(vt_vendors)} engines)", expanded=True):
                vendor_rows = []
                for vendor, info in sorted(vt_vendors.items()):
                    cat = info.get("category", "undetected")
                    vendor_rows.append({
                        "Engine": info.get("engine_name", vendor),
                        "Category": cat.upper(),
                        "Result": info.get("result", "clean"),
                        "Method": info.get("method", ""),
                    })
                vdf = pd.DataFrame(vendor_rows)

                # Color-code the dataframe
                def color_category(val):
                    colors = {
                        "MALICIOUS": "background-color: #ffcdd2; color: #b71c1c;",
                        "SUSPICIOUS": "background-color: #ffe0b2; color: #e65100;",
                        "PHISHING": "background-color: #ffcdd2; color: #b71c1c;",
                        "HARMLESS": "background-color: #c8e6c9; color: #1b5e20;",
                        "UNDETECTED": "background-color: #f5f5f5; color: #757575;",
                    }
                    return colors.get(val, "")

                styled = vdf.style.map(color_category, subset=["Category"])
                st.dataframe(styled, width='stretch', height=400)

        # ===== CATEGORIES & REPUTATION =====
        col1, col2 = st.columns(2)
        with col1:
            cats = result.get("vt_categories", {})
            if cats:
                st.markdown("**📂 Site Categories**")
                for vendor, category in cats.items():
                    st.markdown(f"- **{vendor}**: {category}")
            else:
                st.info("No category data available.")

        with col2:
            rep = result.get("vt_reputation", 0)
            votes = result.get("details", {}).get("vt_votes", {})
            st.markdown("**🏆 Community Reputation**")
            st.metric("Reputation Score", rep)
            if votes:
                st.caption(f"👍 Harmless: {votes.get('harmless', 0)}  |  👎 Malicious: {votes.get('malicious', 0)}")

        # ===== HTTP RESPONSE INFO =====
        http_info = result.get("vt_http_response", {})
        if http_info and http_info.get("status_code"):
            with st.expander("🌍 Last HTTP Response"):
                hcol1, hcol2, hcol3, hcol4 = st.columns(4)
                hcol1.metric("Status", http_info.get("status_code", "N/A"))
                hcol2.metric("Server", http_info.get("server", "N/A") or "N/A")
                hcol3.metric("Content-Type", (http_info.get("content_type", "") or "N/A")[:30])
                hcol4.metric("Size", f"{http_info.get('content_length', 'N/A')} bytes" if http_info.get("content_length") else "N/A")

        # ===== VT METADATA =====
        details = result.get("details", {})
        first_sub = details.get("vt_first_submission")
        last_anal = details.get("vt_last_analysis")
        times_sub = details.get("vt_times_submitted")
        if first_sub or last_anal:
            with st.expander("📅 Scan History"):
                mcol1, mcol2, mcol3 = st.columns(3)
                if first_sub:
                    try:
                        mcol1.metric("First Submitted", datetime.fromtimestamp(first_sub).strftime("%Y-%m-%d"))
                    except:
                        mcol1.metric("First Submitted", str(first_sub))
                if last_anal:
                    try:
                        mcol2.metric("Last Analysis", datetime.fromtimestamp(last_anal).strftime("%Y-%m-%d"))
                    except:
                        mcol2.metric("Last Analysis", str(last_anal))
                if times_sub:
                    mcol3.metric("Times Submitted", times_sub)

        # ===== IOC TABLE =====
        st.markdown("<div class='ls-section-header'><div class='icon-box'>📋</div><span>Extracted IOCs</span></div>", unsafe_allow_html=True)
        df_rows = []
        abuse_data = result.get("details", {}).get("abuseipdb", {})
        for ip in result.get("ips", []):
            abuse_score = str(abuse_data.get("abuseConfidenceScore", "N/A")) if abuse_data else "N/A"
            df_rows.append({"Type": "IP", "Value": ip, "Abuse Score": abuse_score})
        for d in result.get("domains", []):
            df_rows.append({"Type": "Domain", "Value": d, "Abuse Score": "N/A"})
        for h in result.get("hashes", []):
            df_rows.append({"Type": "Hash", "Value": h, "Abuse Score": "N/A"})
        for e in result.get("emails", []):
            df_rows.append({"Type": "Email", "Value": e, "Abuse Score": "N/A"})

        if df_rows:
            st.dataframe(pd.DataFrame(df_rows), width='stretch')
        else:
            st.info("No IOCs extracted.")

        # ===== WHOIS & OSINT DETAILS =====
        with st.expander("🌐 Domain & Network Details"):
            st.json(result.get("details", {}))

        # ===== SSL CERTIFICATE DETAILS =====
        ssl_info = result.get("ssl_info", {})
        if ssl_info:
            with st.expander("🔒 SSL Certificate Details"):
                st.write(f"**Issuer:** {ssl_info.get('issuer')}")
                st.write(f"**Subject:** {ssl_info.get('subject')}")
                st.write(f"**Valid From:** {ssl_info.get('validity_not_before')}")
                st.write(f"**Valid To:** {ssl_info.get('validity_not_after')}")
                st.write(f"**Serial Number:** {ssl_info.get('serial_number')}")
                st.write(f"**Thumbprint:** {ssl_info.get('thumbprint')}")
                st.write("**SAN Domains:**")
                st.write(", ".join(ssl_info.get('san_domains', [])))

        # ===== THREATFOX IOC DATABASE =====
        tf_hits = result.get("threatfox", [])
        if tf_hits:
            st.markdown("<div class='ls-section-header'><div class='icon-box'>🕵️</div><span>IOC Database Intelligence</span></div>", unsafe_allow_html=True)
            st.error(f"🚨 Found in **{len(tf_hits)}** IOC database entries!")
            for hit in tf_hits[:10]:
                c1, c2, c3, c4 = st.columns([2, 2, 2, 1])
                c1.markdown(f"**IOC:** `{hit.get('ioc_value','N/A')}`")
                c2.markdown(f"**Type:** {hit.get('threat_type','N/A')}")
                c3.markdown(f"**Malware:** {hit.get('malware','N/A')}")
                c4.markdown(f"**Confidence:** {hit.get('confidence_level','N/A')}")
        else:
            with st.expander("🕵️ IOC Database"):
                st.success("✅ Not found in the IOC database.")

        # ===== ALIENVAULT OTX =====
        otx_data = result.get("details", {}).get("alienvault_otx", {})
        if otx_data:
            pulse_count = otx_data.get("pulse_info", {}).get("count", 0) or 0
            st.markdown("<div class='ls-section-header'><div class='icon-box'>🛸</div><span>Threat Intelligence Feed</span></div>", unsafe_allow_html=True)
            if pulse_count:
                st.error(f"🚨 **{pulse_count} threat intelligence signals** reference this domain in our Global Threat Intelligence database!")
                pulses = otx_data.get("pulse_info", {}).get("pulses", [])[:5]
                for p in pulses:
                    with st.expander(f"📌 {p.get('name', 'Unnamed pulse')}  |  {p.get('created', '')[:10]}"):
                        st.write(f"**Description:** {p.get('description', 'N/A')}")
                        st.write(f"**Tags:** {', '.join(p.get('tags', [])[:8]) or 'None'}")
                        mf_raw = p.get('malware_families', [])[:5]
                        mf_names = [m.get('display_name', str(m)) if isinstance(m, dict) else str(m) for m in mf_raw]
                        st.write(f"**Malware Families:** {', '.join(mf_names) or 'None'}")
                        st.write(f"**TLP:** {p.get('tlp', 'white').upper()}")
            else:
                with st.expander("🛸 Threat Intelligence Feed"):
                    st.success("✅ No threat intelligence signals reference this target.")
        else:
            with st.expander("🛸 Threat Intelligence Feed"):
                st.info("Threat intelligence data not yet available for this target.")

        # ===== PDF EXPORT =====
        if st.button("📄 Generate PDF Report", key="pdf_btn"):
            pdf_path = generate_pdf(
                current_target, result,
                summary_text=summary_text or "AI summary not generated.",
                narrative_data=narrative_data,
            )
            with open(pdf_path, "rb") as f:
                st.download_button("⬇️ Download Report", f, file_name="forensic_report.pdf", mime="application/pdf")

# ===== DEEP MODE — full renderer (formerly Researcher tab) =====
def _render_cyber_deep_mode():
    st.markdown("""
    <div class='info-card'>
        <div class='ls-section-header' style='margin:0 0 0.3rem;'>
            <div class='icon-box'>🔍</div>
            <span>Cyber Analyst — Deep Mode</span>
        </div>
        <p style='margin:0; color:#7a7268; font-size:0.88rem;'>
            Advanced OSINT pivoting &nbsp;·&nbsp; Passive DNS history &nbsp;·&nbsp; BGP / ASN intelligence &nbsp;·&nbsp;
            AI threat actor profiling &nbsp;·&nbsp; MITRE ATT&amp;CK mapping &nbsp;·&nbsp; Snort / YARA rule forge
        </p>
    </div>
    """, unsafe_allow_html=True)

    r_url = st.text_input("Enter domain or URL to analyze", key="researcher_url",
                          placeholder="e.g. malicious-site.com or https://phishing.example/login")
    researcher_target = normalize_investigation_input(r_url, {"url", "domain"}) if r_url.strip() else None
    if researcher_target and researcher_target["extracted"]:
        st.info(researcher_target["message"])

    if r_url and researcher_target and researcher_target["value"]:
        r_target = researcher_target["value"]
        r_domain = urlparse(r_target).hostname if researcher_target["kind"] == "url" else r_target

        # --- Prefetch screenshot in background so OSINT Pivot loads instantly ---
        _ss_prefetch_key = f"_ss_prefetch_{r_domain}"
        if _ss_prefetch_key not in st.session_state:
            st.session_state[_ss_prefetch_key] = True
            import threading as _th_ss
            def _bg_screenshot_fetch():
                try:
                    from utils.api_clients import urlscan_latest_screenshot as _uss
                    _uss(r_domain)   # populates @st.cache_data; result fetched when rtab3 opens
                except Exception:
                    pass
            _th_ss.Thread(target=_bg_screenshot_fetch, daemon=True).start()

        # ---------- Sub-tabs ----------
        rtab1, rtab2, rtab3, rtab4, rtab5, rtab6 = st.tabs([
            "🕸️ Threat Graph",
            "📡 DNS & Passive History",
            "🔎 OSINT Pivot",
            "🦠 Campaign Intel",
            "🎯 Threat Actor Profile",
            "📝 Notes & Export",
        ])

        # ── rtab1: Threat Genealogy Graph ──────────────────────────────────
        with rtab1:
            st.subheader("🕸️ Threat Genealogy Graph")
            with st.spinner("🕸️ Mapping threat infrastructure graph…"):
                try:
                    gh, gx = build_genealogy_graph(r_domain)
                    st.components.v1.html(gh, height=580)
                    st.session_state.current_gexf = gx
                except Exception as e:
                    st.error(f"Graph error: {e}")
            st.markdown(
                '<div class="info-card" style="padding:0.8rem;">'
                '<strong>Legend:</strong> 🔵 Domain &nbsp; 🟢 IP &nbsp; 🟠 MX &nbsp;'
                '🟣 NS &nbsp; 🔴 Registrar &nbsp; 🩷 Subdomain &nbsp; 🟡 SPF/DMARC'
                '</div>',
                unsafe_allow_html=True,
            )

        # ── rtab2: DNS + CIRCL Passive History ─────────────────────────────
        with rtab2:
            from utils.api_clients import dns_resolve_all, crt_sh_subdomains, circl_pdns, email_security_check

            col_dns, col_email = st.columns([0.6, 0.4])

            with col_dns:
                st.subheader("📡 Live DNS Records")
                with st.spinner("📡 Looking up live DNS records…"):
                    dns_d = dns_resolve_all(r_domain)
                if any(dns_d.values()):
                    for rt in ["A", "AAAA", "MX", "NS", "CNAME", "TXT"]:
                        recs = dns_d.get(rt, [])
                        if recs:
                            st.markdown(f"**{rt} Records** ({len(recs)})")
                            for r in recs:
                                st.code(r, language="text")
                else:
                    st.info("No DNS records resolved.")

            with col_email:
                st.subheader("📧 Email Security")
                with st.spinner("📧 Checking email security posture…"):
                    email_sec = email_security_check(r_domain)
                spf = email_sec.get("spf")
                dmarc = email_sec.get("dmarc")
                if spf:
                    st.success("✅ SPF Record Found")
                    st.caption(spf[:120])
                else:
                    st.error("❌ No SPF Record (spoofing risk!)")
                if dmarc:
                    st.success("✅ DMARC Record Found")
                    st.caption(dmarc[:120])
                else:
                    st.error("❌ No DMARC (email forgery possible!)")

            st.markdown("---")
            st.subheader("🕰️ Historical DNS Lookups")
            with st.spinner("🕰️ Loading passive DNS history…"):
                pdns_records = circl_pdns(r_domain)
            if pdns_records:
                st.success(f"Found **{len(pdns_records)}** historical DNS records")
                pdns_rows = []
                for rec in pdns_records[:50]:
                    import datetime as _dt
                    first = _dt.datetime.fromtimestamp(rec.get("time_first", 0)).strftime("%Y-%m-%d") if rec.get("time_first") else "?"
                    last  = _dt.datetime.fromtimestamp(rec.get("time_last",  0)).strftime("%Y-%m-%d") if rec.get("time_last")  else "?"
                    pdns_rows.append({
                        "Type": rec.get("rrtype", "?"),
                        "Value": rec.get("rdata", "?"),
                        "First Seen": first,
                        "Last Seen": last,
                        "Count": rec.get("count", 1),
                    })
                st.dataframe(pd.DataFrame(pdns_rows), width='stretch', height=300)
                st.caption("Historical DNS resolution records showing every IP this domain has ever pointed to.")
            else:
                st.info("No passive DNS history found for this domain.")

            st.markdown("---")
            st.subheader("🌍 Discovered Subdomains")
            with st.spinner("🌍 Scanning public certificate records for subdomains…"):
                subs = crt_sh_subdomains(r_domain)
            if subs:
                st.success(f"Found **{len(subs)}** subdomains from public certificate records!")
                st.dataframe(pd.DataFrame(subs, columns=["Subdomain"]), width='stretch', height=300)
            else:
                st.info("No subdomains found in public certificate records.")

        # ── rtab3: OSINT Pivot ──────────────────────────────────────────────
        with rtab3:
            from utils.api_clients import (
                dns_resolve_all as _dns_all, ip_geolocation,
                shodan_internetdb, bgpview_ip_info, bgpview_asn_info,
                hackertarget_reverse_ip, otx_domain_report, otx_ip_report,
                urlscan_latest_screenshot,
            )
            import socket as _sock

            st.subheader("🔎 Infrastructure Intelligence")
            st.caption("Pivot from a domain → IPs → network owner → co-hosted domains → exposed ports → global threat feeds")

            # Resolve IPs
            with st.spinner("🔍 Resolving IP addresses…"):
                dns_res = _dns_all(r_domain)
                ips = dns_res.get("A", [])
                try:
                    direct_ip = _sock.gethostbyname(r_domain)
                    if direct_ip not in ips:
                        ips.insert(0, direct_ip)
                except Exception:
                    pass

            if not ips:
                st.warning("Could not resolve any IP for this domain.")
            else:
                for ip in ips[:3]:
                    with st.expander(f"🖥️ IP: {ip}", expanded=(ips.index(ip) == 0)):
                        c1, c2, c3 = st.columns(3)

                        # Geolocation
                        with st.spinner("📍 Pinpointing server location…"):
                            geo = ip_geolocation(ip)
                        with c1:
                            st.markdown("**📍 Geolocation**")
                            if geo:
                                st.write(f"🌍 {geo.get('country','?')} / {geo.get('city','?')}")
                                st.write(f"🏢 ISP: {geo.get('isp','?')}")
                                st.write(f"📡 ASN: {geo.get('as','?')}")
                                st.write(f"🕐 TZ: {geo.get('timezone','?')}")
                            else:
                                st.write("Geo unavailable")

                        # BGPView ASN details
                        with c2:
                            st.markdown("**📡 Network Owner & Routing**")
                            with st.spinner("📡 Mapping network routing & owner…"):
                                bgp = bgpview_ip_info(ip)
                            prefixes = bgp.get("data", {}).get("prefixes", [])
                            if prefixes:
                                p = prefixes[0]
                                asn_num = p.get("asn", {}).get("asn")
                                st.write(f"🔢 ASN: AS{asn_num}")
                                st.write(f"🏷️ Org: {p.get('asn', {}).get('name','?')}")
                                st.write(f"📦 Prefix: {p.get('prefix','?')}")
                                st.write(f"🌐 CC: {p.get('asn', {}).get('country_code','?')}")
                            else:
                                st.write("BGP data unavailable")

                        # Shodan InternetDB (free)
                        with c3:
                            st.markdown("**🔌 Exposed Services & Vulnerabilities**")
                            with st.spinner("🔌 Checking exposed services & known vulnerabilities…"):
                                idb = shodan_internetdb(ip)
                            if idb and not idb.get("detail"):
                                ports = idb.get("ports", [])
                                cves = idb.get("vulns", [])
                                tags = idb.get("tags", [])
                                hostnames = idb.get("hostnames", [])
                                if ports:
                                    st.write(f"🔓 Ports: {', '.join(str(p) for p in ports[:10])}")
                                if cves:
                                    st.error(f"🚨 {len(cves)} CVE(s): {', '.join(list(cves)[:4])}")
                                if tags:
                                    st.write(f"🏷️ Tags: {', '.join(tags)}")
                                if hostnames:
                                    st.write(f"🖧 Hostnames: {', '.join(hostnames[:3])}")
                            else:
                                st.write("No port/CVE data (clean or private IP)")

                        # Reverse IP — sibling domains
                        st.markdown("**🏘️ Co-Hosted Domains (same server)**")
                        with st.spinner("🏘️ Finding other domains on the same server…"):
                            siblings = hackertarget_reverse_ip(ip)
                        if siblings:
                            st.info(f"Found **{len(siblings)}** other domains sharing this server")
                            st.dataframe(
                                pd.DataFrame(siblings, columns=["Domain"]),
                                width='stretch', height=200,
                            )
                        else:
                                st.write("No other domains found on this server.")
            st.markdown("---")
            st.subheader("🛸 Global Threat Intelligence Feeds")
            with st.spinner("🛸 Searching global threat intelligence feeds…"):
                otx = otx_domain_report(r_domain)
            pulse_count = otx.get("pulse_info", {}).get("count", 0)
            if pulse_count:
                st.error(f"🚨 **{pulse_count} threat intelligence reports** reference this domain in global security databases!")
                pulses = otx.get("pulse_info", {}).get("pulses", [])[:5]
                for pulse in pulses:
                    st.markdown(f"""
                    <div class='tactic-card'>
                        <strong>{pulse.get('name','Unnamed Pulse')}</strong><br/>
                        <small>Tags: {', '.join(pulse.get('tags', [])) or 'None'} &nbsp;|&nbsp;
                        TLP: {pulse.get('tlp','?')} &nbsp;|&nbsp;
                        Modified: {pulse.get('modified','?')[:10]}</small>
                    </div>""", unsafe_allow_html=True)
            else:
                st.success("✅ No threat intelligence reports reference this domain.")

            st.markdown("---")
            st.subheader("📸 Live Website Screenshot")
            with st.spinner("📸 Capturing live website screenshot…"):
                ss = urlscan_latest_screenshot(r_domain)
            if ss and ss.get("screenshot_bytes"):
                source = ss.get("source", "urlscan")
                if source == "urlscan":
                    scanned = ss.get("scanned_at", "")[:10] or "Unknown"
                    is_mal = ss.get("malicious", False)
                    score = ss.get("score", 0)
                    st.caption(
                        f"Captured: {scanned} | Security Score: {score} | "
                        f"{'🚨 Flagged malicious' if is_mal else '✅ Not flagged'}"
                    )
                    st.image(ss["screenshot_bytes"], caption="Latest website snapshot", width='stretch')
                    st.link_button("🔗 View Full Security Scan Report", ss.get("scan_url", "#"))
                else:
                    st.caption("Live screenshot captured in real time")
                    st.image(ss["screenshot_bytes"], caption=f"Live render of https://{r_domain}", width='stretch')
            else:
                st.info("Screenshot unavailable — the domain may block automated rendering.")

            st.markdown("---")
            st.subheader("🏘️ Typosquatting Detection")
            from agents.cartographer import generate_typosquatting
            if st.button("🔍 Check Typosquatting", key="typo_btn"):
                with st.spinner("🔄 Generating typosquat permutations & probing DNS…"):
                    active_typos = generate_typosquatting(r_domain)
                if active_typos:
                    st.warning(f"🚨 Found **{len(active_typos)}** active typosquatting domains!")
                    st.dataframe(pd.DataFrame(active_typos), width="stretch")
                else:
                    st.success("✅ No active typosquatting domains found.")

        # ── rtab4: Campaign & Malware Intel ─────────────────────────────────
        with rtab4:
            from agents.cartographer import campaign_similarity
            from utils.api_clients import urlhaus_check, threatfox_domain_check

            st.subheader("🔗 Campaign Attribution")
            matches = campaign_similarity({"domains": [r_domain]})
            if matches:
                st.warning(f"⚠️ **{len(matches)}** infrastructure overlaps with previous submissions!")
                st.dataframe(pd.DataFrame(matches), width="stretch")
            else:
                st.info("No overlaps found in local submission history.")

            st.markdown("---")
            st.subheader("🦠 Malware Distribution History")
            with st.spinner("🦠 Checking malware distribution databases…"):
                uh = urlhaus_check(r_domain)
            if uh and uh.get("query_status") == "ok" and uh.get("urls"):
                st.error(f"🚨 **{len(uh['urls'])} malware campaigns** have used this domain!")
                try:
                    st.dataframe(
                        pd.DataFrame(uh["urls"])[["url", "url_status", "date_added", "threat"]],
                        width="stretch",
                    )
                except Exception:
                    st.dataframe(pd.DataFrame(uh["urls"]))
            else:
                st.success("✅ No malware campaigns linked to this domain.")

            st.markdown("---")
            st.subheader("🕵️ Known Threat Indicator Database")
            with st.spinner("🕵️ Checking known threat indicator databases…"):
                tf_hits = threatfox_domain_check(r_domain)
            if tf_hits:
                st.error(f"🚨 Found in **{len(tf_hits)}** known threat indicator records!")
                tf_rows = []
                for hit in tf_hits[:20]:
                    tf_rows.append({
                        "IOC": hit.get("ioc_value","?"),
                        "Threat Type": hit.get("threat_type","?"),
                        "Malware": hit.get("malware_printable","?"),
                        "Confidence": hit.get("confidence_level","?"),
                        "First Seen": hit.get("first_seen","?")[:10] if hit.get("first_seen") else "?",
                    })
                st.dataframe(pd.DataFrame(tf_rows), width='stretch')
            else:
                st.success("✅ Not found in any known threat indicator databases.")

            st.markdown("---")
            st.subheader("📈 Community Threat Timeline")
            try:
                import plotly.express as px
                fi = get_community_feed(limit=1000)
                if fi:
                    df_f = pd.DataFrame(fi, columns=["id", "verdict", "snippet", "upvotes", "timestamp"])
                    df_f["timestamp"] = pd.to_datetime(df_f["timestamp"], errors="coerce")
                    df_f = df_f.dropna(subset=["timestamp"])
                    df_f["date"] = df_f["timestamp"].dt.date
                    td = df_f.groupby(["date", "verdict"]).size().reset_index(name="count")
                    fig = px.bar(td, x="date", y="count", color="verdict", title="Community Reports Timeline",
                                 template="plotly_white")
                    st.plotly_chart(fig, width="stretch")
                else:
                    st.info("No community data yet.")
            except Exception as e:
                st.error(f"Timeline error: {e}")

        # ── rtab5: Threat Actor Profile ──────────────────────────────────────
        with rtab5:
            from agents.threat_investigator import generate_threat_actor_profile

            st.subheader("🎯 AI Threat Actor Profiling")
            st.caption(
                "Lumina correlates IOCs with known threat groups, maps TTPs to MITRE ATT&CK, "
                "and reconstructs the attack narrative. Results are cached for 6 hours."
            )

            # Check if we already have a cached result for this domain
            _cached_key = f"actor_{r_domain}"
            _already_cached = _cached_key in st.session_state

            if _already_cached:
                st.success("⚡ Profile loaded from session cache — click **Refresh** to re-run.")
                _btn_label = "🔄 Refresh Threat Actor Analysis"
            else:
                _btn_label = "🔮 Run Threat Actor Analysis"

            if st.button(_btn_label, key="actor_btn"):
                _prog = st.progress(0, text="Gathering IOCs…")
                actor_iocs = st.session_state.get("cyber_result") or {}
                if not actor_iocs:
                    from agents.threat_investigator import investigate_threat_cached
                    actor_iocs = (
                        get_mock_threat_result(r_target)
                        if st.session_state.get("demo_mode")
                        else investigate_threat_cached(url=r_target)
                    )
                _prog.progress(40, text="AI profiling threat actor…")
                try:
                    profile = generate_threat_actor_profile(r_domain, actor_iocs)
                    _prog.progress(100, text="Done!")
                    _prog.empty()
                    if profile.get("_from_cache"):
                        st.toast("⚡ Loaded from 6-hour disk cache", icon="💾")
                    else:
                        st.toast("✅ Fresh profile generated", icon="🎯")
                    st.session_state[_cached_key] = profile
                except RuntimeError as _rle:
                    _prog.empty()
                    if "RATE_LIMIT" in str(_rle):
                        st.warning(
                            "⏳ **Groq rate limit reached** (free-tier: 6,000 tokens/min). "
                            "Please wait ~60 seconds then try again. "
                            "Results for previously analysed domains load instantly from cache."
                        )
                    else:
                        st.error(f"Profile error: {_rle}")
                except Exception as _exc:
                    _prog.empty()
                    st.error(f"Unexpected error: {_exc}")

            profile = st.session_state.get(_cached_key)
            if profile:
                # Threat Level banner
                threat_level = profile.get("threat_level", "Unknown")
                tl_color = {
                    "Nation-State": "#b71c1c",
                    "Cybercriminal": "#e65100",
                    "Hacktivist": "#f57f17",
                    "Script Kiddie": "#4CAF50",
                    "Unknown": "#9E9E9E",
                }.get(threat_level, "#9E9E9E")
                st.markdown(f"""
                <div class="overall-badge" style="background:{tl_color}; color:white; margin-bottom:1rem;">
                    ⚔️ {threat_level} &nbsp;|&nbsp; 🎯 {profile.get('motivation','Unknown')}
                </div>
                """, unsafe_allow_html=True)

                # Campaign narrative
                st.markdown("### 📖 Campaign Narrative")
                st.info(profile.get("campaign_narrative", "N/A"))

                # Threat actor candidates
                st.markdown("### 🕵️ Threat Actor Candidates")
                candidates = profile.get("threat_actor_candidates", [])
                for cand in candidates:
                    conf = cand.get("confidence","?")
                    conf_color = {"High": "#f44336", "Medium": "#FF9800", "Low": "#4CAF50"}.get(conf, "#9E9E9E")
                    st.markdown(f"""
                    <div class="verdict-card" style="border-left:5px solid {conf_color};">
                        <h4>🎭 {cand.get('name','?')} <span style='float:right;font-size:0.85rem;color:{conf_color};'>{conf} Confidence</span></h4>
                        <p style='margin:0;color:#555;'>{cand.get('reasoning','')}</p>
                    </div>""", unsafe_allow_html=True)

                # MITRE ATT&CK Heatmap
                st.markdown("### 🗺️ MITRE ATT&CK Tactics")
                tactics = profile.get("mitre_tactics", [])
                if tactics:
                    ALL_TACTICS = [
                        "Reconnaissance", "Resource Development", "Initial Access", "Execution",
                        "Persistence", "Privilege Escalation", "Defense Evasion", "Credential Access",
                        "Discovery", "Lateral Movement", "Collection", "Command & Control",
                        "Exfiltration", "Impact",
                    ]
                    tactic_html = "<div style='display:flex;flex-wrap:wrap;gap:8px;margin:12px 0;'>"
                    for t in ALL_TACTICS:
                        active = any(t.lower() in tac.lower() or tac.lower() in t.lower() for tac in tactics)
                        bg = "linear-gradient(135deg,#b71c1c,#e53935)" if active else "#eeeeee"
                        color = "white" if active else "#999"
                        tactic_html += f"<div style='background:{bg};color:{color};padding:6px 14px;border-radius:20px;font-size:0.8rem;font-weight:600;'>{t}</div>"
                    tactic_html += "</div>"
                    st.markdown(tactic_html, unsafe_allow_html=True)

                # MITRE Techniques
                techniques = profile.get("mitre_techniques", [])
                if techniques:
                    st.markdown("### 🔧 MITRE ATT&CK Techniques")
                    for tech in techniques:
                        st.markdown(f"""
                        <div class="tactic-card">
                            <strong><code>{tech.get('id','?')}</code> – {tech.get('name','?')}</strong><br/>
                            <small>{tech.get('relevance','')}</small>
                        </div>""", unsafe_allow_html=True)

                # Recommended detections
                detections = profile.get("recommended_detections", [])
                if detections:
                    st.markdown("### 🛡️ Recommended Detections")
                    for d in detections:
                        st.markdown(f"- {d}")

                # ── Kill-Chain Timeline Reconstruction ───────────────────────
                st.markdown("---")
                st.markdown("### ⛓️ Behavioral Kill-Chain Reconstruction")
                st.caption(
                    "AI maps your IOC evidence to each Cyber Kill Chain phase — "
                    "Reconnaissance → Exfiltration — with specific data references."
                )
                _kc_key = f"kill_chain_{r_domain}"
                if _kc_key not in st.session_state:
                    _kc_btn_label = "⛓️ Reconstruct Kill Chain"
                else:
                    _kc_btn_label = "🔄 Refresh Kill Chain"

                if st.button(_kc_btn_label, key="kc_btn"):
                    _kc_prog = st.progress(0, text="Loading IOC evidence…")
                    _kc_iocs = st.session_state.get("cyber_result") or {}
                    if not _kc_iocs:
                        from agents.threat_investigator import investigate_threat_cached as _itc
                        _kc_iocs = (
                            get_mock_threat_result(r_target)
                            if st.session_state.get("demo_mode")
                            else _itc(url=r_target)
                        )
                    _kc_prog.progress(50, text="AI reconstructing kill chain…")
                    try:
                        from agents.threat_investigator import generate_kill_chain_timeline
                        _kc_result = generate_kill_chain_timeline(r_domain, _kc_iocs, profile)
                        _kc_prog.progress(100, text="Done!")
                        _kc_prog.empty()
                        if _kc_result.get("_from_cache"):
                            st.toast("⚡ Kill chain loaded from cache", icon="💾")
                        st.session_state[_kc_key] = _kc_result
                    except RuntimeError as _kc_rle:
                        _kc_prog.empty()
                        if "RATE_LIMIT" in str(_kc_rle):
                            st.warning("⏳ Groq rate limit. Wait ~60 s then retry.")
                        else:
                            st.error(f"Kill chain error: {_kc_rle}")
                    except Exception as _kc_exc:
                        _kc_prog.empty()
                        st.error(f"Kill chain error: {_kc_exc}")

                _kc_data = st.session_state.get(_kc_key)
                if _kc_data:
                    # Narrative banner
                    if _kc_data.get("narrative"):
                        st.markdown(f"""
                        <div style='background:linear-gradient(135deg,#b71c1c11,#e5390006);
                                    border:1.5px solid #b71c1c33;border-left:5px solid #b71c1c;
                                    border-radius:12px;padding:1rem 1.2rem;margin:0.5rem 0 1rem;
                                    max-width:100%;box-sizing:border-box;'>
                            <div style='font-size:0.7rem;font-weight:700;text-transform:uppercase;
                                        letter-spacing:1px;color:#b71c1c;margin-bottom:6px;'>
                                ATTACK TIMELINE
                            </div>
                            <div style='font-size:0.88rem;color:#1a1714;line-height:1.6;
                                        word-break:break-word;'>{_kc_data['narrative']}</div>
                            <div style='margin-top:8px;font-size:0.78rem;color:#7a7268;'>
                                Estimated duration:&nbsp;
                                <strong style='color:#b71c1c;'>{_kc_data.get('attack_duration_estimate','?')}</strong>
                            </div>
                        </div>
                        """, unsafe_allow_html=True)

                    # Phase cards — all rendered in one block to preserve the timeline layout
                    phases = _kc_data.get("phases", [])
                    conf_colors = {"High": "#b71c1c", "Medium": "#e65100", "Low": "#4CAF50"}

                    _timeline_html = "<div style='max-width:100%;box-sizing:border-box;'>"
                    for _idx, _ph in enumerate(phases):
                        _ph_conf  = _ph.get("confidence", "Low")
                        _ph_color = conf_colors.get(_ph_conf, "#9E9E9E")
                        _ph_name  = _ph.get("phase", "?")
                        _ph_ev    = _ph.get("evidence", "")
                        _ioc_tags = "".join(
                            f"<span style='display:inline-block;background:#fff8ec;color:#c88b00;"
                            f"padding:2px 8px;border-radius:8px;font-size:0.72rem;"
                            f"border:1px solid rgba(229,161,0,0.25);margin:2px 2px 0 0;"
                            f"word-break:break-all;'>{ir}</span>"
                            for ir in _ph.get("ioc_refs", [])[:4]
                        )
                        _is_last = _idx == len(phases) - 1
                        _connector = (
                            "" if _is_last
                            else "<div style='width:2px;height:18px;background:#e0d8ce;"
                                 "margin:2px auto 2px;'></div>"
                        )
                        _timeline_html += f"""
                        <div style='display:flex;gap:12px;align-items:flex-start;
                                    max-width:100%;box-sizing:border-box;'>
                            <div style='display:flex;flex-direction:column;align-items:center;
                                        flex-shrink:0;width:36px;'>
                                <div style='width:36px;height:36px;border-radius:50%;
                                            background:{_ph_color}18;border:2px solid {_ph_color};
                                            display:flex;align-items:center;justify-content:center;
                                            font-size:0.8rem;font-weight:700;color:{_ph_color};
                                            flex-shrink:0;'>{_idx+1}</div>
                                {_connector}
                            </div>
                            <div style='flex:1;min-width:0;background:#fffdf5;
                                        border:1px solid rgba(229,161,0,0.12);
                                        border-left:3px solid {_ph_color};border-radius:10px;
                                        padding:0.75rem 1rem;margin-bottom:4px;
                                        box-sizing:border-box;overflow:hidden;'>
                                <div style='display:flex;align-items:center;
                                            justify-content:space-between;
                                            flex-wrap:wrap;gap:6px;margin-bottom:6px;'>
                                    <strong style='font-size:0.9rem;color:#1a1714;'>{_ph_name}</strong>
                                    <span style='font-size:0.7rem;font-weight:700;color:{_ph_color};
                                                 background:{_ph_color}18;padding:2px 10px;
                                                 border-radius:20px;white-space:nowrap;'>
                                        {_ph_conf}
                                    </span>
                                </div>
                                <p style='margin:0 0 6px;font-size:0.84rem;color:#4a4540;
                                          line-height:1.5;word-break:break-word;'>{_ph_ev}</p>
                                <div style='display:flex;flex-wrap:wrap;'>{_ioc_tags}</div>
                            </div>
                        </div>
                        """
                    _timeline_html += "</div>"
                    st.markdown(_timeline_html, unsafe_allow_html=True)
                else:
                    st.info("Click **Reconstruct Kill Chain** above to map IOC evidence to the attack lifecycle.")

            else:
                st.info("Click **Run Threat Actor Analysis** above to generate an AI-powered threat profile.")

        # ── rtab6: Notes, Citations & Export ────────────────────────────────
        with rtab6:
            from data.db import add_annotation, get_annotations
            from utils.api_clients import dns_resolve_all as _dns_r, crt_sh_subdomains as _crt

            st.subheader("📝 Notes & Annotations")
            with st.form("ann_form", clear_on_submit=True):
                note = st.text_area("Notes", placeholder="Observations, hypotheses, pivots...")
                tags = st.text_input("Tags", placeholder="phishing, apt29, c2")
                if st.form_submit_button("💾 Save Note") and note:
                    add_annotation(r_domain, note, tags)
                    st.success("Note saved.")
            anns = get_annotations(r_domain)
            for a in anns:
                st.markdown(
                    f'<div class="feed-card"><strong>{a["timestamp"]}</strong> | '
                    f'🏷️ {a["tags"]}<br><em>{a["note"]}</em></div>',
                    unsafe_allow_html=True,
                )

            st.markdown("---")
            st.subheader("🎓 Academic Citation")
            import datetime as dtm
            st.code(
                f'Lumina Shield. ({dtm.datetime.now().strftime("%Y, %B %d")}). '
                f"Threat Intelligence Report for \'{r_domain}\'. "
                "LuminaAI Research Workbench. https://luminashield.app",
                language="text",
            )

            st.markdown("---")
            st.subheader("📥 Artifact Export")

            # YARA Rule
            if st.button("🛡️ Generate YARA Rule", key="yara_btn"):
                with st.spinner("AI is forging YARA rule..."):
                    from agents.threat_investigator import generate_yara_rule
                    iocs_for_rule = st.session_state.get("cyber_result") or {}
                    if not iocs_for_rule:
                        from agents.threat_investigator import investigate_threat_cached
                        iocs_for_rule = (
                            get_mock_threat_result(r_target)
                            if st.session_state.get("demo_mode")
                            else investigate_threat_cached(url=r_target)
                        )
                    yara_rule = generate_yara_rule(iocs_for_rule)
                    st.session_state.r_yara_rule = yara_rule
            if st.session_state.get("r_yara_rule"):
                st.code(st.session_state.r_yara_rule, language="text")
                st.download_button("⬇️ Download YARA", st.session_state.r_yara_rule, f"{r_domain}.yar")

            # Snort Rule
            if st.button("🚨 Generate Snort/Suricata Rule", key="snort_btn"):
                with st.spinner("AI is forging Snort rules..."):
                    from agents.threat_investigator import generate_snort_rule
                    iocs_for_snort = st.session_state.get("cyber_result") or {}
                    if not iocs_for_snort:
                        from agents.threat_investigator import investigate_threat_cached
                        iocs_for_snort = (
                            get_mock_threat_result(r_target)
                            if st.session_state.get("demo_mode")
                            else investigate_threat_cached(url=r_target)
                        )
                    snort_rule = generate_snort_rule(iocs_for_snort)
                    st.session_state.r_snort_rule = snort_rule
            if st.session_state.get("r_snort_rule"):
                st.code(st.session_state.r_snort_rule, language="text")
                st.download_button("⬇️ Download Snort Rules", st.session_state.r_snort_rule, f"{r_domain}.rules")

            # ── Deep Intelligence PDF ───────────────────────────────────────
            st.markdown("---")
            st.subheader("📑 Deep Intelligence PDF Report")
            st.caption(
                "Generates a complete report — any sections not yet analysed will be "
                "fetched automatically before building the PDF."
            )
            if st.button("📑 Generate Deep PDF Report", key="deep_pdf_btn"):
                from agents.threat_investigator import (
                    generate_threat_summary, generate_narrative_intelligence,
                    generate_threat_actor_profile, generate_kill_chain_timeline,
                    generate_yara_rule, generate_snort_rule, investigate_threat_cached,
                )

                _pdf_steps = st.progress(0, text="Gathering IOC data…")

                # ── Step 1: IOC data ──────────────────────────────────────
                _deep_iocs = st.session_state.get("cyber_result") or {}
                if not _deep_iocs:
                    _deep_iocs = (
                        get_mock_threat_result(r_target)
                        if st.session_state.get("demo_mode")
                        else investigate_threat_cached(url=r_target)
                    )
                    st.session_state.cyber_result = _deep_iocs
                _pdf_steps.progress(15, text="Generating AI summary & narrative…")

                # ── Step 2: AI summary + narrative ────────────────────────
                _ai_cache_key = f"cyber_ai_{r_domain}"
                _ai_cache = st.session_state.get(_ai_cache_key) or {}
                if not _ai_cache:
                    _narrative_result = generate_narrative_intelligence(r_domain, _deep_iocs)
                    _summary_result   = generate_threat_summary(r_domain, _deep_iocs, narrative_hint=_narrative_result)
                    _ai_cache = {"summary": _summary_result, "narrative": _narrative_result}
                    st.session_state[_ai_cache_key] = _ai_cache
                _pdf_steps.progress(35, text="Building threat actor profile…")

                # ── Step 3: Threat actor profile ──────────────────────────
                _actor_key = f"actor_{r_domain}"
                _actor_profile = st.session_state.get(_actor_key)
                if not _actor_profile:
                    try:
                        _actor_profile = generate_threat_actor_profile(r_domain, _deep_iocs)
                        st.session_state[_actor_key] = _actor_profile
                    except Exception:
                        _actor_profile = None
                _pdf_steps.progress(55, text="Reconstructing kill-chain timeline…")

                # ── Step 4: Kill-chain timeline ───────────────────────────
                _kc_key = f"kill_chain_{r_domain}"
                _kc_data = st.session_state.get(_kc_key)
                if not _kc_data:
                    try:
                        _kc_data = generate_kill_chain_timeline(r_domain, _deep_iocs, _actor_profile or {})
                        st.session_state[_kc_key] = _kc_data
                    except Exception:
                        _kc_data = None
                _pdf_steps.progress(70, text="Forging YARA rule…")

                # ── Step 5: YARA rule ─────────────────────────────────────
                _yara = st.session_state.get("r_yara_rule")
                if not _yara:
                    try:
                        _yara = generate_yara_rule(_deep_iocs)
                        st.session_state.r_yara_rule = _yara
                    except Exception:
                        _yara = None
                _pdf_steps.progress(82, text="Forging Snort/Suricata rules…")

                # ── Step 6: Snort rule ────────────────────────────────────
                _snort = st.session_state.get("r_snort_rule")
                if not _snort:
                    try:
                        _snort = generate_snort_rule(_deep_iocs)
                        st.session_state.r_snort_rule = _snort
                    except Exception:
                        _snort = None
                _pdf_steps.progress(92, text="Rendering PDF…")

                # ── Step 7: Build PDF ─────────────────────────────────────
                _deep_pdf_path = generate_deep_pdf(
                    target=r_domain,
                    iocs=_deep_iocs,
                    summary_text=_ai_cache.get("summary"),
                    narrative_data=_ai_cache.get("narrative"),
                    actor_profile=_actor_profile,
                    kill_chain_data=_kc_data,
                    yara_rule=_yara,
                    snort_rule=_snort,
                    annotations=get_annotations(r_domain),
                )
                _pdf_steps.progress(100, text="Done!")
                _pdf_steps.empty()
                with open(_deep_pdf_path, "rb") as _deep_f:
                    st.download_button(
                        "⬇️ Download Deep Intelligence Report",
                        _deep_f,
                        file_name=f"{r_domain}_deep_report.pdf",
                        mime="application/pdf",
                        key="deep_pdf_download",
                    )

            # Standard exports
            st.markdown("---")
            e1, e2, e3 = st.columns(3)
            with e1:
                dns_export = _dns_r(r_domain)
                st.download_button(
                    "📋 IOC JSON",
                    json.dumps({"domain": r_domain, "dns": dns_export}, indent=2, default=str),
                    f"{r_domain}_iocs.json",
                    use_container_width=True,
                )
            with e2:
                st.download_button(
                    "🕸️ Graph GEXF",
                    st.session_state.get("current_gexf", "<gexf/>"),
                    f"{r_domain}_graph.gexf",
                    use_container_width=True,
                )
            with e3:
                subs_export = _crt(r_domain)
                st.download_button(
                    "🌍 Subdomains CSV",
                    "\n".join(subs_export),
                    f"{r_domain}_subdomains.csv",
                    use_container_width=True,
                )

    elif r_url:
        st.warning(researcher_target["message"] if researcher_target else "Please enter a URL or domain.")
    else:
        # Landing state — show feature highlights
        st.markdown("""
        <div style='display:grid;grid-template-columns:repeat(3,1fr);gap:16px;margin-top:1rem;'>
            <div class='info-card' style='text-align:center;'>
                <div style='font-size:2rem;'>🕰️</div>
                <strong>Passive DNS History</strong>
                <p style='color:#666;font-size:0.85rem;margin:0;'>See every IP this domain has ever pointed to, historically</p>
            </div>
            <div class='info-card' style='text-align:center;'>
                <div style='font-size:2rem;'>📡</div>
                <strong>BGP / ASN Intelligence</strong>
                <p style='color:#666;font-size:0.85rem;margin:0;'>Identify the hosting company, country, and network block</p>
            </div>
            <div class='info-card' style='text-align:center;'>
                <div style='font-size:2rem;'>🏘️</div>
                <strong>Reverse IP Pivoting</strong>
                <p style='color:#666;font-size:0.85rem;margin:0;'>Find all other domains sharing the same server</p>
            </div>
            <div class='info-card' style='text-align:center;'>
                <div style='font-size:2rem;'>🎯</div>
                <strong>Threat Actor Profiling</strong>
                <p style='color:#666;font-size:0.85rem;margin:0;'>AI matches IOCs to APT groups + MITRE ATT&CK heatmap</p>
            </div>
            <div class='info-card' style='text-align:center;'>
                <div style='font-size:2rem;'>📸</div>
                <strong>Web Screenshot</strong>
                <p style='color:#666;font-size:0.85rem;margin:0;'>Visual snapshot of what the live website currently looks like</p>
            </div>
            <div class='info-card' style='text-align:center;'>
                <div style='font-size:2rem;'>🚨</div>
                <strong>Snort / YARA Forge</strong>
                <p style='color:#666;font-size:0.85rem;margin:0;'>AI-generated IDS rules ready to deploy in your SOC</p>
            </div>
        </div>
        """, unsafe_allow_html=True)
        st.info("Enter a domain above to begin search.")



def render_cyber_analyst_tab():
    """Top-level entry point: mode switch + dispatch to Basic/Deep renderer."""
    st.markdown('<div class="ls-mode-radio">', unsafe_allow_html=True)
    analyst_mode = st.radio(
        "Analysis Mode",
        ["🔍 Basic", "🔬 Deep Mode"],
        horizontal=True,
        key="analyst_mode",
        help="Basic: rapid threat scan & IOC analysis  ·  Deep: full OSINT, infrastructure mapping, threat actor profiling & YARA forge",
    )
    st.markdown('</div>', unsafe_allow_html=True)
