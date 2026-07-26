"""Basic Mode tab — the citizen-facing misinformation checker.

Split out of the old app.py monolith. This module owns everything
rendered under the "Basic Mode" tab: text/screenshot/voice/email input,
the 5-layer verification call, and the resulting verdict card.
"""
import streamlit as st

from agents.translator import translate_and_extract
from agents.decomposer import split_into_claims
from agents.misinfo_investigator import verify_claim, check_fake_url
from agents.threat_investigator import investigate_threat, normalize_investigation_input
from agents.tactic_analyser import analyse_tactics
from agents.narrator import generate_citizen_card
from agents.email_phishing_agent import (
    classify_email, analyse_phishing_dna, analyse_email_forensics, generate_safety_report,
)
from utils.cache import get_cached_result, submission_hash
from utils.report_generator import generate_pdf
from data.db import (
    log_submission, log_verdict, log_heatmap, log_to_feed,
    check_feed_duplicate,
)


@st.cache_resource
def _load_whisper_model():
    """Load Whisper once; shared across all sessions."""
    try:
        import whisper
        return whisper.load_model("base")
    except ImportError:
        return None


def render_basic_mode(cities_list):
    """Render the full Basic Mode tab body.

    `cities_list` is passed in (rather than imported/cached here) so this
    module has no direct dependency on the app-level Streamlit caching setup.
    """
    st.markdown("""
    <div class='info-card'>
        <div class='ls-section-header' style='margin:0 0 0.3rem;'>
            <div class='icon-box'>🌍</div>
            <span>Basic Mode — Real-Time Misinformation Verdict</span>
        </div>
        <p style='margin:0; color:#7a7268; font-size:0.88rem;'>
            Paste a message, upload a screenshot, or record a voice note.
            Lumina checks every claim, detects manipulation tactics, and warns you about dangerous links.
        </p>
    </div>
    """, unsafe_allow_html=True)

    col_input, col_loc = st.columns([0.72, 0.28])
    with col_input:
        input_mode = st.radio("Input type", ["📝 Text paste", "🖼️ Screenshot", "🎙️ Voice note", "📧 Email Phishing"], horizontal=True, key="citizen_input")
    with col_loc:
        _all_cities = cities_list
        user_location = st.selectbox("📍 Your Location", _all_cities,
                                     index=_all_cities.index("Karachi") if "Karachi" in _all_cities else 0,
                                     key="user_location")

    # ---- Clear stale results when input mode changes ----
    if st.session_state.get("_last_input_mode") != input_mode:
        for _stale_key in [
            "citizen_result", "vision_forensics", "email_phishing_result",
            "email_phishing_text", "email_phishing_area",
        ]:
            st.session_state.pop(_stale_key, None)
        st.session_state.raw_text = ""
        st.session_state["_last_input_mode"] = input_mode

    if "raw_text" not in st.session_state:
        st.session_state.raw_text = ""

    # ---- Input handling ----
    if input_mode == "📝 Text paste":
        # Apply any pending example load BEFORE the widget is instantiated
        if "load_example" in st.session_state:
            st.session_state.raw_text = st.session_state.pop("load_example")

        # No key= so value= is always respected (keyed widgets ignore value= after first render)
        raw_text = st.text_area(
            "Paste your message here",
            value=st.session_state.raw_text,
            height=160,
            placeholder="Paste any message in Urdu, Arabic, Spanish, or English — WhatsApp forwards, SMS scams, news...",
        )
        if raw_text != st.session_state.raw_text:
            st.session_state.raw_text = raw_text

        # ---- Character counter + Try-an-example shortcuts ----
        _cc_col, _ex_label_col = st.columns([0.25, 0.75])
        with _cc_col:
            _char_n = len(st.session_state.raw_text)
            if _char_n > 0:
                st.caption(f"📏 {_char_n:,} characters")
        if not st.session_state.raw_text.strip():
            st.caption("💡 **Try an example:**")
            _ex1, _ex2, _ex3 = st.columns(3)
            with _ex1:
                if st.button("📱 WhatsApp Scam", key="ex_whatsapp", help="Load a sample WhatsApp scam message", use_container_width=True):
                    st.session_state["load_example"] = "URGENT: Your bank account will be blocked in 24 hours. Verify your identity now: bit.ly/verify-pkbank"
                    st.rerun()
            with _ex2:
                if st.button("📰 Fake Scheme", key="ex_fakenews", help="Load a sample fake government scheme", use_container_width=True):
                    st.session_state["load_example"] = "BREAKING: PM announces free Rs 50,000 for every Pakistani citizen. Apply before midnight at pm-relief-fund.com"
                    st.rerun()
            with _ex3:
                if st.button("💊 Health Misinfo", key="ex_health", help="Load a sample health misinformation", use_container_width=True):
                    st.session_state["load_example"] = "Doctors don't want you to know: drinking hot water with lemon and turmeric cures cancer in 7 days. Share with everyone!"
                    st.rerun()

    elif input_mode == "🖼️ Screenshot":
        img_file = st.file_uploader("Upload a screenshot", type=["png","jpg","jpeg"], key="screenshot_upload")
        if img_file:
            from PIL import Image
            img = Image.open(img_file)
            st.image(img, caption="Uploaded Screenshot", width=300)
            if st.button("🔮 Analyze with AI Vision"):
                with st.spinner("AI is analyzing image forensics and extracting text..."):
                    img_bytes = img_file.getvalue()
                    from agents.misinfo_investigator import analyze_image_with_vision
                    vision_result = analyze_image_with_vision(img_bytes)
                    st.session_state.raw_text = vision_result.get("extracted_text", "")
                    st.session_state.vision_forensics = vision_result.get("forensic_analysis", "")
                st.rerun()

        if st.session_state.get("vision_forensics"):
            st.info(f"**🔍 Visual Forensics:** {st.session_state.vision_forensics}")

        if st.session_state.raw_text:
            st.text_area("Extracted Text", value=st.session_state.raw_text, height=100, key="screenshot_text_area")
            if st.session_state.screenshot_text_area != st.session_state.raw_text:
                st.session_state.raw_text = st.session_state.screenshot_text_area

    elif input_mode == "🎙️ Voice note":
        audio_file = st.file_uploader("Upload audio (wav, mp3)", type=["wav","mp3"], key="voice_upload")
        if audio_file:
            st.audio(audio_file)
            if st.button("🎙️ Transcribe with AI"):
                with tempfile.NamedTemporaryFile(delete=False, suffix=".wav") as tmp:
                    tmp.write(audio_file.read())
                    tmp_path = tmp.name
                with st.spinner("Whisper AI is transcribing your audio..."):
                    model = _load_whisper_model()
                    if model is None:
                        st.error("Audio transcription is not available in this deployment. Please type your text manually.")
                    else:
                        result = model.transcribe(tmp_path)
                        st.session_state.raw_text = result["text"]
                        st.rerun()
        if st.session_state.raw_text:
            st.text_area("Transcribed Text", value=st.session_state.raw_text, height=100, key="voice_text_area")
            if st.session_state.voice_text_area != st.session_state.raw_text:
                st.session_state.raw_text = st.session_state.voice_text_area

    elif input_mode == "📧 Email Phishing":
        st.markdown("""
        <div class='info-card' style='padding:0.85rem 1.2rem; margin-bottom:0.9rem;'>
            <strong>📧 AI-Powered Email Phishing Scanner</strong>
            <p style='margin:4px 0 0; color:#7a7268; font-size:0.86rem;'>
                Paste the full email text below — headers, body, links and all.
                Lumina uses a <strong>RAG index of 18,650 real phishing samples</strong> combined with
                an LLM to classify the email, fingerprint the campaign, dissect every link,
                and generate your personalised safety guide.
            </p>
        </div>
        """, unsafe_allow_html=True)

        if "email_phishing_text" not in st.session_state:
            st.session_state.email_phishing_text = ""

        email_input = st.text_area(
            "Paste email content here",
            value=st.session_state.email_phishing_text,
            height=220,
            placeholder="From: support@paypa1-secure.tk\nSubject: URGENT: Your account has been suspended\n\nDear Customer, We noticed unusual activity...",
            key="email_phishing_area",
        )
        if email_input != st.session_state.email_phishing_text:
            st.session_state.email_phishing_text = email_input

        st.markdown("<br>", unsafe_allow_html=True)
        if st.button("🔍 Scan Email for Phishing", key="scan_email_btn", width='content'):
            if not st.session_state.email_phishing_text.strip():
                st.warning("⚠️ Please paste the email content first.")
            else:
                _email_txt = st.session_state.email_phishing_text
                _ep_progress = st.progress(0, text="Initialising RAG index…")
                _ep_status   = st.empty()

                def _ep_step(n, total, label):
                    _ep_progress.progress(n / total, text=label)
                    _ep_status.markdown(f"""
                    <div class='info-card' style='padding:0.75rem 1.1rem; margin:0;'>
                        <ul class='ls-steps'>
                            {"".join([
                                f"<li class='ls-step done'>✅ {s}</li>" if i < n
                                else f"<li class='ls-step running'>⏳ {s}</li>" if i == n - 1
                                else f"<li class='ls-step pending'>○ {s}</li>"
                                for i, s in enumerate([
                                    "Loading RAG index",
                                    "Classifying email — LLM + RAG",
                                    "Phishing DNA fingerprinting",
                                    "Header & link forensics",
                                    "Generating safety report",
                                ])
                            ])}
                        </ul>
                    </div>
                    """, unsafe_allow_html=True)

                from agents.email_phishing_agent import (
                    classify_email, analyse_phishing_dna,
                    analyse_email_forensics, generate_safety_report,
                )

                _ep_step(1, 5, "Loading RAG index…")
                _ep_classification = classify_email(_email_txt)

                _ep_step(2, 5, "Classifying with LLM + RAG…")
                _ep_dna = analyse_phishing_dna(_email_txt, _ep_classification.get("rag_examples"))

                _ep_step(3, 5, "Fingerprinting phishing campaign…")
                _ep_forensics = analyse_email_forensics(_email_txt)

                _ep_step(4, 5, "Running header & link forensics…")
                _ep_safety = generate_safety_report(_email_txt, _ep_classification, _ep_dna)

                _ep_step(5, 5, "Building safety report…")
                _ep_progress.empty()
                _ep_status.empty()

                st.session_state["email_phishing_result"] = {
                    "classification": _ep_classification,
                    "dna": _ep_dna,
                    "forensics": _ep_forensics,
                    "safety": _ep_safety,
                    "email_text": _email_txt,
                }
                st.rerun()

    # ---- Render Email Phishing Results (persists across reruns) ----
    if input_mode == "📧 Email Phishing" and "email_phishing_result" in st.session_state:
        _ep = st.session_state["email_phishing_result"]
        _cls = _ep["classification"]
        _dna = _ep["dna"]
        _fors = _ep["forensics"]
        _safe = _ep["safety"]

        # ─── Top verdict banner ───────────────────────────────────────
        _ep_verdict = _cls.get("verdict", "Unknown")
        _ep_conf    = _cls.get("confidence", 0)
        _ep_risk    = _cls.get("risk_level", "Unknown")
        _is_phishing = "Phishing" in _ep_verdict

        _verdict_grad = (
            "linear-gradient(135deg,#b71c1c,#e53935)" if _is_phishing
            else "linear-gradient(135deg,#2e7d32,#43a047)"
        )
        _verdict_emoji = "🚨" if _is_phishing else "✅"
        _risk_color = {
            "Critical": "#b71c1c", "High": "#e65100",
            "Medium": "#f57f17", "Low": "#2e7d32"
        }.get(_ep_risk, "#9E9E9E")

        st.markdown(f"""
        <div style='text-align:center; padding:0.6rem 0 1.2rem;'>
            <div class="overall-badge" style="background:{_verdict_grad}; font-size:1.3rem; padding:0.7rem 2.2rem;">
                {_verdict_emoji}&nbsp; {_ep_verdict}
            </div>
            <div style='margin-top:0.6rem; display:flex; justify-content:center; gap:16px; flex-wrap:wrap;'>
                <span style='font-size:0.85rem; font-weight:700; color:{_risk_color};
                             background:{_risk_color}18; padding:4px 14px; border-radius:20px;'>
                    ⚠️ Risk: {_ep_risk}
                </span>
                <span style='font-size:0.85rem; font-weight:700; color:#4a4540;
                             background:#f0ede6; padding:4px 14px; border-radius:20px;'>
                    🎯 Confidence: {_ep_conf}%
                </span>
            </div>
        </div>
        """, unsafe_allow_html=True)

        st.markdown(f"<div class='info-card'><p style='margin:0; font-size:0.93rem; line-height:1.6;'>💡 {_cls.get('summary','')}</p></div>", unsafe_allow_html=True)

        # ─── 4 Feature Sub-tabs ────────────────────────────────────────
        _ep_t1, _ep_t2, _ep_t3, _ep_t4 = st.tabs([
            "🎯 Classifier",
            "🧬 Phishing DNA",
            "🔬 Header & Link Forensics",
            "🛡️ Safety Report",
        ])

        # ── Tab 1: Classifier ──────────────────────────────────────────
        with _ep_t1:
            st.markdown("<div class='ls-section-header'><div class='icon-box'>🎯</div><span>AI Email Classifier — LLM + RAG</span></div>", unsafe_allow_html=True)
            st.markdown(f"<p style='font-size:0.93rem;color:#7a7268;margin:0 0 0.9rem;'>RAG index searched <strong>{len(_cls.get('rag_examples', []))}</strong> nearest training emails from <strong>18,650</strong> worldwide samples.</p>", unsafe_allow_html=True)

            _flags = _cls.get("red_flags", [])
            _safe_sigs = _cls.get("safe_signals", [])

            if _flags:
                _flags_html = " ".join(
                    f"<span style='background:#fde0e0;color:#9c1f1f;padding:4px 13px;border-radius:20px;font-size:0.88rem;font-weight:600;'>🚩 {f}</span>"
                    for f in _flags
                )
                st.markdown(f"<p style='font-size:0.95rem;font-weight:700;margin:0.6rem 0 0.4rem;'>Red Flags Detected:</p>{_flags_html}", unsafe_allow_html=True)

            if _safe_sigs:
                _sigs_html = " ".join(
                    f"<span style='background:#e8f5e9;color:#1b5e20;padding:4px 13px;border-radius:20px;font-size:0.88rem;font-weight:600;'>✅ {s}</span>"
                    for s in _safe_sigs
                )
                st.markdown(f"<p style='font-size:0.95rem;font-weight:700;margin:0.8rem 0 0.4rem;'>Safe Signals:</p>{_sigs_html}", unsafe_allow_html=True)

            # RAG examples
            st.markdown("<p style='font-size:0.95rem;font-weight:700;margin:1rem 0 0.5rem;'>📚 Most Similar Training Emails (RAG Retrieved):</p>", unsafe_allow_html=True)
            for ex in _cls.get("rag_examples", [])[:4]:
                _ex_color = "#fde0e0" if "Phishing" in ex["label"] else "#e8f5e9"
                _ex_badge_color = "#9c1f1f" if "Phishing" in ex["label"] else "#1b5e20"
                _ex_emoji = "🚨" if "Phishing" in ex["label"] else "✅"
                st.markdown(f"""
                <div style='background:{_ex_color};border-radius:10px;padding:0.75rem 1.1rem;margin:0.4rem 0;'>
                    <span style='font-size:0.88rem;font-weight:700;color:{_ex_badge_color};'>{_ex_emoji} {ex["label"]} — similarity {ex["score"]:.3f}</span>
                    <p style='margin:6px 0 0;font-size:0.92rem;color:#4a4540;line-height:1.6;'>{ex["text"][:200]}…</p>
                </div>
                """, unsafe_allow_html=True)

        # ── Tab 2: Phishing DNA ────────────────────────────────────────
        with _ep_t2:
            st.markdown("<div class='ls-section-header'><div class='icon-box'>🧬</div><span>Phishing DNA — Campaign Fingerprint</span></div>", unsafe_allow_html=True)

            _arch = _dna.get("archetype", "Unknown")
            _camp = _dna.get("campaign_name", "Unknown")
            _regions = _dna.get("global_regions", [])
            _region_str = "  •  ".join(f"🌍 {r}" for r in _regions)

            st.markdown(f"""
            <div class="tactic-card" style="border-left:4px solid #FF8C42;">
                <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;flex-wrap:wrap;gap:8px;">
                    <strong style="font-size:1.05rem;">🧬 {_camp}</strong>
                    <span style="background:#fff0c2;color:#7a5500;padding:3px 12px;border-radius:20px;font-size:0.78rem;font-weight:700;">{_arch}</span>
                </div>
                <p style="margin:0 0 8px;color:#4a4540;font-size:0.88rem;line-height:1.6;">{_dna.get("why_dangerous","")}</p>
                <p style="margin:0 0 4px;font-size:0.83rem;color:#7a7268;">👤 Target: <strong>{_dna.get("target_profile","General users")}</strong></p>
                <p style="margin:0;font-size:0.82rem;color:#7a7268;">{_region_str}</p>
            </div>
            """, unsafe_allow_html=True)

            _tactics = _dna.get("tactics", [])
            if _tactics:
                st.markdown("**🎭 Psychological Tactics Used:**")
                for t in _tactics:
                    st.markdown(f"""
                    <div class="tactic-card">
                        <strong style="font-size:0.9rem;">🎭 {t.get("name","")}</strong>
                        <p style="margin:5px 0 0;color:#7a7268;font-size:0.86rem;line-height:1.5;">{t.get("explanation","")}</p>
                    </div>
                    """, unsafe_allow_html=True)

        # ── Tab 3: Forensics ───────────────────────────────────────────
        with _ep_t3:
            st.markdown("<div class='ls-section-header'><div class='icon-box'>🔬</div><span>Header & Link Forensics</span></div>", unsafe_allow_html=True)

            _headers = _fors.get("headers", {})
            _overall_risk = _fors.get("overall_risk", 0)
            _trust = _fors.get("sender_trust_score", 100)
            _risk_fill_color = "#e53935" if _overall_risk > 70 else "#FF9800" if _overall_risk > 40 else "#4CAF50"

            _hdr_col1, _hdr_col2 = st.columns(2)
            with _hdr_col1:
                st.markdown(f"""
                <div class="info-card" style="padding:1rem 1.2rem;">
                    <p style="margin:0 0 6px;font-weight:700;font-size:0.88rem;">📨 Extracted Headers</p>
                    <p style="margin:2px 0;font-size:0.83rem;"><strong>From:</strong> {_headers.get("from","—") or "—"}</p>
                    <p style="margin:2px 0;font-size:0.83rem;"><strong>Reply-To:</strong> {_headers.get("reply_to","—") or "—"}</p>
                    <p style="margin:2px 0;font-size:0.83rem;"><strong>Subject:</strong> {_headers.get("subject","—") or "—"}</p>
                    <p style="margin:2px 0;font-size:0.83rem;"><strong>To:</strong> {_headers.get("to","—") or "—"}</p>
                </div>
                """, unsafe_allow_html=True)
            with _hdr_col2:
                st.markdown(f"""
                <div class="info-card" style="padding:1rem 1.2rem;">
                    <p style="margin:0 0 6px;font-weight:700;font-size:0.88rem;">🛡️ Trust Scores</p>
                    <p style="margin:2px 0 8px;font-size:0.83rem;">Sender Trust: <strong style="color:{'#2e7d32' if _trust>70 else '#e65100' if _trust>40 else '#b71c1c'};">{_trust}/100</strong></p>
                    <div class="risk-gauge"><div class="risk-fill" style="width:{_trust}%;background:{'#4CAF50' if _trust>70 else '#FF9800' if _trust>40 else '#e53935'};"></div></div>
                    <p style="margin:10px 0 4px;font-size:0.83rem;">Overall Risk: <strong style="color:{_risk_fill_color};">{_overall_risk}/100</strong></p>
                    <div class="risk-gauge"><div class="risk-fill" style="width:{_overall_risk}%;background:{_risk_fill_color};"></div></div>
                </div>
                """, unsafe_allow_html=True)

            # Keyword hits
            _kw_hits = _fors.get("keyword_hits", [])
            if _kw_hits:
                _kw_html = " ".join(
                    f"<span style='background:#fff0c2;color:#7a5500;padding:2px 9px;border-radius:20px;font-size:0.73rem;font-weight:600;'>⚡ {k}</span>"
                    for k in _kw_hits
                )
                st.markdown(f"**⚡ Suspicious Keywords Found:**<br>{_kw_html}", unsafe_allow_html=True)

            # URL analysis
            _urls = _fors.get("url_analysis", [])
            if _urls:
                st.markdown("**🔗 Link Analysis:**")
                for ua in _urls:
                    _u_risk = ua.get("suspicion_score", 0)
                    _u_color = "#e53935" if _u_risk > 60 else "#FF9800" if _u_risk > 30 else "#4CAF50"
                    _u_flags_html = " ".join(
                        f"<span style='background:#fde0e0;color:#9c1f1f;padding:2px 8px;border-radius:20px;font-size:0.7rem;font-weight:600;'>⚠️ {fl}</span>"
                        for fl in ua.get("flags", [])
                    )
                    st.markdown(f"""
                    <div class="verdict-card" style="border-left:4px solid {_u_color}; padding:0.8rem 1rem; margin:0.4rem 0;">
                        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;">
                            <span style="font-size:0.82rem;font-weight:700;color:{_u_color};">Suspicion {_u_risk}/100</span>
                        </div>
                        <div class="risk-gauge"><div class="risk-fill" style="width:{_u_risk}%;background:{_u_color};"></div></div>
                        <p style="margin:6px 0 2px;font-size:0.8rem;font-family:monospace;color:#4a4540;">{ua.get("url","")[:80]}</p>
                        <div style="margin-top:5px;">{_u_flags_html}</div>
                    </div>
                    """, unsafe_allow_html=True)
            elif not _headers.get("urls"):
                st.info("No URLs detected in this email.")

            # LLM assessment
            if _fors.get("llm_assessment"):
                st.markdown("**🤖 AI Forensic Assessment:**")
                st.info(_fors["llm_assessment"])

        # ── Tab 4: Safety Report ───────────────────────────────────────
        with _ep_t4:
            st.markdown("<div class='ls-section-header'><div class='icon-box'>🛡️</div><span>Your Personalised Safety Report</span></div>", unsafe_allow_html=True)

            st.markdown(f"""
            <div class="ls-card" style="border-left:4px solid {'#e53935' if _is_phishing else '#2e7d32'};">
                <p style="margin:0 0 6px;font-weight:700;font-size:0.95rem;">🎯 What the Attacker Wants</p>
                <p style="margin:0;font-size:0.9rem;color:#4a4540;line-height:1.6;">{_safe.get("attacker_goal","")}</p>
            </div>
            """, unsafe_allow_html=True)

            st.markdown(f"""
            <div class="ls-card" style="border-left:4px solid #e65100;">
                <p style="margin:0 0 6px;font-weight:700;font-size:0.95rem;">⚠️ If You Follow These Instructions…</p>
                <p style="margin:0;font-size:0.9rem;color:#4a4540;line-height:1.6;">{_safe.get("if_you_comply","")}</p>
            </div>
            """, unsafe_allow_html=True)

            _actions = _safe.get("immediate_actions", [])
            if _actions:
                st.markdown("**✅ What To Do Right Now:**")
                for i, act in enumerate(_actions, 1):
                    st.markdown(f"""
                    <div style='display:flex;align-items:flex-start;gap:10px;padding:6px 0;'>
                        <span style='background:linear-gradient(135deg,#E5A100,#FF8C42);color:#fff;font-weight:700;
                                     border-radius:50%;width:24px;height:24px;display:flex;align-items:center;
                                     justify-content:center;font-size:0.78rem;flex-shrink:0;'>{i}</span>
                        <span style='font-size:0.9rem;color:#1a1714;line-height:1.5;'>{act}</span>
                    </div>
                    """, unsafe_allow_html=True)

            # Full report
            if _safe.get("report_text"):
                st.markdown("**📄 Full Safety Summary:**")
                st.info(_safe["report_text"])

            # Shareable warning
            st.markdown("<div class='ls-section-header'><div class='icon-box'>📤</div><span>Forward This Warning to Your Contacts</span></div>", unsafe_allow_html=True)
            st.caption("Copy this message and send it to anyone who may receive the same email.")
            st.code(_safe.get("warning_message", ""), language="text")

        # ─── Community Reporting for Email Scams ───────────────────────
        st.markdown("<hr class='ls-divider'>", unsafe_allow_html=True)
        st.markdown("<div class='ls-section-header'><div class='icon-box'>🌍</div><span>Report This Email Scam to Community</span></div>", unsafe_allow_html=True)
        _ep_share = st.checkbox("📢 Share this email scam verdict with the community map", key="ep_share_consent")
        if _ep_share:
            _ep_cities = cities_list
            _ep_city = st.selectbox("📍 Report from city", _ep_cities, key="ep_report_city",
                                    index=_ep_cities.index("Karachi") if "Karachi" in _ep_cities else 0)
            if st.button("📤 Submit Email Scam Report", key="ep_submit_report"):
                sub_id = log_submission(_ep["email_text"], "EmailPhishing", "app")
                _ep_verdict_val = "SCAM" if _is_phishing else "TRUE"
                log_heatmap(_ep_city, "email_phishing", _ep_verdict_val)
                if _is_phishing and not check_feed_duplicate(_ep["email_text"][:100]):
                    log_to_feed(sub_id, "SCAM", _ep["email_text"][:100] + "…")
                st.success(f"✅ Email scam reported from **{_ep_city}**. Thank you!")

    # ---- Analyze Button (non-email modes) — hidden once results are shown ----
    if input_mode != "📧 Email Phishing" and "citizen_result" not in st.session_state:
        st.markdown("<br>", unsafe_allow_html=True)
        if st.button("🔍 Analyze this message", key="analyze_citizen", width='content'):
            if not st.session_state.raw_text.strip():
                st.warning("⚠️ Please paste or upload some content first.")
            else:
                raw_text = st.session_state.raw_text
                sub_hash = submission_hash(raw_text)
                demo = get_cached_result(sub_hash)

                context_data = {}
                claims = []
                _research_text = ""

                if demo:
                    verdicts = demo["verdicts"]
                    tactics = demo["tactics"]
                    url_checks = demo.get("url_checks", [])
                    entities = {}
                else:
                    # ── Step-by-step loading feedback ──
                    progress_bar = st.progress(0, text="Starting analysis…")
                    status_box = st.empty()

                    def _step(n, total, label):
                        progress_bar.progress(n / total, text=label)
                        status_box.markdown(f"""
                        <div class='info-card' style='padding:0.9rem 1.2rem; margin:0;'>
                            <ul class='ls-steps'>
                                {"".join([
                                    f"<li class='ls-step done'>✅ {s}</li>" if i < n
                                    else f"<li class='ls-step running'>⏳ {s}</li>" if i == n-1
                                    else f"<li class='ls-step pending'>○ {s}</li>"
                                    for i, s in enumerate([
                                        "Translating & extracting entities",
                                        "Decomposing claims",
                                        "Verifying each claim",
                                        "Detecting manipulation tactics",
                                        "Checking URLs for phishing",
                                        "Generating verdict card",
                                    ])
                                ])}
                            </ul>
                        </div>
                        """, unsafe_allow_html=True)

                    _step(1, 6, "Translating & extracting entities…")
                    trans = translate_and_extract(raw_text)
                    norm = trans.get("normalised_text", raw_text)
                    detected_language = trans.get("detected_language", "English")
                    entities = trans.get("entities", {})

                    _step(2, 6, "Decomposing into individual claims…")
                    context_data = split_into_claims(norm)
                    context_data["full_message"] = norm
                    claims = context_data.get("claims", [])

                    _step(3, 6, "Verifying message against live web…")
                    from agents.searcher import verify_message as _verify_message

                    # Fast local fake-URL pre-check — skip Gemini if already busted
                    all_cta_urls = [c["text"] for c in context_data.get("ctas", []) if c.get("type") == "url"]
                    fake_url_result = None
                    for _u in all_cta_urls:
                        _r = check_fake_url(_u)
                        if _r["verdict"] == "FAKE_SITE":
                            fake_url_result = _r
                            break

                    if fake_url_result:
                        _fake_ev = (
                            f"🚨 FAKE LINK DETECTED: '{fake_url_result.get('real_url', '')}' is NOT a legitimate site. "
                            f"Risk score: {fake_url_result.get('risk_score', 'N/A')}/100."
                        )
                        msg_result = {
                            "overall_verdict": "FALSE",
                            "overall_confidence": 99,
                            "overall_evidence": _fake_ev,
                            "breakdown": [{"point": "Fake URL detected", "verdict": "FALSE", "explanation": _fake_ev}],
                            "source_urls": [],
                        }
                    else:
                        # ONE Gemini call — full message in, Gemini searches + self-breaks-down
                        msg_result = _verify_message(norm, context_data)

                    # Map Gemini's self-generated breakdown into (claim, verdict) pairs for the card
                    _ov = msg_result.get("overall_verdict", "UNVERIFIABLE")
                    _oc = msg_result.get("overall_confidence", 50)
                    _src = msg_result.get("source_urls", [])
                    _research_text = msg_result.get("gemini_research", "")
                    breakdown = msg_result.get("breakdown", [])
                    if breakdown:
                        verdicts = [
                            (
                                {"text": b.get("point", ""), "type": "general"},
                                {
                                    "verdict": _ov,
                                    "confidence": _oc,
                                    "evidence": b.get("explanation", b.get("evidence", "")),
                                    "source_urls": _src,
                                    "source_tier": 3,
                                },
                            )
                            for b in breakdown
                        ]
                    else:
                        verdicts = [(
                            {"text": norm[:200], "type": "general"},
                            {"verdict": _ov, "confidence": _oc,
                             "evidence": msg_result.get("overall_evidence", ""), "source_urls": _src, "source_tier": 3},
                        )]

                    _step(4, 6, "Detecting psychological manipulation tactics…")
                    tactics = analyse_tactics(norm)

                    _step(5, 6, "Checking URLs for phishing / scam patterns…")
                    url_checks = []
                    for u in entities.get("urls", []):
                        url_checks.append(check_fake_url(u))

                    _step(6, 6, "Building your verdict card…")
                    card = generate_citizen_card(verdicts, tactics, url_checks, entities, detected_language)

                    progress_bar.empty()
                    status_box.empty()

                if demo:
                    card = generate_citizen_card(verdicts, tactics, url_checks, entities, "English")

                # ── Persist results so the display survives chat reruns ──
                st.session_state["citizen_result"] = {
                    "card": card, "verdicts": verdicts, "tactics": tactics,
                    "url_checks": url_checks, "entities": entities,
                    "context_data": context_data, "_research_text": _research_text,
                    "sub_hash": sub_hash, "raw_text": raw_text, "claims": claims,
                }
                st.toast("✅ Analysis complete!", icon="🛡️")
                st.rerun()

    # ---- Render citizen results (persists across chat reruns) ----
    if "citizen_result" in st.session_state:
        _cr = st.session_state["citizen_result"]
        card           = _cr["card"]
        verdicts       = _cr["verdicts"]
        tactics        = _cr["tactics"]
        url_checks     = _cr["url_checks"]
        entities       = _cr["entities"]
        context_data   = _cr["context_data"]
        _research_text = _cr["_research_text"]
        sub_hash       = _cr["sub_hash"]
        raw_text       = _cr["raw_text"]
        claims         = _cr["claims"]

        # ---------- New Analysis button ----------
        if st.button("🔄 New Analysis", key="clear_citizen_results", help="Clear results and start over", width='content'):
            del st.session_state["citizen_result"]
            st.session_state.raw_text = ""
            st.rerun()

        # ---------- Verdict Display ----------
        st.markdown("<hr class='ls-divider'>", unsafe_allow_html=True)
        badge_color = {
            "TRUE": "linear-gradient(135deg,#2e7d32,#43a047)",
            "FALSE": "linear-gradient(135deg,#b71c1c,#e53935)",
            "FAKE": "linear-gradient(135deg,#b71c1c,#e53935)",
            "SCAM": "linear-gradient(135deg,#e65100,#ff6d00)",
            "MANIPULATED": "linear-gradient(135deg,#f57f17,#fbc02d)",
            "MIXTURE": "linear-gradient(135deg,#c88b00,#E5A100)",
        }.get(card["overall_label"], "linear-gradient(135deg,#9E9E9E,#bdbdbd)")
        overall_emoji = {
            "TRUE": "✅", "FALSE": "❌", "FAKE": "🚫",
            "SCAM": "🚨", "MANIPULATED": "⚠️", "MIXTURE": "🟡",
        }.get(card["overall_label"], "❓")
        st.markdown(f"""
        <div style='text-align:center; padding: 0.5rem 0 1rem;'>
            <div class="overall-badge" style="background:{badge_color};">
                {overall_emoji}&nbsp; {card['overall_label']}
            </div>
        </div>
        """, unsafe_allow_html=True)

        # ---------- Metadata & CTA Scrutiny ----------
        if context_data and (context_data.get("ctas") or context_data.get("metadata", {}).get("locations")):
            with st.expander("🔍 Deep Inspection — Locations, Dates & CTAs"):
                cols = st.columns(2)
                with cols[0]:
                    st.markdown("**📍 Locations & Dates mentioned**")
                    for loc in context_data.get("metadata", {}).get("locations", []):
                        st.write(f"- {loc}")
                    for dt in context_data.get("metadata", {}).get("dates", []):
                        st.write(f"- 🗓️ {dt}")
                with cols[1]:
                    st.markdown("**🔗 Call-to-Action links detected**")
                    for cta in context_data.get("ctas", []):
                        st.write(f"- {cta['text']} `({cta['type']})`")

        # ---------- Individual Claim Verdicts ----------
        if _research_text:
            st.markdown("<div class='ls-section-header'><div class='icon-box'>🔍</div><span>What We Found</span></div>", unsafe_allow_html=True)
            st.info(_research_text)

        st.markdown("<div class='ls-section-header'><div class='icon-box'>📋</div><span>Claim Breakdown</span></div>", unsafe_allow_html=True)
        for item in card["verdicts"]:
            label = item["label"]
            emoji = "✅" if label == "TRUE" else "❌" if label in ("FALSE","FAKE") else "🚨" if label == "SCAM" else "⚠️" if label == "MANIPULATED" else "🟡"
            conf = item.get("confidence", 0)
            conf_color = "#4CAF50" if conf > 70 else "#FF9800" if conf > 40 else "#f44336"
            badge_cls = f"badge-{label.lower()}"
            st.markdown(f"""
            <div class="verdict-card">
                <div style="display:flex; align-items:center; justify-content:space-between; flex-wrap:wrap; gap:4px; margin-bottom:8px;">
                    <span class="severity-badge {badge_cls}">{emoji} {label}</span>
                    <span style="font-size:0.78rem; color:#7a7268; font-weight:600;">Confidence {conf}%</span>
                </div>
                <div class="risk-gauge"><div class="risk-fill" style="width:{conf}%; background:linear-gradient(90deg,{conf_color},{conf_color}cc);"></div></div>
                <p style="margin:10px 0 4px; font-weight:600; font-size:0.92rem;">{item['claim'][:180]}</p>
                <p style="margin:0; color:#7a7268; font-size:0.85rem; line-height:1.5;">{item["evidence"]}</p>
            </div>
            """, unsafe_allow_html=True)

        # ---------- URL Danger Warnings ----------
        for uw in card["url_warnings"]:
            flags_html = " ".join(
                f"<span style='background:#fde0e0;color:#9c1f1f;padding:2px 9px;border-radius:20px;font-size:0.72rem;font-weight:600;'>⚠️ {flag}</span>"
                for flag in uw.get("flags", [])
            )
            risk_pct = min(100, uw.get("risk_score", 0))
            st.markdown(f"""
            <div class="tactic-card" style="border-left:4px solid #e53935;">
                <div style="display:flex;align-items:center;gap:10px;margin-bottom:10px;">
                    <span style="font-size:1.4rem;">🚨</span>
                    <div>
                        <strong style="font-size:0.95rem;">Dangerous Link — Risk {risk_pct}/100</strong><br>
                        <span style="font-size:0.8rem;color:#7a7268;">Real site: <strong>{uw['url']}</strong></span>
                    </div>
                </div>
                <div class="risk-gauge"><div class="risk-fill" style="width:{risk_pct}%;background:linear-gradient(90deg,#e53935,#ff6d00);"></div></div>
                <div style="margin:10px 0 6px;">{flags_html}</div>
                <p style="margin:6px 0 3px;font-size:0.88rem;">🔍 {uw.get('why_dangerous','')}</p>
                <p style="margin:0;font-size:0.85rem;color:#7a7268;">⚠️ {uw.get('what_can_happen','')}</p>
            </div>
            """, unsafe_allow_html=True)

        # ---------- Community Alert ----------
        try:
            from data.db import get_heatmap_data
            h_data = get_heatmap_data()
            city_count = sum(1 for row in h_data if row["city"] == user_location and row["verdict"] in ["FAKE", "SCAM", "FALSE", "MANIPULATED"])
            if city_count > 0:
                st.warning(f"📍 **Community Alert:** {city_count} similar scams reported in **{user_location}** recently. Stay vigilant!")
        except:
            pass

        # ---------- Manipulation Tactics ----------
        if card["tactics"]:
            st.markdown("<div class='ls-section-header'><div class='icon-box'>🎭</div><span>How You're Being Manipulated</span></div>", unsafe_allow_html=True)
            for t in card["tactics"]:
                st.markdown(f"""
                <div class="tactic-card">
                    <strong style="font-size:0.9rem;">🎭 {t['tactic']}</strong>
                    <p style="margin:6px 0 0; color:#7a7268; font-size:0.87rem; line-height:1.5;">{t['explanation']}</p>
                </div>
                """, unsafe_allow_html=True)

        # ---------- AI Narrative Attribution (fingerprinting) ----------
        if card["overall_label"] in ("FALSE", "FAKE", "SCAM", "MANIPULATED", "MIXTURE"):
            st.markdown("<div class='ls-section-header'><div class='icon-box'>🧬</div><span>Narrative Fingerprint — Which Campaign Is This?</span></div>", unsafe_allow_html=True)
            _narr_key = f"narrative_cluster_{sub_hash}"
            if _narr_key not in st.session_state:
                with st.spinner("🧠 Matching against known disinformation campaigns…"):
                    from agents.narrator import identify_narrative_cluster
                    _ev_sum = verdicts[0][1].get("evidence", "") if verdicts else ""
                    st.session_state[_narr_key] = identify_narrative_cluster(
                        raw_text, card["overall_label"], _ev_sum
                    )
            nc = st.session_state[_narr_key]
            _nc_conf_color = {"High": "#b71c1c", "Medium": "#e65100", "Low": "#4CAF50"}.get(nc.get("confidence", "Low"), "#9E9E9E")
            _tactics_html = " ".join(
                f"<span style='background:#fff0c2;color:#7a5500;padding:2px 10px;border-radius:20px;font-size:0.72rem;font-weight:600;'>{t}</span>"
                for t in nc.get("tactics_used", [])
            )
            _geo_html = ", ".join(f"🌍 {g}" for g in nc.get("geographic_spread", []))
            st.markdown(f"""
            <div class="tactic-card" style="border-left:4px solid {_nc_conf_color};">
                <div style="display:flex;align-items:flex-start;justify-content:space-between;flex-wrap:wrap;gap:6px;margin-bottom:8px;">
                    <strong style="font-size:1rem;color:#1a1714;">🧬 {nc.get('cluster_name','Unknown Cluster')}</strong>
                    <span style="font-size:0.75rem;font-weight:700;color:{_nc_conf_color};background:{_nc_conf_color}18;
                                 padding:3px 12px;border-radius:20px;white-space:nowrap;">{nc.get('confidence','?')} Confidence Match</span>
                </div>
                <p style="margin:0 0 8px;font-size:0.88rem;color:#4a4540;line-height:1.6;">{nc.get('description','')}</p>
                <div style="display:flex;gap:20px;font-size:0.82rem;color:#7a7268;margin-bottom:8px;flex-wrap:wrap;">
                    <span>📊 Seen ~<strong style="color:{_nc_conf_color};">{nc.get('similar_count',0)}</strong> times</span>
                    <span>🗓️ First seen: <strong>{nc.get('first_seen','?')}</strong></span>
                    <span>{_geo_html}</span>
                </div>
                <div style="margin-bottom:6px;">{_tactics_html}</div>
                <p style="margin:4px 0 0;font-size:0.82rem;color:#9c1f1f;">⚠️ {nc.get('why_dangerous','')}</p>
            </div>
            """, unsafe_allow_html=True)
        st.markdown("<div class='ls-section-header'><div class='icon-box'>📤</div><span>Share This Correction</span></div>", unsafe_allow_html=True)
        st.caption("Copy and forward this fact-checked reply to whoever sent you this message:")
        st.code(card["whatsapp_reply"], language="text")

        # ---------- Action Guide ----------
        st.info(f"💡 **What to do:** {card['action_guide']}")

        # ---------- Multilingual Explainer Bot ----------
        st.markdown("<div class='ls-section-header'><div class='icon-box'>💬</div><span>Ask Lumina — Follow-Up Questions</span></div>", unsafe_allow_html=True)
        st.caption('Ask anything: "Why is this fake?", "What should I tell my parents?", "Is there any truth in it?" — answered in plain language.')

        _chat_key = f"explainer_chat_{sub_hash}"
        _ctx_key   = f"explainer_ctx_{sub_hash}"
        if _chat_key not in st.session_state:
            st.session_state[_chat_key] = []
        if _ctx_key not in st.session_state:
            _ev_ctx = verdicts[0][1].get("evidence", "") if verdicts else ""
            st.session_state[_ctx_key] = (
                f"You are Lumina Shield, a friendly AI fact-checker. "
                f"The user just had a message verified. "
                f"Verdict: {card['overall_label']} (confidence {verdicts[0][1].get('confidence',75) if verdicts else '?'}%). "
                f"Key evidence: {_ev_ctx[:400]}. "
                f"Original message snippet: {raw_text[:300]}. "
                f"Answer follow-up questions in simple, friendly language. "
                f"If the user writes in Urdu, Roman Urdu, reply in Roman Urdu or in the same language as of the original message else in english"
                f"Keep answers under 4 sentences."
            )

        # Render chat history
        for _msg in st.session_state[_chat_key]:
            with st.chat_message(_msg["role"]):
                st.markdown(_msg["content"])

        if _user_q := st.chat_input("Ask a follow-up question…", key=f"chat_input_{sub_hash}"):
            st.session_state[_chat_key].append({"role": "user", "content": _user_q})
            with st.chat_message("user"):
                st.markdown(_user_q)

            with st.chat_message("assistant"):
                _placeholder = st.empty()
                _full_resp = ""
                try:
                    import groq as _groq_sdk
                    _groq_client = _groq_sdk.Groq(api_key=os.getenv("GROQ_API_KEY"), max_retries=0, timeout=20.0)
                    _messages = [{"role": "system", "content": st.session_state[_ctx_key]}]
                    for _m in st.session_state[_chat_key][-8:]:   # keep last 8 turns
                        _messages.append({"role": _m["role"], "content": _m["content"]})
                    _stream = _groq_client.chat.completions.create(
                        model="llama-3.1-8b-instant",
                        messages=_messages,
                        stream=True,
                        max_tokens=400,
                        temperature=0.6,
                    )
                    for _chunk in _stream:
                        _delta = (_chunk.choices[0].delta.content or "")
                        _full_resp += _delta
                        _placeholder.markdown(_full_resp + "▌")
                    _placeholder.markdown(_full_resp)
                except Exception as _ce:
                    _full_resp = f"Sorry, I couldn't respond right now: {_ce}"
                    _placeholder.markdown(_full_resp)
                st.session_state[_chat_key].append({"role": "assistant", "content": _full_resp})

        # ---------- Reporting Buttons ----------
        st.markdown("<div class='ls-section-header'><div class='icon-box'>📞</div><span>Report This to Authorities</span></div>", unsafe_allow_html=True)
        col1, col2, col3, col4 = st.columns(4)
        with col1: st.link_button("🚨 FIA Cybercrime", "https://complaint.fia.gov.pk")
        with col2: st.link_button("📡 PTA Complaint", "https://pta.gov.pk/en/consumer-support/complaints")
        with col3: st.link_button("🏦 SECP Fraud", "https://www.secp.gov.pk/complaint/")
        with col4: st.link_button("🛡️ NCERT", "https://ncart.gov.pk/report/")

        # ---------- Shareable Verdict Card (PNG) ----------
        st.markdown("<div class='ls-section-header'><div class='icon-box'>🖼️</div><span>Shareable Verdict Card</span></div>", unsafe_allow_html=True)
        st.caption("Download a beautiful PNG card to share on WhatsApp, Twitter/X, or any social platform.")
        _top_claim_text = verdicts[0][0].get("text", "") if verdicts else raw_text[:120]
        _top_evidence   = verdicts[0][1].get("evidence", "") if verdicts else ""
        try:
            from utils.report_generator import generate_verdict_card_png
            _card_png = generate_verdict_card_png(
                verdict_label=card["overall_label"],
                confidence=verdicts[0][1].get("confidence", 75) if verdicts else 75,
                claim_snippet=_top_claim_text,
                evidence_snippet=_top_evidence,
                report_url="https://luminashield.app",
            )
            _png_col1, _png_col2 = st.columns([0.5, 0.5])
            with _png_col1:
                st.image(_card_png, caption="Preview — right-click to copy", width='stretch')
            with _png_col2:
                st.download_button(
                    "⬇️ Download Verdict Card (PNG)",
                    data=_card_png,
                    file_name=f"lumina_verdict_{card['overall_label'].lower()}.png",
                    mime="image/png",
                    width='stretch',
                )
                st.caption("Share this card on WhatsApp, Twitter/X, or Instagram Stories to spread awareness and protect others.")
        except Exception as _e:
            st.info(f"Card generation unavailable: {_e}")

        # ---------- Opt-in Community Reporting ----------
        st.markdown("<hr class='ls-divider'>", unsafe_allow_html=True)
        st.markdown("<div class='ls-section-header'><div class='icon-box'>🌍</div><span>Help Others — Report to Community</span></div>", unsafe_allow_html=True)

        _rpt_col1, _rpt_col2 = st.columns([0.55, 0.45])
        with _rpt_col1:
            share_consent = st.checkbox(
                "📢 Share this verdict anonymously with the community map",
                value=False, key="share_consent",
                help="Adds this report to the Global Dashboard heatmap and feed so others in your city can be warned."
            )
        with _rpt_col2:
            # Dynamic city — pre-select user_location chosen at top
            _cities = cities_list
            report_city = st.selectbox(
                "📍 Report city",
                _cities,
                index=_cities.index(user_location) if user_location in _cities else 0,
                key="report_city",
                help="Which city should this report be attributed to on the heatmap?"
            )

        if share_consent:
            if st.button("📤 Submit Community Report", key="submit_report_btn", use_container_width=True):
                sub_id = log_submission(raw_text, "Citizen", "app")
                for idx, (_, v) in enumerate(verdicts):
                    log_verdict(sub_id, idx, v["verdict"], v.get("confidence", 0),
                                v.get("evidence", ""),
                                json.dumps([t["tactic"] for t in tactics]))
                _cat = claims[0].get("type", "general") if claims else "general"
                _verdict_val = verdicts[0][1]["verdict"] if verdicts else card["overall_label"]
                log_heatmap(report_city, _cat, _verdict_val)
                if card["overall_label"] in ["FAKE", "SCAM", "FALSE", "MANIPULATED"]:
                    if not check_feed_duplicate(raw_text[:100]):
                        log_to_feed(sub_id, card["overall_label"], raw_text[:100] + "…")
                st.success(f"✅ Reported anonymously from **{report_city}**. Thank you for protecting others!")
        else:
            st.caption("Your analysis is private by default. Tick the checkbox above to contribute to the community map.")
