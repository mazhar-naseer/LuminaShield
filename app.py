"""Lumina Shield — entry point.

This used to be a single 3,255-line file mixing page config, 730 lines of
inline CSS, and the full render logic for all three tabs. It's now a thin
orchestrator: load config, wire up the sidebar, and dispatch each tab to
its own module under ui/. All the actual tab logic moved to:

    ui/basic_mode.py     — Basic Mode (citizen fact-checker)
    ui/cyber_analyst.py  — Cyber Analyst (Basic + Deep OSINT)
    ui/dashboard.py       — Global Dashboard
    ui/theme.py           — CSS + decorative markup loader
"""
import streamlit as st
from dotenv import load_dotenv

load_dotenv()

from core.settings import check_environment
from data.db import init_db, get_all_city_names
from ui.theme import inject_design_system
from ui.basic_mode import render_basic_mode
from ui.cyber_analyst import render_cyber_analyst_tab
from ui.dashboard import render_dashboard

init_db()

st.set_page_config(
    page_title="Lumina Shield",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed",
)


@st.cache_data(ttl=300)
def _cities_list():
    """Cache the city list for 5 min — it never changes at runtime."""
    return get_all_city_names()



def _render_sidebar():
    with st.sidebar:
        st.markdown("### ⚙️ Developer Settings")
        st.session_state.demo_mode = st.toggle(
            "🚀 Demo Mode (Mock APIs)", value=False,
            help="Enable to bypass API rate limits during pitch.",
        )

        st.markdown("---")
        st.markdown("### 💾 Disk Cache")
        try:
            from utils.disk_cache import cache_stats, cache_purge_expired
            stats = cache_stats()
            if stats:
                for ns, info in stats.items():
                    st.caption(f"**{ns}**: {info['entries']} entries · {info['total_hits']} hits")
            else:
                st.caption("Cache empty")
            if st.button("🗑️ Purge Expired", key="purge_cache"):
                n = cache_purge_expired()
                st.success(f"Removed {n} expired entries")
        except Exception:
            st.caption("Cache unavailable")

        env_warnings = check_environment()
        if env_warnings:
            st.markdown("---")
            st.markdown("### ⚠️ Configuration")
            for w in env_warnings:
                st.warning(w, icon="⚠️")


def _render_header():
    st.markdown("""
    <div class="ls-header">
        <h1>🛡️ Lumina Shield</h1>
        <div class="tagline">Global AI-Powered Misinformation &amp; Cyber Threat Defense Platform</div>
        <div class="badge-row">
            <span class="ls-badge">🤖 Llama 3.3/Gemini 2.5</span>
            <span class="ls-badge">🌐 Real-Time OSINT</span>
            <span class="ls-badge">🔬 20+ Intel Sources</span>
            <span class="ls-badge">🧬 MITRE ATT&amp;CK</span>
            <span class="ls-badge">📧 Email Phishing AI</span>
            <span class="ls-badge">🇵🇰 Multilingual</span>
        </div>
    </div>
    """, unsafe_allow_html=True)


def main():
    _render_sidebar()
    inject_design_system()
    _render_header()

    tab1, tab2, tab3 = st.tabs(["🌍 Basic Mode", "🔍 Cyber Analyst", "📊 Global Dashboard"])

    with tab1:
        render_basic_mode(_cities_list())
    with tab2:
        render_cyber_analyst_tab()
    with tab3:
        render_dashboard()

    st.markdown(
        '<div class="ls-footer">Lumina Shield &copy; 2026 &nbsp;&middot;&nbsp; '
        'GenAI Hackathon &nbsp;&middot;&nbsp; Protecting users worldwide &nbsp;&middot;&nbsp; '
        '<a href="#">Privacy</a></div>',
        unsafe_allow_html=True,
    )


main()
