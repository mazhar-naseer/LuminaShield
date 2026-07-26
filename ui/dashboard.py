"""Global Dashboard tab — heatmap, trend charts, and the community feed."""
from datetime import datetime

import pandas as pd
import streamlit as st

from data.db import (
    get_heatmap_data, get_community_feed_filtered, upvote_feed_item,
    GLOBAL_CITY_COORDS,
)


def render_dashboard():
    st.markdown("""
    <div class='info-card'>
        <div class='ls-section-header' style='margin:0 0 0.3rem;'>
            <div class='icon-box'>🌐</div>
            <span>Global Dashboard — Live Threat Intelligence</span>
        </div>
        <p style='margin:0; color:#7a7268; font-size:0.88rem;'>
            Real-time heatmap, trending threats by verdict, community submissions, and shared intelligence feed.
        </p>
    </div>
    """, unsafe_allow_html=True)
    try: hm_rows = get_heatmap_data()
    except: hm_rows = []
    if hm_rows:
        import plotly.express as px; import folium; from streamlit_folium import st_folium
        df = pd.DataFrame(hm_rows, columns=["city","category","verdict","date"])
        st.markdown(f"""
        <div class="ls-stat-grid">
            <div class="stat-card"><span class="stat-num">{len(df)}</span><p>Total Reports</p></div>
            <div class="stat-card"><span class="stat-num">{len(df[df["verdict"].isin(["FAKE","FALSE"])])}</span><p>Fake / False</p></div>
            <div class="stat-card"><span class="stat-num">{len(df[df["verdict"]=="SCAM"])}</span><p>Scams Detected</p></div>
            <div class="stat-card"><span class="stat-num">{df["city"].nunique()}</span><p>Cities Reporting</p></div>
        </div>
        """, unsafe_allow_html=True)
        st.subheader("🗺️ Global Threat Heatmap")
        cc2 = df.groupby("city").size().reset_index(name="n")
        vc = [(GLOBAL_CITY_COORDS[c][0],GLOBAL_CITY_COORDS[c][1]) for c in cc2["city"] if c in GLOBAL_CITY_COORDS]
        clat = sum(c[0] for c in vc)/max(len(vc),1) if vc else 30.37
        clon = sum(c[1] for c in vc)/max(len(vc),1) if vc else 69.34
        m = folium.Map(
            location=[clat, clon],
            zoom_start=3,
            tiles="cartodbpositron",
            max_bounds=True,
            min_lat=-85, max_lat=85,
            min_lon=-180, max_lon=180,
            world_copy_jump=False,
        )
        for _,row in cc2.iterrows():
            c = row["city"]
            if c in GLOBAL_CITY_COORDS:
                folium.CircleMarker(location=GLOBAL_CITY_COORDS[c], radius=row["n"]*3+4, color="#E5A100", fill=True, fill_color="#E5A100", fill_opacity=0.6, popup=f"{c}: {row['n']}").add_to(m)
        st_folium(m, width='stretch', height=450, returned_objects=[])
        st.subheader("📈 Threats Over Time")
        df["date"] = pd.to_datetime(df["date"], errors="coerce"); df = df.dropna(subset=["date"]); df["d2"] = df["date"].dt.date
        trend = df.groupby(["d2","verdict"]).size().reset_index(name="count")
        if not trend.empty:
            fig = px.area(trend, x="d2", y="count", color="verdict", title="Threat Reports Over Time", template="plotly_white",
                color_discrete_map={"FAKE":"#f44336","SCAM":"#FF9800","MANIPULATED":"#FFB347","FALSE":"#e53935","MIXTURE":"#FFC107","TRUE":"#4CAF50"})
            fig.update_layout(xaxis_title="Date", yaxis_title="Reports", paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)")
            st.plotly_chart(fig, width="stretch")
        st.subheader("📊 Breakdown")
        bc1,bc2 = st.columns(2)
        with bc1: st.plotly_chart(px.pie(df.groupby("verdict").size().reset_index(name="n"), names="verdict", values="n", title="By Verdict", template="plotly_white"), width='stretch')
        with bc2: st.plotly_chart(px.bar(df.groupby("category").size().reset_index(name="n"), x="category", y="n", title="By Category", color="n", color_continuous_scale=["#FFF8E7","#E5A100"], template="plotly_white"),  width='stretch')
    else:
        st.info("📭 No data yet. Submit a message from the Citizen tab to populate the dashboard.")
    # Community Feed
    st.markdown("<hr class='ls-divider'>", unsafe_allow_html=True)
    st.subheader("💬 Community Intelligence Feed")
    fc1,fc2,_ = st.columns([0.3,0.3,0.4])
    with fc1: ff = st.selectbox("Filter verdict", ["ALL","FAKE","SCAM","MANIPULATED","FALSE","MIXTURE"], key="ff")
    with fc2: fs = st.selectbox("Sort by", ["Latest","Most Upvoted"], key="fs")
    feed = get_community_feed_filtered(verdict_filter=ff if ff!="ALL" else None, sort_by="upvotes" if fs=="Most Upvoted" else "latest", limit=20)
    if feed:
        for item in feed:
            v = item["verdict"]; bc = f"badge-{v.lower()}" if v.lower() in ["fake","scam","manipulated","false","mixture","true"] else "badge-false"
            try:
                ts = datetime.strptime(item["timestamp"], "%Y-%m-%d %H:%M:%S"); d = datetime.now()-ts
                tstr = f"{d.days}d ago" if d.days>0 else f"{d.seconds//3600}h ago" if d.seconds>3600 else f"{d.seconds//60}m ago"
            except: tstr = item["timestamp"]
            st.markdown('<div class="ls-feed-row">', unsafe_allow_html=True)
            f1,f2 = st.columns([0.85,0.15])
            with f1: st.markdown(f'<div class="feed-card"><span class="severity-badge {bc}">{v}</span> {item["snippet"][:100]} <span style="color:#b0a99c;float:right;font-size:0.78rem;">{tstr}</span></div>', unsafe_allow_html=True)
            with f2:
                if st.button(f"⬆️ {item['upvotes']}", key=f"up_{item['id']}"): upvote_feed_item(item['id']); st.rerun()
            st.markdown('</div>', unsafe_allow_html=True)
    else: st.info("No community items match this filter yet.")
