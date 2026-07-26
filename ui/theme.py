"""Design-system loader.

The CSS used to live inline as a 730-line triple-quoted string in the
middle of app.py. Pulling it into its own file means editors get syntax
highlighting on it, diffs are readable, and app.py isn't 700 lines longer
than it needs to be just to change a hover color.
"""
from pathlib import Path

import streamlit as st

_ASSETS_DIR = Path(__file__).parent.parent / "assets"

_PARTICLE_BACKGROUND = """
<div class="particles">
    <div class="particle"></div><div class="particle"></div>
    <div class="particle"></div><div class="particle"></div>
    <div class="particle"></div>
</div>
"""


def inject_design_system():
    """Load style.css and inject the decorative particle background."""
    css = (_ASSETS_DIR / "style.css").read_text(encoding="utf-8")
    st.markdown(f"<style>{css}</style>", unsafe_allow_html=True)
    st.markdown(_PARTICLE_BACKGROUND, unsafe_allow_html=True)
