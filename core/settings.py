"""Startup environment checks.

Previously, a missing API key only surfaced as a cryptic exception the
first time a user hit the feature that needed it — sometimes minutes into
a demo. This fails fast at boot instead, with a clear list of what's
missing, so the gap is obvious before anyone starts clicking around.
"""
import os

# Only Groq + Gemini are load-bearing: without them, the core fact-check
# and email-classification pipelines can't run at all. Everything else
# degrades gracefully (a threat-intel source just gets skipped if its key
# is absent) so we warn on those rather than blocking startup.
REQUIRED_KEYS = ["GROQ_API_KEY", "GEMINI_API_KEY"]
OPTIONAL_KEYS = [
    "VT_API_KEY", "ABUSEIPDB_API_KEY", "SAFE_BROWSING_API_KEY",
    "SHODAN_API_KEY", "URLSCAN_API_KEY",
]


def check_environment() -> list[str]:
    """Return a list of human-readable warnings for missing configuration.

    Doesn't raise — Streamlit apps that crash on import are painful to
    debug from a hosting platform's log tail, so we surface the problem
    in the UI instead (see app.py) and let the app boot in a degraded state.
    """
    warnings = []
    missing_required = [k for k in REQUIRED_KEYS if not os.getenv(k)]
    if missing_required:
        warnings.append(
            "Missing required API key(s): " + ", ".join(missing_required) +
            ". Fact-checking and email classification will not work until these are set."
        )
    missing_optional = [k for k in OPTIONAL_KEYS if not os.getenv(k)]
    if missing_optional:
        warnings.append(
            "Missing optional API key(s): " + ", ".join(missing_optional) +
            ". The corresponding threat-intel sources will be skipped during enrichment."
        )
    return warnings
