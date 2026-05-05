import streamlit as st
import pandas as pd
import pickle
import os
import time
from utils import extract_features
from llm import generate_analysis

st.set_page_config(page_title="URL Security Scanner", layout="wide")

# ---------- STYLE ----------
st.markdown("""
<style>

.header {
    font-size: 34px;
    font-weight: 700;
    text-align: center;
}
.subheader {
    text-align: center;
    color: #9ca3af;
    margin-bottom: 25px;
}

.card {
    background: #0b1220;
    padding: 18px;
    border-radius: 14px;
    border: 1px solid #1f2937;
}

.metric {
    background: #0f172a;
    padding: 16px;
    border-radius: 12px;
    text-align: center;
    border: 1px solid #1f2937;
}

.block {
    background: #111827;
    padding: 16px;
    border-radius: 12px;
    border: 1px solid #1f2937;
    margin-bottom: 12px;
}

.pill {
    display: inline-block;
    padding: 5px 10px;
    border-radius: 999px;
    font-size: 12px;
    margin: 3px;
    font-weight: 500;
}

.pill.safe { background:#052e1a; color:#86efac; }
.pill.warn { background:#3a2a00; color:#fde68a; }
.pill.danger { background:#3b0a0a; color:#fca5a5; }
.pill.info { background:#1e3a8a; color:#93c5fd; }

table {
    width: 100%;
    border-collapse: collapse;
}
th, td {
    border: 1px solid #374151;
    padding: 8px;
}

/* ALIGNMENT FIX */
div[data-testid="stHorizontalBlock"] {
    align-items: flex-end !important;
}

div[data-testid="stTextInput"] input {
    height: 50px !important;
    border-radius: 12px !important;
}

div[data-testid="stButton"] > button {
    height: 50px !important;
    border-radius: 12px !important;
}

</style>
""", unsafe_allow_html=True)

# ---------- HEADER ----------
st.markdown('<div class="header">URL Security Scanner</div>', unsafe_allow_html=True)
st.markdown('<div class="subheader">Machine learning decisioning with structured analysis</div>', unsafe_allow_html=True)

# ---------- MODEL LOAD ----------
if not os.path.exists("model.pkl"):
    st.error("Run model.py first")
    st.stop()

with open("model.pkl", "rb") as f:
    model = pickle.load(f)

with open("features.pkl", "rb") as f:
    feature_cols = pickle.load(f)

# ---------- INPUT ----------
col1, col2 = st.columns([6, 1])

with col1:
    url = st.text_input("", placeholder="https://example.com")

with col2:
    analyze = st.button("Analyze", use_container_width=True)

# ---------- RUN ----------
if analyze:
    if not url.strip():
        st.warning("Enter a valid URL")
        st.stop()

    progress = st.progress(0)
    status = st.empty()

    # Step 1
    status.markdown("Extracting URL features...")
    progress.progress(10)
    features = extract_features(url)

    if features is None:
        st.error("Feature extraction failed")
        st.stop()

    time.sleep(0.3)

    # Step 2
    status.markdown("Preparing data for machine learning...")
    progress.progress(25)

    input_df = pd.DataFrame([features])
    for col in feature_cols:
        if col not in input_df.columns:
            input_df[col] = 0

    input_df = input_df[feature_cols]

    time.sleep(0.3)

    # Step 3
    status.markdown("Running machine learning evaluation...")
    progress.progress(45)

    prediction = model.predict(input_df)[0]
    probs = model.predict_proba(input_df)[0]
    confidence = probs[prediction]

    time.sleep(0.4)

    # Step 4
    status.markdown("Generating AI report...")
    progress.progress(70)

    analysis = generate_analysis(url, prediction, confidence, features)

    # Step 5
    status.markdown("Finalizing results...")
    progress.progress(90)

    time.sleep(0.3)

    progress.progress(100)
    status.markdown("Analysis complete")

    time.sleep(0.3)

    progress.empty()
    status.empty()

    # ---------- ML RESULT ----------
    st.markdown("## Machine Learning Algorithm Result")

    verdict = "Safe" if prediction == 0 else "Suspicious"

    c1, c2 = st.columns(2)

    with c1:
        st.markdown(f"""
        <div class="metric">
        <div>Verdict</div>
        <h2>{verdict}</h2>
        </div>
        """, unsafe_allow_html=True)

    with c2:
        st.markdown(f"""
        <div class="metric">
        <div>Confidence</div>
        <h2>{confidence*100:.1f}%</h2>
        </div>
        """, unsafe_allow_html=True)

    st.progress(float(confidence))

    # ---------- TABS ----------
    tab1, tab2, tab3 = st.tabs(["Analysis", "Signals", "Model Insights"])

    # ----- TAB 1 -----
    with tab1:
        st.markdown("### Detailed Analysis")
        st.markdown(f'<div class="card">{analysis}</div>', unsafe_allow_html=True)

    # ----- TAB 2 -----
    with tab2:
        st.markdown("### Signals")

        df = pd.DataFrame(list(features.items()), columns=["Feature", "Value"])
        st.dataframe(df, use_container_width=True)

        st.markdown("### Key Indicators")

        indicators = {
            "Suspicious Words": features.get("phish_hints", 0),
            "Dots": features.get("nb_dots", 0),
            "IP Used": features.get("ip", 0),
            "URL Length": features.get("length_url", 0),
        }

        ind_df = pd.DataFrame(list(indicators.items()), columns=["Indicator", "Value"])
        st.bar_chart(ind_df.set_index("Indicator"))

    # ----- TAB 3 -----
    with tab3:
        st.markdown("### Feature Importance")

        try:
            importances = model.feature_importances_
            imp_df = pd.DataFrame({
                "Feature": feature_cols,
                "Importance": importances
            }).sort_values(by="Importance", ascending=False).head(15)

            st.bar_chart(imp_df.set_index("Feature"))
            st.dataframe(imp_df, use_container_width=True)

        except:
            st.info("Feature importance not available")