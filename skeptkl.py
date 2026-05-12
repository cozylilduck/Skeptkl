import streamlit as st
import requests
import hashlib
import os
import time
import random

from dotenv import load_dotenv
from PyPDF2 import PdfReader
from twilio.rest import Client
from twilio.base.exceptions import TwilioRestException
from PIL import Image
import pytesseract

pytesseract.pytesseract.tesseract_cmd = r"C:\Program Files\Tesseract-OCR\tesseract.exe"
import docx

# --------------------
# ENV
# --------------------
load_dotenv()

VT_API_KEY = os.getenv("VT_API_KEY")
SAPLING_API_KEY = os.getenv("SAPLING_API_KEY")

TWILIO_ACCOUNT_SID = os.getenv("TWILIO_ACCOUNT_SID")
TWILIO_AUTH_TOKEN = os.getenv("TWILIO_AUTH_TOKEN")
TWILIO_PHONE = os.getenv("TWILIO_PHONE")

# --------------------
# PAGE
# --------------------
st.set_page_config(
    page_title="SKEPTKL",
    layout="wide"
)

# --------------------
# NOIR UI SYSTEM (FULL OVERHAUL)
# --------------------
st.markdown("""
<style>

/* ================= BACKGROUND ================= */
.stApp {
    background: radial-gradient(circle at top, #1a1a1a 0%, #050505 60%, #000 100%) !important;
    font-family: "IBM Plex Mono", monospace !important;
    animation: flicker 6s infinite;
    color: #e6e6e6;
}

/* ================= CRT FLICKER ================= */
@keyframes flicker {
    0% { opacity: 1; }
    2% { opacity: 0.96; }
    4% { opacity: 1; }
    8% { opacity: 0.92; }
    100% { opacity: 1; }
}

/* ================= RAIN ================= */
.rain {
    position: fixed;
    top: 0;
    left: 0;
    width: 100%;
    height: 100vh;
    pointer-events: none;
    z-index: 9999;
    background-image: url("https://i.imgur.com/6Q3Zg5S.png");
    opacity: 0.06;
    animation: rainMove 0.5s linear infinite;
}

@keyframes rainMove {
    0% { background-position: 0 0; }
    100% { background-position: -200px 800px; }
}

/* ================= SCANLINES ================= */
.scanlines:before {
    content: "";
    position: fixed;
    width: 100%;
    height: 100%;
    background: repeating-linear-gradient(
        0deg,
        rgba(0,0,0,0.0),
        rgba(0,0,0,0.0) 2px,
        rgba(255,255,255,0.02) 3px
    );
    pointer-events: none;
    z-index: 9998;
}

/* ================= TEXT ================= */
h1 {
    color: #f5f5f5 !important;
    letter-spacing: 6px;
    text-shadow: 0 0 12px rgba(139,0,0,0.5);
}

h2, h3 {
    color: #d0d0d0 !important;
}

/* ================= INPUTS ================= */
input, textarea {
    background: #0b0b0b !important;
    border: 1px solid #444 !important;
    color: #fff !important;
}

/* ================= METRICS ================= */
[data-testid="metric-container"] {
    background: rgba(10,10,10,0.85) !important;
    border: 1px solid #555 !important;
    border-radius: 10px;
}

/* ================= BUTTONS ================= */
.stButton button {
    background: #111 !important;
    border: 1px solid #666 !important;
    color: #fff !important;
}

.stButton button:hover {
    border-color: #8b0000 !important;
    box-shadow: 0 0 14px rgba(139,0,0,0.5);
}

/* ================= PROGRESS ================= */
.stProgress > div > div > div > div {
    background-color: #8b0000 !important;
}

</style>

<div class="rain"></div>
<div class="scanlines"></div>
""", unsafe_allow_html=True)

# --------------------
# HEADER (DOSSIER STYLE)
# --------------------
st.markdown("""
<div style="
    padding: 25px;
    border: 1px solid #444;
    background: rgba(10,10,10,0.9);
    border-radius: 12px;
    margin-bottom: 20px;
">
<h1>SKEPTKL</h1>
<p style="color:#888;">AI ANALYSIS • MALWARE DETECTION</p>
</div>
""", unsafe_allow_html=True)

# --------------------
# LIVE TERMINAL FEED (SIMULATED SOC CONSOLE)
# --------------------
def log(msg):
    box = st.empty()
    box.markdown(f"```diff\n+ {msg}\n```")
    time.sleep(0.4)

# --------------------
# FUNCTIONS
# --------------------
def send_alert(message, phone):
    try:
        client = Client(TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN)
        client.messages.create(
            body=message,
            from_=TWILIO_PHONE,
            to=phone
        )
        st.success("ALERT TRANSMITTED")
    except Exception as e:
        st.error(e)


def extract_text(file, name):
    file.seek(0)
    if name.endswith(".pdf"):
        return "\n".join([p.extract_text() or "" for p in PdfReader(file).pages])
    if name.endswith(".docx"):
        return "\n".join([p.text for p in docx.Document(file).paragraphs])
    if name.endswith(".txt"):
        return file.read().decode()
    if name.endswith((".jpg", ".png", ".jpeg")):
        return pytesseract.image_to_string(Image.open(file))
    return ""


def vt_scan(hash):
    try:
        r = requests.get(
            f"https://www.virustotal.com/api/v3/files/{hash}",
            headers={"x-apikey": VT_API_KEY}
        )
        if r.status_code == 200:
            return r.json()["data"]["attributes"]["last_analysis_stats"]
    except:
        return None


def ai_scan(text):
    try:
        r = requests.post(
            "https://api.sapling.ai/api/v1/aidetect",
            json={"key": SAPLING_API_KEY, "text": text[:5000]}
        )
        return r.json()
    except:
        return {}

# --------------------
# INPUT PANEL
# --------------------
st.markdown("## 📁 CASE FILE INTAKE")

phone = st.text_input("Operator Contact (+E.164)")
file = st.file_uploader("Upload Evidence", type=["pdf","docx","txt","jpg","png","jpeg"])

# --------------------
# MAIN PIPELINE
# --------------------
if file and phone:

    log("INITIALIZING SKEPTKL PROTOCOL")
    log("DECRYPTING FILE STRUCTURE")

    raw = file.read()
    name = file.name
    sha = hashlib.sha256(raw).hexdigest()

    st.code(sha)

    # VIRUSTOTAL
    st.markdown("## ☣ THREAT INTELLIGENCE")
    vt = vt_scan(sha) or {}
    mal = vt.get("malicious",0)
    sus = vt.get("suspicious",0)

    # TEXT
    file.seek(0)
    text = extract_text(file, name)

    st.markdown("## 🔬 FORENSIC ANALYSIS")
    st.text(text[:1200])

    # AI
    st.markdown("## 🧠 AI BEHAVIOR MODEL")
    ai = ai_scan(text)
    ai_score = ai.get("score",0)

    st.json(ai)

    # SCORE ENGINE
    risk = min(mal*30 + sus*15 + ai_score*100, 100)

    # DASHBOARD
    st.markdown("## 📊 SOC RISK ENGINE")

    c1,c2,c3 = st.columns(3)

    with c1:
        st.metric("Malware", mal)
        st.metric("Suspicious", sus)

    with c2:
        st.metric("AI Score", f"{ai_score*100:.1f}%")

    with c3:
        st.metric("Threat Index", f"{risk:.1f}%")

    st.progress(min(max(risk / 100, 0.0), 1.0))

    progress_value = float(risk) if risk is not None else 0
    progress_value = max(0.0, min(progress_value / 100, 1.0))

    st.progress(progress_value)

    # CLASSIFICATION
    st.markdown("## 🚨 CLASSIFICATION NODE")

    if mal > 0:
        st.error("CRITICAL THREAT DETECTED")
        send_alert(f"Malware detected in {name}", phone)

    if ai_score > 0.7:
        st.warning("AI-GENERATED CONTENT SUSPECTED")
        send_alert(f"AI content detected in {name}", phone)

    if risk > 70:
        st.error("HIGH RISK CASE FILE")
    elif risk > 30:
        st.warning("MODERATE RISK")
    else:
        st.success("LOW RISK / CLEAN")

    st.success("SCAN COMPLETE • SKEPTKL PROTOCOL CLOSED")