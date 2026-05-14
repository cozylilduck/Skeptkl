import streamlit as st
import requests
import hashlib
import os
import time
import cv2
import numpy as np
import torch
import open_clip
import re
import math

from urllib.parse import urlparse
from dotenv import load_dotenv
from PyPDF2 import PdfReader
from PIL import Image
from transformers import pipeline
from plyer import notification

import pytesseract
import docx

# --------------------
# TESSERACT
# --------------------
pytesseract.pytesseract.tesseract_cmd = (
    r"C:\Program Files\Tesseract-OCR\tesseract.exe"
)

# --------------------
# ENV
# --------------------
load_dotenv()

VT_API_KEY = os.getenv("VT_API_KEY")
SAPLING_API_KEY = os.getenv("SAPLING_API_KEY")

# --------------------
# PAGE CONFIG
# --------------------
st.set_page_config(
    page_title="SKEPTKL",
    layout="wide"
)

# --------------------
# LOAD MODELS
# --------------------
@st.cache_resource
def load_image_detector():

    return pipeline(
        "image-classification",
        model="Organika/sdxl-detector"
    )

image_detector = load_image_detector()

@st.cache_resource
def load_clip():

    model, _, preprocess = open_clip.create_model_and_transforms(
        "ViT-B-32",
        pretrained="laion2b_s34b_b79k"
    )

    tokenizer = open_clip.get_tokenizer(
        "ViT-B-32"
    )

    return model, preprocess, tokenizer

clip_model, clip_preprocess, clip_tokenizer = load_clip()

# --------------------
# NOIR UI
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
    padding: 15px;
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
# HEADER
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
<p style="color:#888;">
AI ANALYSIS • MALWARE DETECTION • DEEPFAKE FORENSICS
</p>
</div>
""", unsafe_allow_html=True)

# --------------------
# TERMINAL LOG
# --------------------
def log(msg):

    box = st.empty()

    box.markdown(
        f"```diff\n+ {msg}\n```"
    )

    time.sleep(0.4)

# --------------------
# DESKTOP ALERTS
# --------------------
def send_alert(title, message):

    try:

        notification.notify(
            title=title,
            message=message,
            timeout=10
        )

    except Exception as e:

        st.error(
            f"Notification Error: {e}"
        )

# --------------------
# TEXT EXTRACTION
# --------------------
def extract_text(file, name):

    file.seek(0)

    try:

        if name.endswith(".pdf"):

            return "\n".join([
                p.extract_text() or ""
                for p in PdfReader(file).pages
            ])

        elif name.endswith(".docx"):

            return "\n".join([
                p.text
                for p in docx.Document(file).paragraphs
            ])

        elif name.endswith(".txt"):

            return file.read().decode(
                errors="ignore"
            )

        elif name.endswith(
            (".jpg", ".jpeg", ".png")
        ):

            return pytesseract.image_to_string(
                Image.open(file)
            )

    except Exception as e:

        st.error(
            f"Extraction Error: {e}"
        )

    return ""

# --------------------
# VIRUSTOTAL FILE SCAN
# --------------------
def vt_scan(file_hash):

    try:

        r = requests.get(
            f"https://www.virustotal.com/api/v3/files/{file_hash}",
            headers={
                "x-apikey": VT_API_KEY
            }
        )

        if r.status_code == 200:

            return (
                r.json()["data"]["attributes"]
                ["last_analysis_stats"]
            )

    except Exception as e:

        st.error(
            f"VirusTotal Error: {e}"
        )

    return {}

# --------------------
# VT URL SCAN
# --------------------
def vt_url_scan(url):

    try:

        headers = {
            "x-apikey": VT_API_KEY
        }

        submit = requests.post(
            "https://www.virustotal.com/api/v3/urls",
            headers=headers,
            data={"url": url}
        )

        if submit.status_code != 200:
            return {}

        analysis_id = (
            submit.json()["data"]["id"]
        )

        time.sleep(2)

        result = requests.get(
            f"https://www.virustotal.com/api/v3/analyses/{analysis_id}",
            headers=headers
        )

        if result.status_code == 200:

            return result.json()

    except Exception as e:

        st.error(
            f"VT URL Error: {e}"
        )

    return {}

# --------------------
# AI TEXT DETECTION
# --------------------
def ai_scan(text):

    if not text.strip():
        return {}

    try:

        r = requests.post(
            "https://api.sapling.ai/api/v1/aidetect",
            json={
                "key": SAPLING_API_KEY,
                "text": text[:5000]
            }
        )

        return r.json()

    except Exception as e:

        st.error(
            f"AI Detection Error: {e}"
        )

        return {}

# --------------------
# URL INTELLIGENCE
# --------------------
KNOWN_BRANDS = [
    "google",
    "microsoft",
    "apple",
    "amazon",
    "paypal",
    "netflix",
    "facebook",
    "instagram",
    "openai",
    "github",
    "discord",
    "steam",
    "dropbox",
    "linkedin"
]

def levenshtein(a, b):

    if len(a) < len(b):
        return levenshtein(b, a)

    if len(b) == 0:
        return len(a)

    previous_row = range(len(b) + 1)

    for i, c1 in enumerate(a):

        current_row = [i + 1]

        for j, c2 in enumerate(b):

            insertions = previous_row[j + 1] + 1
            deletions = current_row[j] + 1

            substitutions = (
                previous_row[j]
                + (c1 != c2)
            )

            current_row.append(
                min(
                    insertions,
                    deletions,
                    substitutions
                )
            )

        previous_row = current_row

    return previous_row[-1]

def shannon_entropy(data):

    if not data:
        return 0

    entropy = 0

    for x in set(data):

        p_x = (
            float(data.count(x))
            / len(data)
        )

        entropy += (
            - p_x * math.log2(p_x)
        )

    return entropy

def analyze_url(url):

    results = {
        "risk": 0,
        "flags": []
    }

    try:

        parsed = urlparse(url)

        domain = parsed.netloc.lower()

        clean_domain = domain.replace(
            "www.",
            ""
        )

        base = clean_domain.split(".")[0]

        # --------------------
        # TYPOSQUATTING
        # --------------------
        for brand in KNOWN_BRANDS:

            dist = levenshtein(
                base,
                brand
            )

            if dist == 1 and base != brand:

                results["risk"] += 40

                results["flags"].append(
                    f"Possible typosquatting of '{brand}'"
                )

        # --------------------
        # PUNYCODE
        # --------------------
        if "xn--" in domain:

            results["risk"] += 35

            results["flags"].append(
                "Punycode / homoglyph domain detected"
            )

        # --------------------
        # SUSPICIOUS WORDS
        # --------------------
        suspicious = [
            "login",
            "verify",
            "secure",
            "account",
            "update",
            "banking",
            "signin",
            "free",
            "bonus",
            "wallet",
            "crypto",
            "password",
            "gift"
        ]

        for word in suspicious:

            if word in url.lower():

                results["risk"] += 5

                results["flags"].append(
                    f"Suspicious keyword: {word}"
                )

        # --------------------
        # HIGH ENTROPY
        # --------------------
        entropy = shannon_entropy(url)

        if entropy > 4.5:

            results["risk"] += 20

            results["flags"].append(
                "High entropy URL"
            )

        # --------------------
        # LONG URL
        # --------------------
        if len(url) > 120:

            results["risk"] += 10

            results["flags"].append(
                "Unusually long URL"
            )

        # --------------------
        # IP ADDRESS URL
        # --------------------
        ip_pattern = r"(?:[0-9]{1,3}\.){3}[0-9]{1,3}"

        if re.search(
            ip_pattern,
            domain
        ):

            results["risk"] += 25

            results["flags"].append(
                "Direct IP address URL"
            )

        return results

    except Exception as e:

        st.error(
            f"URL Analysis Error: {e}"
        )

        return results

# --------------------
# AI IMAGE DETECTION
# --------------------
def detect_ai_image(image):

    try:

        image = image.convert("RGB")
        image = image.resize((512, 512))

        cnn_results = image_detector(image)

        cnn_score = 0

        for r in cnn_results:

            label = r["label"].lower()

            if any(
                x in label
                for x in [
                    "ai",
                    "generated",
                    "synthetic",
                    "fake",
                    "render"
                ]
            ):

                cnn_score = max(
                    cnn_score,
                    r["score"]
                )

        prompts = [
            "a real photograph",
            "an AI-generated image",
            "a synthetic render",
            "a fake generated picture",
            "a deepfake image"
        ]

        image_input = clip_preprocess(
            image
        ).unsqueeze(0)

        text_tokens = clip_tokenizer(
            prompts
        )

        with torch.no_grad():

            image_features = (
                clip_model.encode_image(
                    image_input
                )
            )

            text_features = (
                clip_model.encode_text(
                    text_tokens
                )
            )

            image_features = image_features / image_features.norm(dim = -1, keepdim = True)
            text_features = text_features / text_features.norm(dim = -1, keepdim = True)
            
            logits = (
                image_features
                @ text_features.T
            ) * 100

            probs = logits.softmax(
                dim=-1
            ).cpu().numpy()[0]

        synthetic_probs = probs[1:]

        real_idx = 0 # "a real photograph"
        ai_idx = 1 # "an AI-generated image"
        
        clip_ai_score = float(
            probs[ai_idx] - probs[real_idx]
        )
        clip_ai_score = (clip_ai_score + 1) / 2
        clip_ai_score = max(0, min(clip_ai_score, 1))

        gray = np.array(
            image.convert("L")
        )

        f = np.fft.fft2(gray)

        fshift = np.fft.fftshift(f)

        magnitude = np.abs(fshift)

        center = magnitude.shape[0] // 2
        low_freq = magnitude[
            center-20:center+20,
            center-20:center+20
            ].mean()
        total = magnitude.mean()

        fft_score = float(1 - (low_freq / (total + 1e-6)))

        fft_score = min(
            max(fft_score, 0),
            1
        )

        final_score = (
            cnn_score * 0.25 
            + clip_ai_score * 0.60 
            + fft_score * 0.15
        )

        return min(
            max(final_score, 0),
            1
        )

    except Exception as e:

        st.error(
            f"Image Detection Error: {e}"
        )

        return 0

# --------------------
# VIDEO FRAMES
# --------------------
def extract_video_frames(
    video_path,
    max_frames=10
):

    frames = []

    cap = cv2.VideoCapture(video_path)

    total = int(
        cap.get(
            cv2.CAP_PROP_FRAME_COUNT
        )
    )

    if total == 0:
        return frames

    step = max(
        total // max_frames,
        1
    )

    count = 0

    while cap.isOpened():

        ret, frame = cap.read()

        if not ret:
            break

        if count % step == 0:

            rgb = cv2.cvtColor(
                frame,
                cv2.COLOR_BGR2RGB
            )

            pil_img = Image.fromarray(rgb)

            frames.append(pil_img)

        count += 1

    cap.release()

    return frames

# --------------------
# VIDEO DETECTION
# --------------------
def detect_ai_video(video_file):

    try:

        temp_path = "temp_video.mp4"

        with open(temp_path, "wb") as f:

            f.write(video_file.read())

        frames = extract_video_frames(
            temp_path
        )

        if not frames:
            return 0

        scores = []

        for frame in frames:

            score = detect_ai_image(
                frame
            )

            scores.append(score)

        os.remove(temp_path)

        return (
            sum(scores)
            / len(scores)
        )

    except Exception as e:

        st.error(
            f"Video Detection Error: {e}"
        )

        return 0

# --------------------
# INPUTS
# --------------------
st.markdown(
    "## 📁 CASE FILE INTAKE"
)

url_input = st.text_input(
    "Enter URL for Analysis (include HTTP://)"
)

file = st.file_uploader(
    "Upload Evidence",
    type=[
        "pdf",
        "docx",
        "txt",
        "jpg",
        "jpeg",
        "png",
        "mp4",
        "mov",
        "avi"
    ]
)

# --------------------
# URL PIPELINE
# --------------------
if url_input:

    st.markdown(
        "## 🌐 URL FORENSICS"
    )

    log(
        "INITIALIZING URL THREAT ANALYSIS"
    )

    analysis = analyze_url(
        url_input
    )

    vt_url = vt_url_scan(
        url_input
    )

    for flag in analysis["flags"]:

        st.warning(flag)

    url_risk = analysis["risk"]

    stats = {}

    try:

        stats = (
            vt_url["data"]["attributes"]
            ["stats"]
        )

    except:
        pass

    malicious = stats.get(
        "malicious",
        0
    )

    suspicious = stats.get(
        "suspicious",
        0
    )

    st.markdown(
        "## ☣ URL THREAT INTEL"
    )

    c1, c2 = st.columns(2)

    with c1:

        st.metric(
            "Malicious",
            malicious
        )

    with c2:

        st.metric(
            "Suspicious",
            suspicious
        )

    url_risk += (
        malicious * 15
        + suspicious * 8
    )

    url_risk = min(
        url_risk,
        100
    )

    st.metric(
        "URL Threat Score",
        f"{url_risk:.1f}%"
    )

    st.progress(
        min(url_risk / 100, 1.0)
    )

    if url_risk > 70:

        st.error(
            "HIGH-RISK MALICIOUS URL"
        )

        send_alert(
            "SKEPTKL ALERT",
            f"Malicious URL detected: {url_input}"
        )

    elif url_risk > 30:

        st.warning(
            "SUSPICIOUS URL DETECTED"
        )

    else:

        st.success(
            "LOW-RISK URL"
        )

# --------------------
# FILE PIPELINE
# --------------------
if file:

    log(
        "INITIALIZING SKEPTKL PROTOCOL"
    )

    raw = file.read()

    name = file.name.lower()

    sha = hashlib.sha256(
        raw
    ).hexdigest()

    st.markdown("## 🔐 SHA256")

    st.code(sha)

    vt = vt_scan(sha)

    mal = vt.get(
        "malicious",
        0
    )

    sus = vt.get(
        "suspicious",
        0
    )

    text = ""

    if not name.endswith(
        (".mp4", ".mov", ".avi")
    ):

        file.seek(0)

        text = extract_text(
            file,
            name
        )

    st.markdown(
        "## 🔬 FORENSIC ANALYSIS"
    )

    if text:

        st.text(text[:1200])

    ai = ai_scan(text)

    ai_score = ai.get(
        "score",
        0
    )

    image_ai_score = 0

    if name.endswith(
        (".jpg", ".jpeg", ".png")
    ):

        file.seek(0)

        image = Image.open(file)

        st.image(
            image,
            width=450
        )

        image_ai_score = detect_ai_image(
            image
        )

        st.metric(
            "AI Image Probability",
            f"{image_ai_score*100:.1f}%"
        )

    video_ai_score = 0

    if name.endswith(
        (".mp4", ".mov", ".avi")
    ):

        st.video(file)

        file.seek(0)

        video_ai_score = detect_ai_video(
            file
        )

        st.metric(
            "AI Video Probability",
            f"{video_ai_score*100:.1f}%"
        )

    risk = min(

        (
            mal * 30
            + sus * 15
            + ai_score * 100
            + image_ai_score * 100
            + video_ai_score * 100
        ),

        100
    )

    st.markdown(
        "## 📊 SOC RISK ENGINE"
    )

    c1, c2, c3 = st.columns(3)

    with c1:

        st.metric(
            "Malware",
            mal
        )

        st.metric(
            "Suspicious",
            sus
        )

    with c2:

        st.metric(
            "AI Text Score",
            f"{ai_score*100:.1f}%"
        )

        st.metric(
            "Image Score",
            f"{image_ai_score*100:.1f}%"
        )

    with c3:

        st.metric(
            "Video Score",
            f"{video_ai_score*100:.1f}%"
        )

        st.metric(
            "Threat Index",
            f"{risk:.1f}%"
        )

    progress_value = max(
        0.0,
        min(risk / 100, 1.0)
    )

    st.progress(progress_value)

    if mal > 0:

        st.error(
            "CRITICAL MALWARE THREAT DETECTED"
        )

        send_alert(
            "SKEPTKL ALERT",
            f"Malware detected in {name}"
        )

    if ai_score > 0.20:

        st.warning(
            "AI-GENERATED TEXT SUSPECTED"
        )

        send_alert(
            "SKEPTKL ALERT",
            f"AI-generated text detected in {name}"
        )

    if image_ai_score > 0.55:

        st.warning(
            "SYNTHETIC IMAGE DETECTED"
        )

        send_alert(
            "SKEPTKL ALERT",
            f"AI-generated image detected in {name}"
        )

    if video_ai_score > 0.55:

        st.warning(
            "AI-GENERATED VIDEO DETECTED"
        )

        send_alert(
            "SKEPTKL ALERT",
            f"AI-generated video detected in {name}"
        )

    if risk > 20:

        st.error(
            "HIGH RISK CASE FILE"
        )

    elif risk > 0:

        st.warning(
            "MODERATE RISK"
        )

    else:

        st.success(
            "LOW RISK / CLEAN"
        )

    st.success(
        "SCAN COMPLETE • SKEPTKL PROTOCOL CLOSED"
    )