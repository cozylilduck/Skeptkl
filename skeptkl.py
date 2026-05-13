import streamlit as st
import requests
import hashlib
import os
import time
import cv2
import numpy as np
import torch
import open_clip

from dotenv import load_dotenv
from PyPDF2 import PdfReader
from twilio.rest import Client
from PIL import Image
from transformers import pipeline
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

TWILIO_ACCOUNT_SID = os.getenv("TWILIO_ACCOUNT_SID")
TWILIO_AUTH_TOKEN = os.getenv("TWILIO_AUTH_TOKEN")
TWILIO_PHONE = os.getenv("TWILIO_PHONE")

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
# SMS ALERTS
# --------------------
def send_alert(message, phone):

    try:

        client = Client(
            TWILIO_ACCOUNT_SID,
            TWILIO_AUTH_TOKEN
        )

        client.messages.create(
            body=message,
            from_=TWILIO_PHONE,
            to=phone
        )

        st.success(
            "ALERT TRANSMITTED"
        )

    except Exception as e:

        st.error(
            f"Twilio Error: {e}"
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
# VIRUSTOTAL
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
# AI IMAGE DETECTION
# --------------------
def detect_ai_image(image):

    try:

        image = image.convert("RGB")
        image = image.resize((512, 512))

        # --------------------
        # CNN DETECTOR
        # --------------------
        cnn_results = image_detector(image)

        st.markdown(
            "### CNN Detector Output"
        )

        st.write(cnn_results)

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
                    "render",
                    "computer"
                ]
            ):

                cnn_score = max(
                    cnn_score,
                    r["score"]
                )

        # --------------------
        # OPENCLIP FORENSICS
        # --------------------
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

            logits = (
                image_features
                @ text_features.T
            )

            probs = logits.softmax(
                dim=-1
            ).cpu().numpy()[0]

        real_prob = float(probs[0])

        synthetic_probs = probs[1:]

        clip_ai_score = float(
            max(synthetic_probs)
        )

        st.markdown(
            "### OpenCLIP Forensics"
        )

        st.write({
            "Real Photo Probability":
                f"{real_prob*100:.2f}%",

            "Synthetic Probability":
                f"{clip_ai_score*100:.2f}%"
        })

        # --------------------
        # FFT ANALYSIS
        # --------------------
        gray = np.array(
            image.convert("L")
        )

        f = np.fft.fft2(gray)

        fshift = np.fft.fftshift(f)

        magnitude = np.log(
            np.abs(fshift) + 1
        )

        fft_score = float(
            np.mean(magnitude) / 10
        )

        fft_score = min(
            max(fft_score, 0),
            1
        )

        st.markdown(
            "### Frequency Analysis"
        )

        st.write({
            "FFT Artifact Score":
                f"{fft_score*100:.2f}%"
        })

        # --------------------
        # HYBRID ENSEMBLE
        # --------------------
        final_score = (
            cnn_score * 0.55
            + clip_ai_score * 0.25
            + fft_score * 0.20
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
# VIDEO FRAME EXTRACTION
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

            f.write(
                video_file.read()
            )

        frames = extract_video_frames(
            temp_path
        )

        if not frames:
            return 0

        scores = []

        st.markdown(
            "## 🎞 FRAME ANALYSIS"
        )

        for idx, frame in enumerate(frames):

            st.markdown(
                f"### Frame {idx+1}"
            )

            st.image(
                frame,
                width=250
            )

            score = detect_ai_image(
                frame
            )

            scores.append(score)

            st.metric(
                "Frame AI Probability",
                f"{score*100:.1f}%"
            )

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
# INPUT PANEL
# --------------------
st.markdown(
    "## 📁 CASE FILE INTAKE"
)

phone = st.text_input(
    "Operator Contact (+E.164)"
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
# MAIN PIPELINE
# --------------------
if file and phone:

    log(
        "INITIALIZING SKEPTKL PROTOCOL"
    )

    log(
        "DECRYPTING FILE STRUCTURE"
    )

    log(
        "ESTABLISHING THREAT INTELLIGENCE LINK"
    )

    log(
        "ACTIVATING MULTIMODAL FORENSICS"
    )

    raw = file.read()

    name = file.name.lower()

    sha = hashlib.sha256(
        raw
    ).hexdigest()

    st.markdown("## 🔐 SHA256")

    st.code(sha)

    # --------------------
    # VT
    # --------------------
    st.markdown(
        "## ☣ THREAT INTELLIGENCE"
    )

    vt = vt_scan(sha)

    mal = vt.get("malicious", 0)

    sus = vt.get("suspicious", 0)

    # --------------------
    # TEXT
    # --------------------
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

    else:

        st.info(
            "No textual evidence extracted."
        )

    # --------------------
    # AI TEXT
    # --------------------
    st.markdown(
        "## 🧠 AI TEXT MODEL"
    )

    ai = ai_scan(text)

    ai_score = ai.get(
        "score",
        0
    )

    st.json(ai)

    # --------------------
    # IMAGE DETECTION
    # --------------------
    image_ai_score = 0

    if name.endswith(
        (".jpg", ".jpeg", ".png")
    ):

        file.seek(0)

        image = Image.open(file)

        st.markdown(
            "## 🖼 SYNTHETIC IMAGE ANALYSIS"
        )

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

    # --------------------
    # VIDEO DETECTION
    # --------------------
    video_ai_score = 0

    if name.endswith(
        (".mp4", ".mov", ".avi")
    ):

        st.markdown(
            "## 🎥 VIDEO FORENSICS"
        )

        st.video(file)

        file.seek(0)

        video_ai_score = detect_ai_video(
            file
        )

        st.metric(
            "AI Video Probability",
            f"{video_ai_score*100:.1f}%"
        )

    # --------------------
    # RISK ENGINE
    # --------------------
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

    # --------------------
    # DASHBOARD
    # --------------------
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

    # --------------------
    # PROGRESS
    # --------------------
    progress_value = max(
        0.0,
        min(risk / 100, 1.0)
    )

    st.progress(progress_value)

    # --------------------
    # CLASSIFICATION
    # --------------------
    st.markdown(
        "## 🚨 CLASSIFICATION NODE"
    )

    if mal > 0:

        st.error(
            "CRITICAL MALWARE THREAT DETECTED"
        )

        send_alert(
            f"Malware detected in {name}",
            phone
        )

    if ai_score > 0.7:

        st.warning(
            "AI-GENERATED TEXT SUSPECTED"
        )

        send_alert(
            f"AI-generated text detected in {name}",
            phone
        )

    if image_ai_score > 0.7:

        st.warning(
            "SYNTHETIC IMAGE DETECTED"
        )

        send_alert(
            f"AI-generated image detected in {name}",
            phone
        )

    if video_ai_score > 0.7:

        st.warning(
            "AI-GENERATED VIDEO DETECTED"
        )

        send_alert(
            f"AI-generated video detected in {name}",
            phone
        )

    # --------------------
    # FINAL RISK
    # --------------------
    if risk > 70:

        st.error(
            "HIGH RISK CASE FILE"
        )

    elif risk > 30:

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