from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
import joblib
import pandas as pd
from urllib.parse import urlparse
from db import save_record, get_history, clear_user_history, create_user, authenticate_user, get_connection
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from sklearn.metrics import confusion_matrix
import matplotlib.pyplot as plt
import seaborn as sns
import os
from fastapi.responses import StreamingResponse
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib import pagesizes
import io
from datetime import datetime
from fastapi import Form, UploadFile, File
import shutil
from fastapi.staticfiles import StaticFiles
import uuid

app = FastAPI()

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
UPLOAD_DIR = os.path.join(BASE_DIR, "uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)

app.mount("/uploads", StaticFiles(directory=UPLOAD_DIR), name="uploads")  

# ------------------- CORS -------------------
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ------------------- Load Model -------------------
model = joblib.load(
    r"D:\DEVI\PROJECT\PG Project - Phishing_detection_Project\ml\model\phishing_model.joblib"
)

# ------------------- Request Models -------------------
class URLRequest(BaseModel):
    user_id: int
    url: str

class SignupRequest(BaseModel):
    name: str
    email: str
    password: str

class LoginRequest(BaseModel):
    email: str
    password: str


# ------------------- Feature Extraction -------------------
def extract_features(url):
    features = {}

    features['url_length'] = len(url)
    features['dot_count'] = url.count('.')
    features['has_at_symbol'] = 1 if '@' in url else 0

    domain = urlparse(url).netloc
    features['has_dash_in_domain'] = 1 if '-' in domain else 0
    features['has_https'] = 1 if url.startswith('https') else 0

    suspicious_words = ['login', 'verify', 'update', 'secure', 'bank', 'free']
    features['suspicious_word_count'] = sum(
        1 for word in suspicious_words if word in url.lower()
    )

    features['has_ip'] = 1 if domain.replace('.', '').isdigit() else 0

    return features


# ------------------- AUTH APIs -------------------

@app.post("/signup")
def signup(data: SignupRequest):
    success = create_user(data.name, data.email, data.password)
    if not success:
        raise HTTPException(status_code=400, detail="User already exists")
    return {"message": "Signup successful"}


@app.post("/login")
def login(data: LoginRequest):
    user = authenticate_user(data.email, data.password)
    if not user:
        raise HTTPException(status_code=401, detail="Invalid email or password")

    return {
        "message": "Login successful",
        "user_id": user[0],
        "name": user[1]
    }


# ------------------- URL DETECTION -------------------

@app.post("/check-url")
def check_url(req: URLRequest):

    feats = extract_features(req.url)

    X = pd.DataFrame([feats], columns=[
        'url_length',
        'dot_count',
        'has_at_symbol',
        'has_dash_in_domain',
        'has_https',
        'suspicious_word_count',
        'has_ip'
    ]).astype(float)

    prob = float(model.predict_proba(X)[0][1])
    prediction_text = "PHISHING" if prob >= 0.65 else "LEGIT"

    # ---------- Generate Reasons ----------
    reasons = []

    if feats['has_at_symbol']:
        reasons.append("URL contains '@' symbol")

    if feats['has_dash_in_domain']:
        reasons.append("Domain contains '-' (possible spoofing)")

    if not feats['has_https']:
        reasons.append("Website is using HTTPS")

    if feats['suspicious_word_count'] > 0:
        reasons.append("Contains suspicious keywords")

    if feats['has_ip']:
        reasons.append("Uses IP address instead of domain")

    if not reasons:
        reasons.append("No major phishing indicators detected")

    # ---------- Save to DB ----------
    save_record(
        req.user_id,
        req.url,
        prediction_text,
        round(prob, 3),
        ", ".join(reasons)
    )

    return {
        "url": req.url,
        "prediction": prediction_text,
        "risk_score": round(prob, 3),
        "reasons": reasons
    }


# ------------------- HISTORY -------------------

@app.get("/history/{user_id}")
def history(user_id: int):
    rows = get_history(user_id)

    return [
        {
            "url": r[0],
            "prediction": r[1],
            "risk_score": r[2],
            "created_at": r[3],
            "reasons": r[4]
        }
        for r in rows
    ]


@app.delete("/history/{user_id}")
def clear_history(user_id: int):
    clear_user_history(user_id)
    return {"message": "History cleared successfully"}


# ------------------- CONFUSION MATRIX -------------------
@app.get("/confusion-matrix")
def get_confusion_matrix():
    return FileResponse(
        r"D:\DEVI\PROJECT\PG Project - Phishing_detection_Project\ml\confusion_matrix.png",
        media_type="image/png"
    )

# ------------------- REPORT -------------------
@app.get("/report/{user_id}/{report_date}")
def generate_daily_report(user_id: int, report_date: str):

    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT url, prediction, risk_score, created_at
        FROM history
        WHERE user_id = %s AND DATE(created_at) = %s
        ORDER BY created_at DESC
    """, (user_id, report_date))

    rows = cursor.fetchall()
    conn.close()

    if not rows:
        return {"message": "No data for this date"}

    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=pagesizes.A4)
    elements = []

    styles = getSampleStyleSheet()
    elements.append(Paragraph(f"URLGuard Daily Report - {report_date}", styles["Heading1"]))
    elements.append(Spacer(1, 12))

    data = [["URL", "Prediction", "Risk Score", "Time"]]

    for row in rows:
        data.append([
            row[0],
            row[1],
            str(row[2]),
            row[3].strftime("%H:%M:%S")
        ])

    table = Table(data)
    table.setStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.grey),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.black),
    ])

    elements.append(table)
    doc.build(elements)

    buffer.seek(0)

    return StreamingResponse(
    buffer,
    media_type="application/pdf",
    headers={
        "Content-Disposition": f"attachment; filename=report_{report_date}.pdf"
    }
)

# ------------------- ROOT -------------------
@app.get("/")
def home():
    return {"message": "Phishing Detection API is running"}

# ================= PROFILE =================

@app.get("/profile/{user_id}")
def get_profile(user_id: int):

    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT name, email, age, phone, location, profile_image
        FROM users
        WHERE id = %s
    """, (user_id,))

    user = cursor.fetchone()
    conn.close()

    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    return {
        "name": user[0],
        "email": user[1],
        "age": user[2],
        "phone": user[3],
        "location": user[4],
        "profile_image": user[5]
    }

@app.put("/profile/{user_id}")
def update_profile(
    user_id: int,
    name: str = Form(...),
    email: str = Form(...),
    age: int = Form(...),
    phone: str = Form(...),
    location: str = Form(...),
    profile_image: UploadFile = File(None)
):

    conn = get_connection()
    cursor = conn.cursor()

    image_path = None

    if profile_image:
        file_ext = profile_image.filename.split(".")[-1]
        unique_name = f"{uuid.uuid4()}.{file_ext}"
        file_path = os.path.join(UPLOAD_DIR, unique_name)

        with open(file_path, "wb") as buffer:
            shutil.copyfileobj(profile_image.file, buffer)

        image_path = f"uploads/{unique_name}"

    if image_path:
        cursor.execute("""
            UPDATE users
            SET name=%s, email=%s, age=%s, phone=%s,
                location=%s, profile_image=%s
            WHERE id=%s
        """, (name, email, age, phone, location, image_path, user_id))
    else:
        cursor.execute("""
            UPDATE users
            SET name=%s, email=%s, age=%s,
                phone=%s, location=%s
            WHERE id=%s
        """, (name, email, age, phone, location, user_id))

    conn.commit()
    conn.close()

    return {"message": "Profile updated successfully"}

# ================= ROOT =================

@app.get("/")
def home():
    return {"message": "Phishing Detection API is running"}