import os
from fastapi import FastAPI, Query, HTTPException
from fastapi.responses import JSONResponse
from dotenv import load_dotenv
import google.generativeai as genai
import requests

load_dotenv()
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY")
NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"

if not GEMINI_API_KEY:
    raise Exception("❌ GEMINI_API_KEY belum diatur di file .env")

genai.configure(api_key=GEMINI_API_KEY)
#ai
app = FastAPI(title="CVE Assistant")

def fetch_cve(cve_id: str):
    url = f"{NVD_API}?cveId={cve_id}"
    resp = requests.get(url, timeout=15)
    if resp.status_code != 200:
        raise HTTPException(status_code=resp.status_code, detail="Failed to fetch CVE data")
    data = resp.json()
    vulns = data.get("vulnerabilities", [])
    if not vulns:
        raise HTTPException(status_code=404, detail=f"CVE {cve_id} not found in NVD")
    return vulns[0]

def get_available_model():
    available = [m.name for m in genai.list_models()]
    for pref in [
        "models/gemini-pro-latest",
        "models/gemini-2.5-pro",
        "models/gemini-2.5-flash",
        "models/gemini-flash-latest",
        "models/gemini-2.0-pro-exp",
        "models/gemini-2.0-flash",
    ]:
        if pref in available:
            return pref
    for m in available:
        if "pro" in m or "flash" in m:
            return m
    raise Exception(f"Tidak ada model Gemini yang cocok.\nModel tersedia: {available}")

def summarize_with_gemini(cve_data: dict):
    cve_info = cve_data.get("cve", {})
    descs = cve_info.get("descriptions", [])
    desc_text = next((d["value"] for d in descs if d.get("lang") == "en"), None)
    if not desc_text:
        desc_text = "No English description available."
    prompt = f"""
Kamu adalah analis SOC (Security Operations Center).
Buat ringkasan profesional dari CVE berikut.

CVE: {cve_info.get("id", "Unknown")}
Deskripsi: {desc_text}

Tulis output dalam format:

Deskripsi singkat:
Dampak:
Skenario eksploitasi:
Rekomendasi mitigasi:
"""
    model_name = get_available_model()
    model = genai.GenerativeModel(model_name)
    response = model.generate_content(prompt)
    return response.text.strip()

@app.get("/")
def root():
    return {"message": "CVE Assistant API. Gunakan endpoint /summarize?cve_id=CVE-XXXX-YYYY"}

@app.get("/summarize")
def summarize(cve_id: str = Query(..., description="CVE ID, contoh: CVE-2023-2738")):
    try:
        cve_data = fetch_cve(cve_id)
        summary = summarize_with_gemini(cve_data)
        return JSONResponse(content={"cve_id": cve_id, "summary": summary})
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))