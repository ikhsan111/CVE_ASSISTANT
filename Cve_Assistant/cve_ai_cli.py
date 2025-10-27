import os
import requests
from dotenv import load_dotenv
import google.generativeai as genai

# === Konfigurasi API Keys ===
load_dotenv()
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY")
NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"

if not GEMINI_API_KEY:
    raise Exception("❌ GEMINI_API_KEY belum diatur di file .env")

# Konfigurasi Gemini SDK
genai.configure(api_key=GEMINI_API_KEY)


def fetch_cve(cve_id: str):
    """Ambil data CVE dari NVD API"""
    url = f"{NVD_API}?cveId={cve_id}"
    print(f"🔍 Mengambil data CVE dari NVD untuk {cve_id} ...")
    resp = requests.get(url, timeout=15)
    if resp.status_code != 200:
        raise Exception(f"Gagal mengambil data CVE ({resp.status_code})")
    data = resp.json()
    vulns = data.get("vulnerabilities", [])
    if not vulns:
        raise Exception(f"CVE {cve_id} tidak ditemukan di NVD")
    return vulns[0]


def get_available_model():
    """Cari model Gemini yang cocok dari daftar yang tersedia"""
    available = [m.name for m in genai.list_models()]
    # Prioritaskan model pro terbaru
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
    # fallback: cari model yang mengandung 'pro' atau 'flash'
    for m in available:
        if "pro" in m or "flash" in m:
            return m
    raise Exception(f"Tidak ada model Gemini yang cocok.\nModel tersedia: {available}")


def summarize_with_gemini(cve_data: dict):
    """Gunakan Gemini untuk ringkas CVE"""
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

    # Pilih model yang tersedia
    model_name = get_available_model()
    print(f"🔎 Menggunakan model: {model_name}")
    model = genai.GenerativeModel(model_name)
    response = model.generate_content(prompt)
    return response.text.strip()


if __name__ == "__main__":
    try:
        cve_id = input("Masukkan CVE ID (contoh: CVE-2023-2738): ").strip()
        cve_data = fetch_cve(cve_id)
        print("\n✅ Data ditemukan. Menganalisis dengan Gemini...\n")
        summary = summarize_with_gemini(cve_data)
        print("=== HASIL RINGKASAN ===\n")
        print(summary)
    except Exception as e:
        print("❌ Error:", e)
