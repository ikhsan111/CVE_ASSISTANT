import requests
import os
from fastapi import HTTPException

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_API_KEY = os.getenv("NVD_API_KEY", "")

def fetch_cve(cve_id: str):
    headers = {"apiKey": NVD_API_KEY} if NVD_API_KEY else {}
    url = f"{NVD_API}?cveId={cve_id}"
    resp = requests.get(url, headers=headers, timeout=15)
    if resp.status_code != 200:
        raise HTTPException(status_code=resp.status_code, detail="Failed to fetch CVE data")
    data = resp.json()
    if not data.get("vulnerabilities"):
        raise HTTPException(status_code=404, detail="CVE not found in NVD")
    return data["vulnerabilities"][0]
