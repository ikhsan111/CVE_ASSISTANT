def summarize_with_prompt(cve_data: dict):
    desc = cve_data.get("cve", {}).get("descriptions", [])
    desc_text = next((d["value"] for d in desc if d.get("lang") == "en"), "No description available")

    prompt = f"""
You are a cybersecurity assistant. Summarize the following CVE data in clear language.
Include:
- Summary of vulnerability
- Impact and affected components
- Possible exploit scenarios
- Recommended mitigations

CVE Description:
{desc_text}
"""

    summary = {
        "summary": desc_text[:200] + ("..." if len(desc_text) > 200 else ""),
        "impact": "Potential system compromise or denial of service depending on configuration.",
        "mitigation": "Update to the latest patched version provided by the vendor.",
        "prompt_used": prompt.strip()
    }
    return summary
