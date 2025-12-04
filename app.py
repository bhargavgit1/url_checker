from flask import Flask, render_template, request
import validators
import ssl, socket
import requests
import base64

# ----------------------------
# VirusTotal Scan
# ----------------------------
VIRUSTOTAL_API_KEY = "f62ac1bfd96eff3d1f7c14d283561b219d9698db509044d83f5540c7147bc331"  # Replace with your own API key

def scan_with_virustotal(url):
    try:
        encoded_url = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        api_url = f"https://www.virustotal.com/api/v3/urls/{encoded_url}"

        headers = {
            "x-apikey": VIRUSTOTAL_API_KEY
        }

        response = requests.get(api_url, headers=headers)

        if response.status_code != 200:
            return {"malicious": 0, "suspicious": 0, "harmless": 0}

        data = response.json()
        stats = data["data"]["attributes"]["last_analysis_stats"]

        return {
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0)
        }

    except:
        return {"malicious": 0, "suspicious": 0, "harmless": 0}


# ----------------------------
# Suspicious URL Pattern Checker
# ----------------------------
def check_suspicious_patterns(url):
    suspicious = []

    if len(url) > 80:
        suspicious.append("URL is unusually long")

    bad_chars = ["@", "%", "$", "<", ">", "{", "}", "`"]
    if any(c in url for c in bad_chars):
        suspicious.append("URL contains suspicious characters")

    if url.count("-") > 3:
        suspicious.append("Too many hyphens")

    if url.count(".") > 5:
        suspicious.append("Too many subdomains")

    if suspicious:
        return suspicious
    return ["No basic suspicious patterns detected"]


# ----------------------------
# SSL Certificate Check
# ----------------------------
def check_ssl(domain):
    try:
        ctx = ssl.create_default_context()
        with ctx.wrap_socket(socket.socket(), server_hostname=domain) as s:
            s.settimeout(5)
            s.connect((domain, 443))
            s.getpeercert()

        return "Valid SSL Certificate"

    except:
        return "Invalid or No SSL Certificate"


# ----------------------------
# Risk Score Calculation
# ----------------------------
def calculate_risk(ssl_status, suspicious_patterns, vt_result):
    score = 0

    # SSL
    if ssl_status == "Invalid or No SSL Certificate":
        score += 25

    # Suspicious patterns
    if suspicious_patterns != ["No basic suspicious patterns detected"]:
        score += 30

    # VirusTotal
    score += vt_result["malicious"] * 20
    score += vt_result["suspicious"] * 10

    return min(score, 100)


# ----------------------------
# Final Verdict
# ----------------------------
def safety_verdict(score):
    if score <= 20:
        return "SAFE, U CAN USE"
    elif score <= 50:
        return "SMALL RISK"
    elif score <= 75:
        return "RISKY, THINK ONCE"
    else:
        return "DANGEROUS,AVOID IT"


# ----------------------------
# Personal Info Advice
# ----------------------------
def personal_info_advice(score, ssl_status):
    if score <= 20 and ssl_status == "Valid SSL Certificate":
        return "Yes, it's safe to share personal information."

    if score <= 50:
        return "Share personal info with ur risk."

    return "NO — Do NOT enter passwords or personal data!"


# ----------------------------
# Flask App
# ----------------------------
app = Flask(__name__)

@app.route("/", methods=["GET", "POST"])
def index():
    result = None

    if request.method == "POST":
        url = request.form.get("url")

        if not validators.url(url):
            result = {"status": "invalid", "message": "Invalid URL format"}
        else:
            domain = url.split("//")[-1].split("/")[0]

            ssl_status = check_ssl(domain)
            suspicious_patterns = check_suspicious_patterns(url)
            vt_result = scan_with_virustotal(url)

            score = calculate_risk(ssl_status, suspicious_patterns, vt_result)

            result = {
                "status": "valid",
                "url": url,
                "ssl_status": ssl_status,
                "suspicious": suspicious_patterns,
                "vt_result": vt_result,
                "risk_score": score,
                "verdict": safety_verdict(score),
                "personal_info": personal_info_advice(score, ssl_status)
            }

    return render_template("index.html", result=result)


# ----------------------------
# Start Server
# ----------------------------
if __name__ == "__main__":
    print("Starting Flask server...")
    app.run(debug=True)
