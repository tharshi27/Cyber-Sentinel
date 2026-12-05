import os
import csv
import io
import re
import ipaddress
import socket
import socket
from urllib.parse import urlparse, urljoin
from difflib import SequenceMatcher

import requests
from flask import Flask, request, render_template_string, flash, redirect, url_for

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "change-this-secret-key")

# Demo employee records. Replace these with records supplied/published by the
# organisation. Do not treat an absent name as proof of fraud.
EMPLOYEES = [
    {"name": "Ananya Kumar", "company": "Example Technologies", "role": "HR Executive"},
    {"name": "Rahul Sharma", "company": "Example Technologies", "role": "Recruitment Lead"},
    {"name": "Priya Nair", "company": "Sample Solutions", "role": "Manager"},
]

HTML = r"""
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>CYBER SENTINEL | Threat Intelligence</title>
<style>
:root{--bg:#070b13;--panel:#101927;--line:#20344a;--cyan:#31e6df;--red:#ff496c;--green:#62f5a6;--muted:#91a7bd}
*{box-sizing:border-box}body{margin:0;background:radial-gradient(circle at 80% 0%,#10243b 0,transparent 35%),var(--bg);color:#e8f2ff;font-family:Consolas,Monaco,monospace}
header{border-bottom:1px solid var(--line);padding:22px 6%;display:flex;justify-content:space-between;align-items:center;gap:15px;flex-wrap:wrap;background:#080f1bdc}
.brand{font-size:23px;letter-spacing:3px;color:var(--cyan);font-weight:bold}.brand span{color:#fff}.tag{color:var(--muted);font-size:12px}
main{max-width:1100px;margin:35px auto;padding:0 20px}.hero{text-align:center;padding:35px 10px 25px}.eyebrow{color:var(--green);letter-spacing:3px;font-size:12px}.hero h1{font-size:clamp(30px,5vw,52px);margin:14px 0}.hero h1 b{color:var(--cyan)}.hero p{color:var(--muted);line-height:1.7;max-width:720px;margin:auto}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(290px,1fr));gap:18px}.panel{background:linear-gradient(145deg,#111d2c,#0b1320);border:1px solid var(--line);border-radius:12px;padding:23px;box-shadow:0 12px 35px #0005}.panel h2{font-size:17px;color:var(--cyan);margin:0 0 8px}.panel p,.hint{font-size:12px;color:var(--muted);line-height:1.6}
label{display:block;color:#c8d8e8;font-size:12px;margin:17px 0 7px}input{width:100%;padding:13px;background:#070e18;border:1px solid #2b4057;border-radius:7px;color:white;font:14px Consolas}input:focus{outline:1px solid var(--cyan);border-color:var(--cyan)}
button{margin-top:17px;padding:12px 18px;border:0;border-radius:6px;background:var(--cyan);color:#061018;font-weight:bold;font-family:inherit;cursor:pointer;width:100%}button:hover{filter:brightness(1.12)}
.result{margin-top:20px;padding:17px;border-radius:9px;border:1px solid var(--line);background:#08111d}.status{font-size:19px;font-weight:bold}.good{color:var(--green)}.warn{color:#ffd166}.bad{color:var(--red)}.metric{display:flex;justify-content:space-between;border-bottom:1px solid #1d2b3c;padding:9px 0;font-size:12px;gap:15px}.metric:last-child{border:0}.score{font-size:34px;color:var(--cyan);font-weight:bold}
ul{padding-left:20px;color:#c3d3e4;font-size:12px;line-height:1.8}.notice{border-left:3px solid #ffd166;padding:10px 13px;background:#2a2414;color:#ffe3a1;font-size:12px;line-height:1.6;margin:20px 0}
footer{text-align:center;color:#60758b;font-size:11px;padding:35px 10px}.flash{padding:12px;background:#2a2414;color:#ffe3a1;border:1px solid #6b5725;border-radius:7px;margin-bottom:15px}
a{color:var(--cyan)}.wide{grid-column:1/-1}
@media(max-width:600px){header{padding:18px}.tag{display:none}.hero{padding-top:20px}}
</style></head>
<body>
<header><div class="brand">◈ CYBER <span>SENTINEL</span></div><div class="tag">THREAT INTELLIGENCE // URL ANALYSIS // IDENTITY CHECK</div></header>
<main>
<section class="hero"><div class="eyebrow">[ SYSTEM ONLINE ]</div><h1>DETECT THE <b>FAKE.</b><br>VERIFY THE REAL.</h1><p>Analyse suspicious website addresses, compare them with a known official website, and check contact names against an organisation's supplied employee directory.</p></section>
{% with messages = get_flashed_messages() %}{% for m in messages %}<div class="flash">{{m}}</div>{% endfor %}{% endwith %}
<div class="grid">
<section class="panel"><h2>01 / WEBSITE SCANNER</h2><p>Inspect a URL for common phishing indicators and connection details.</p>
<form method="post" action="/scan">
<label>WEBSITE URL</label><input name="target_url" placeholder="https://example.com" required value="{{scan_input or ''}}">
<button type="submit">INITIATE SCAN →</button></form>
{% if scan %}<div class="result"><div class="status {{scan.level_class}}">{{scan.level}}</div><div class="score">{{scan.score}}/100</div>
{% for k,v in scan.metrics %}<div class="metric"><span>{{k}}</span><strong>{{v}}</strong></div>{% endfor %}
<ul>{% for item in scan.findings %}<li>{{item}}</li>{% endfor %}</ul>
<p class="hint">This is an indicator-based assessment, not a definitive certification.</p></div>{% endif %}
</section>
<section class="panel"><h2>02 / OFFICIAL SITE COMPARISON</h2><p>Compare a suspected URL against the official URL you already know from a trusted source.</p>
<form method="post" action="/compare">
<label>SUSPECTED WEBSITE</label><input name="suspect_url" placeholder="https://company-careers.example" required>
<label>KNOWN OFFICIAL WEBSITE</label><input name="official_url" placeholder="https://www.company.example" required>
<button type="submit">COMPARE DOMAINS →</button></form>
{% if comparison %}<div class="result"><div class="status {{comparison.level_class}}">{{comparison.title}}</div>
{% for k,v in comparison.metrics %}<div class="metric"><span>{{k}}</span><strong>{{v}}</strong></div>{% endfor %}
<p class="hint">{{comparison.note}}</p></div>{% endif %}
</section>
<section class="panel"><h2>03 / CONTACT PERSON CHECK</h2><p>Check whether a person's name appears in the employee records loaded by the organisation.</p>
<form method="post" action="/employee">
<label>CONTACT PERSON NAME</label><input name="person_name" placeholder="Full name" required>
<label>COMPANY NAME</label><input name="company_name" placeholder="Company name" required>
<button type="submit">VERIFY CONTACT →</button></form>
{% if employee %}<div class="result"><div class="status {{employee.level_class}}">{{employee.title}}</div>
{% for k,v in employee.metrics %}<div class="metric"><span>{{k}}</span><strong>{{v}}</strong></div>{% endfor %}
<p class="hint">{{employee.note}}</p></div>{% endif %}
</section>
<section class="panel"><h2>04 / LOAD EMPLOYEE DIRECTORY</h2><p>Upload a CSV file containing columns: <b>name, company, role</b>. Use an authorised or publicly provided employee list.</p>
<form method="post" action="/upload" enctype="multipart/form-data">
<label>EMPLOYEE CSV FILE</label><input type="file" name="employee_file" accept=".csv" required>
<button type="submit">UPLOAD DIRECTORY →</button></form>
<p class="hint">Current directory records: {{employee_count}}</p>
</section>
<section class="panel wide"><h2>SECURITY PROTOCOL / READ BEFORE TRUSTING A WEBSITE</h2><div class="notice">A low risk score does not prove a website is safe. Never enter passwords, OTPs, banking details, or identity documents on a site solely because this tool gives a low score.</div>
<ul><li>Open the organisation's official website by typing its known address yourself.</li><li>Contact the organisation using a phone number or email published on its official site.</li><li>Employee lookup only confirms a match in the currently loaded directory; it cannot prove identity.</li><li>For production use, connect a reputable threat-intelligence service such as Google Safe Browsing or VirusTotal, subject to its terms and API key requirements.</li></ul></section>
</div></main><footer>CYBER SENTINEL // EDUCATIONAL CYBERSECURITY PROJECT // USE RESPONSIBLY</footer></body></html>
"""

def normalize_url(value):
    value = (value or "").strip()
    if not value:
        raise ValueError("Please enter a website URL.")
    if not re.match(r"^https?://", value, re.I):
        value = "https://" + value
    parsed = urlparse(value)
    if not parsed.hostname:
        raise ValueError("The URL is not valid. Enter a domain such as https://example.com.")
    return value

def get_domain(url):
    return (urlparse(url).hostname or "").lower().strip(".")

def ensure_public_host(url):
    """Block localhost/private destinations to reduce SSRF risk."""
    host = urlparse(url).hostname
    if not host:
        raise ValueError("Invalid hostname.")
    try:
        addresses = {item[4][0] for item in socket.getaddrinfo(host, None)}
    except socket.gaierror:
        raise ValueError("The hostname could not be resolved.")
    for address in addresses:
        if not ipaddress.ip_address(address).is_global:
            raise ValueError("Scanning local or private network addresses is blocked.")

def fetch_site(url):
    # Validate every redirect destination and limit the number of redirects.
    current = url
    response = None
    for _ in range(6):
        ensure_public_host(current)
        response = requests.get(
            current, timeout=8, allow_redirects=False,
            headers={"User-Agent": "CyberSentinelEducationalScanner/1.0"},
            stream=True
        )
        if response.is_redirect or response.is_permanent_redirect:
            location = response.headers.get("Location")
            response.close()
            if not location:
                break
            current = urljoin(current, location)
            continue
        break
    if response is None:
        raise requests.RequestException("No response")
    final_url = current
    content_type = response.headers.get("Content-Type", "")
    title = ""
    if "text/html" in content_type.lower():
        response.raw.decode_content = True
        chunk = response.raw.read(50000, decode_content=True)
        match = re.search(rb"<title[^>]*>(.*?)</title>", chunk, re.I | re.S)
        if match:
            title = re.sub(r"\\s+", " ", match.group(1).decode("utf-8", "ignore")).strip()[:150]
    status = response.status_code
    response.close()
    return final_url, status, title

def analyse_url(raw_url):
    url = normalize_url(raw_url)
    parsed = urlparse(url)
    host = parsed.hostname or ""
    findings, metrics = [], []
    score = 0

    if parsed.scheme != "https":
        score += 20
        findings.append("The submitted address does not use HTTPS.")
    else:
        findings.append("HTTPS is present, but this alone does not prove legitimacy.")

    try:
        ipaddress.ip_address(host)
        score += 25
        findings.append("The address uses an IP address instead of a normal domain name.")
    except ValueError:
        pass

    if "@" in url:
        score += 20
        findings.append("The URL contains an @ symbol, which can obscure the destination.")
    if host.startswith("xn--") or ".xn--" in host:
        score += 15
        findings.append("The domain contains internationalised/punycode text.")
    if len(url) > 100:
        score += 10
        findings.append("The URL is unusually long.")
    if host.count("-") >= 3:
        score += 10
        findings.append("The domain contains several hyphens.")
    if re.search(r"(login|verify|secure|update|account|banking|password|wallet)", url, re.I):
        score += 8
        findings.append("The URL contains words commonly used in credential-bait links; this is not proof of fraud.")
    if not findings:
        findings.append("No basic URL red flags were detected. Further verification is still required.")

    final_url, status, title = "Not checked", "Unavailable", "Unavailable"
    fetch_note = "Live page details could not be retrieved."
    try:
        final_url, status, title = fetch_site(url)
        fetch_note = "The website responded to an HTTP request."
        if get_domain(final_url) != host:
            score += 15
            findings.append("The website redirected to a different domain. Check whether this redirect is expected.")
    except requests.RequestException:
        findings.append("The site could not be reached by this scanner; this may be due to blocking or network issues.")
    except Exception:
        findings.append("Some page details could not be read.")

    score = min(score, 100)
    if score >= 50:
        level, css = "HIGH RISK INDICATORS", "bad"
    elif score >= 25:
        level, css = "SUSPICIOUS — VERIFY FIRST", "warn"
    else:
        level, css = "FEW BASIC RED FLAGS DETECTED", "good"

    metrics = [
        ("Submitted domain", host),
        ("HTTPS", "Yes" if parsed.scheme == "https" else "No"),
        ("HTTP response", str(status)),
        ("Final URL", final_url),
        ("Page title", title or "Not detected"),
        ("Connection", fetch_note),
    ]
    return {"score": score, "level": level, "level_class": css,
            "metrics": metrics, "findings": findings}

def compare_sites(suspect, official):
    suspect = normalize_url(suspect)
    official = normalize_url(official)
    sd, od = get_domain(suspect), get_domain(official)
    # Compare registrable-looking labels conservatively; this is a heuristic,
    # not a public-suffix-list implementation.
    sbase, obase = sd.replace("www.", "").split(".")[0], od.replace("www.", "").split(".")[0]
    similarity = round(SequenceMatcher(None, sbase, obase).ratio() * 100)
    same = sd == od
    findings = []
    if same:
        title, css = "SAME HOSTNAME", "good"
        note = "Both addresses use the same hostname. Confirm that the official address itself is correct."
    elif similarity >= 65:
        title, css = "POSSIBLE LOOKALIKE DOMAIN", "bad"
        note = "The domain labels look similar but are not identical. This can be a typosquatting signal."
        findings.append("The domain names are similar, but their hostnames differ.")
    else:
        title, css = "DIFFERENT DOMAINS", "warn"
        note = "Different domains may be legitimate (for example, a third-party portal), but verify through the organisation."
        findings.append("The hostnames are different.")
    if urlparse(suspect).scheme != "https":
        findings.append("The suspected URL does not use HTTPS.")
    return {"title": title, "level_class": css,
            "metrics": [("Suspected hostname", sd), ("Official hostname", od),
                        ("Name similarity (heuristic)", f"{similarity}%"),
                        ("Exact hostname match", "Yes" if same else "No")],
            "note": note + (" " + " ".join(findings) if findings else "")}

def clean_text(s):
    return re.sub(r"\s+", " ", (s or "").strip()).casefold()

@app.route("/", methods=["GET"])
def home():
    return render_template_string(HTML, scan=None, comparison=None, employee=None,
                                  scan_input="", employee_count=len(EMPLOYEES))

@app.route("/scan", methods=["POST"])
def scan():
    try:
        result = analyse_url(request.form.get("target_url"))
        return render_template_string(HTML, scan=result, scan_input=request.form.get("target_url"),
                                      comparison=None, employee=None, employee_count=len(EMPLOYEES))
    except ValueError as e:
        flash(str(e))
        return redirect(url_for("home"))

@app.route("/compare", methods=["POST"])
def compare():
    try:
        result = compare_sites(request.form.get("suspect_url"), request.form.get("official_url"))
        return render_template_string(HTML, scan=None, scan_input="", comparison=result,
                                      employee=None, employee_count=len(EMPLOYEES))
    except ValueError as e:
        flash(str(e))
        return redirect(url_for("home"))

@app.route("/employee", methods=["POST"])
def employee():
    name, company = clean_text(request.form.get("person_name")), clean_text(request.form.get("company_name"))
    if not name or not company:
        flash("Enter both the contact person's name and company.")
        return redirect(url_for("home"))
    match = next((x for x in EMPLOYEES
                  if clean_text(x["name"]) == name and clean_text(x["company"]) == company), None)
    if match:
        result = {"title": "MATCH FOUND IN LOADED DIRECTORY", "level_class": "good",
                  "metrics": [("Name", match["name"]), ("Company", match["company"]), ("Listed role", match.get("role", "Not provided"))],
                  "note": "This is a directory match only. Confirm the person's identity using contact details published by the official organisation."}
    else:
        result = {"title": "NO MATCH IN LOADED DIRECTORY", "level_class": "warn",
                  "metrics": [("Name searched", request.form.get("person_name")), ("Company searched", request.form.get("company_name"))],
                  "note": "The person was not found in the current dataset. The list may be incomplete or outdated; this is not proof that the person is fraudulent."}
    return render_template_string(HTML, scan=None, scan_input="", comparison=None,
                                  employee=result, employee_count=len(EMPLOYEES))

@app.route("/upload", methods=["POST"])
def upload():
    global EMPLOYEES
    file = request.files.get("employee_file")
    if not file or not file.filename.lower().endswith(".csv"):
        flash("Please upload a CSV file.")
        return redirect(url_for("home"))
    try:
        content = file.stream.read().decode("utf-8-sig")
        reader = csv.DictReader(io.StringIO(content))
        required = {"name", "company"}
        if not reader.fieldnames or not required.issubset({x.strip().lower() for x in reader.fieldnames}):
            raise ValueError("CSV must contain name and company columns. role is optional.")
        rows = []
        for row in reader:
            normalized = {str(k).strip().lower(): (v or "").strip() for k, v in row.items() if k}
            if normalized.get("name") and normalized.get("company"):
                rows.append({"name": normalized["name"], "company": normalized["company"],
                             "role": normalized.get("role", "")})
        if not rows:
            raise ValueError("No valid employee rows were found.")
        EMPLOYEES = rows
        flash(f"Directory loaded: {len(rows)} employee records.")
    except Exception as e:
        flash(f"Upload failed: {e}")
    return redirect(url_for("home"))

if __name__ == "__main__":
    app.run(debug=False)
