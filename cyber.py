
from flask import Flask, request, render_template_string
from urllib.parse import urlparse
import ipaddress

app = Flask(__name__)

def check_url(url):

    score = 0
    reasons = []

    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    try:
        parsed = urlparse(url)
        domain = parsed.hostname
        port = parsed.port
    except ValueError:
        return 100, "High Risk", ["Invalid URL or port number"]

    if not domain:
        return 100, "High Risk", ["Invalid website URL"]

    if parsed.scheme == "http":
        score += 10
        reasons.append("Website uses HTTP instead of HTTPS")

    if len(url) > 75:
        score += 10
        reasons.append("URL is unusually long")

    if "@" in url:
        score += 15
        reasons.append("URL contains @ symbol")

    try:
        ipaddress.ip_address(domain)
        score += 25
        reasons.append("Website uses an IP address instead of a domain")
    except ValueError:
        pass

    if "%" in domain or "_" in domain:
        score += 10
        reasons.append("Unusual characters found in domain")

    if len(domain.split(".")) > 4:
        score += 10
        reasons.append("Too many subdomains found")

    shorteners = ["bit.ly", "tinyurl.com", "t.co", "is.gd"]

    if domain.lower() in shorteners:
        score += 15
        reasons.append("URL uses a known URL shortener")

    words = ["login", "verify", "account", "secure", "update", "banking"]

    for word in words:
        if word in url.lower():
            score += 5
            reasons.append("Sensitive word found: " + word)

    if port is not None and port not in [80, 443]:
        score += 15
        reasons.append("Unusual port number detected")

    score = min(score, 100)

    if score < 25:
        category = "Low Risk"
    elif score < 50:
        category = "Suspicious"
    else:
        category = "High Risk"

    if not reasons:
        reasons.append("No selected warning signs were found")

    return score, category, reasons


html = """
<!DOCTYPE html>
<html>
<head>
    <title>Phishing Website Detector</title>
    <style>
        body {
            font-family: Arial;
            background: #101827;
            color: white;
            text-align: center;
            padding: 40px;
        }
        .box {
            background: #1e293b;
            padding: 30px;
            border-radius: 12px;
            max-width: 550px;
            margin: auto;
        }
        input {
            width: 85%;
            padding: 12px;
            margin: 15px;
            border-radius: 5px;
            border: none;
        }
        button {
            padding: 12px 25px;
            background: #16a085;
            color: white;
            border: none;
            border-radius: 5px;
            cursor: pointer;
        }
        .result {
            margin-top: 25px;
            text-align: left;
        }
    </style>
</head>
<body>
    <div class="box">
        <h1>Phishing Website Detector</h1>
        <p>Enter a website URL to check its risk</p>

        <form method="POST">
            <input type="text" name="url"
            placeholder="https://example.com" required>
            <br>
            <button type="submit">Check Website</button>
        </form>

        {% if score is not none %}
        <div class="result">
            <h2>Risk Score: {{ score }}/100</h2>
            <h2>Result: {{ category }}</h2>
            <h3>Warning Signs:</h3>
            <ul>
                {% for reason in reasons %}
                <li>{{ reason }}</li>
                {% endfor %}
            </ul>
        </div>
        {% endif %}
    </div>
</body>
</html>
"""


@app.route("/", methods=["GET", "POST"])
def home():

    score = None
    category = None
    reasons = []

    if request.method == "POST":
        url = request.form.get("url", "").strip()

        if url:
            score, category, reasons = check_url(url)

    return render_template_string(
        html,
        score=score,
        category=category,
        reasons=reasons
    )


if __name__ == "__main__":
    app.run(debug=True)
