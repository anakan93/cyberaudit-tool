from flask import Flask, render_template, request, jsonify
import socket
import ssl
import datetime
import re
import urllib.request
import urllib.error
import threading
import json

app = Flask(__name__)

# ── 1. PORT SCANNER ──────────────────────────────────────────────────────────
COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 80: "HTTP", 110: "POP3", 143: "IMAP",
    443: "HTTPS", 445: "SMB", 3306: "MySQL",
    3389: "RDP", 5432: "PostgreSQL", 8080: "HTTP-Alt", 8443: "HTTPS-Alt"
}

def scan_ports(host):
    results = []
    open_ports = []
    closed_ports = []

    def check_port(port, service):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(1)
            result = sock.connect_ex((host, port))
            sock.close()
            if result == 0:
                open_ports.append({"port": port, "service": service, "status": "open"})
            else:
                closed_ports.append({"port": port, "service": service, "status": "closed"})
        except Exception:
            closed_ports.append({"port": port, "service": service, "status": "error"})

    threads = []
    for port, service in COMMON_PORTS.items():
        t = threading.Thread(target=check_port, args=(port, service))
        threads.append(t)
        t.start()
    for t in threads:
        t.join()

    risky_open = [p for p in open_ports if p["service"] in ["Telnet", "FTP", "SMB", "RDP"]]
    score = 100 - (len(risky_open) * 20) - (len(open_ports) * 3)
    score = max(0, min(100, score))

    return {
        "open": open_ports,
        "closed": closed_ports,
        "risky": risky_open,
        "score": score,
        "summary": f"{len(open_ports)} open port(s) found — {len(risky_open)} high-risk"
    }


# ── 2. SSL CERTIFICATE CHECKER ───────────────────────────────────────────────
def check_ssl(hostname):
    try:
        ctx = ssl.create_default_context()
        with ctx.wrap_socket(socket.socket(), server_hostname=hostname) as s:
            s.settimeout(5)
            s.connect((hostname, 443))
            cert = s.getpeercert()

        expire_str = cert.get("notAfter", "")
        expire_date = datetime.datetime.strptime(expire_str, "%b %d %H:%M:%S %Y %Z")
        days_left = (expire_date - datetime.datetime.utcnow()).days

        subject = dict(x[0] for x in cert.get("subject", []))
        issuer = dict(x[0] for x in cert.get("issuer", []))
        version = cert.get("version", "N/A")

        # Check for weak protocols
        protocol = s.version() if hasattr(s, "version") else "TLS"

        issues = []
        if days_left < 30:
            issues.append(f"Certificate expires in {days_left} days — renew soon!")
        if days_left < 0:
            issues.append("Certificate has EXPIRED!")

        score = 100
        if days_left < 7:
            score -= 60
        elif days_left < 30:
            score -= 30
        elif days_left < 60:
            score -= 10

        return {
            "valid": True,
            "subject": subject.get("commonName", hostname),
            "issuer": issuer.get("organizationName", "Unknown"),
            "expires": expire_date.strftime("%d %b %Y"),
            "days_left": days_left,
            "version": version,
            "issues": issues,
            "score": score,
            "summary": f"Valid — expires in {days_left} days"
        }
    except ssl.SSLCertVerificationError as e:
        return {"valid": False, "error": "SSL verification failed: " + str(e), "score": 0, "summary": "SSL verification failed"}
    except ConnectionRefusedError:
        return {"valid": False, "error": "Port 443 not open or HTTPS not available", "score": 0, "summary": "HTTPS unavailable"}
    except Exception as e:
        return {"valid": False, "error": str(e), "score": 0, "summary": "Could not check SSL"}


# ── 3. HTTP SECURITY HEADERS ─────────────────────────────────────────────────
SECURITY_HEADERS = {
    "Strict-Transport-Security": {
        "desc": "Forces HTTPS connections",
        "severity": "high"
    },
    "Content-Security-Policy": {
        "desc": "Prevents XSS and injection attacks",
        "severity": "high"
    },
    "X-Frame-Options": {
        "desc": "Prevents clickjacking attacks",
        "severity": "medium"
    },
    "X-Content-Type-Options": {
        "desc": "Prevents MIME type sniffing",
        "severity": "medium"
    },
    "Referrer-Policy": {
        "desc": "Controls referrer information",
        "severity": "low"
    },
    "Permissions-Policy": {
        "desc": "Controls browser feature access",
        "severity": "low"
    },
    "X-XSS-Protection": {
        "desc": "Legacy XSS filter (older browsers)",
        "severity": "low"
    }
}

def check_headers(url):
    if not url.startswith("http"):
        url = "https://" + url
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "SecurityAuditTool/1.0"})
        response = urllib.request.urlopen(req, timeout=10)
        headers = {k.lower(): v for k, v in response.headers.items()}

        present = []
        missing = []
        for header, meta in SECURITY_HEADERS.items():
            if header.lower() in headers:
                present.append({
                    "header": header,
                    "value": headers[header.lower()],
                    "desc": meta["desc"],
                    "severity": meta["severity"],
                    "status": "present"
                })
            else:
                missing.append({
                    "header": header,
                    "desc": meta["desc"],
                    "severity": meta["severity"],
                    "status": "missing"
                })

        high_missing = [h for h in missing if h["severity"] == "high"]
        score = int((len(present) / len(SECURITY_HEADERS)) * 100)
        score -= len(high_missing) * 10

        return {
            "present": present,
            "missing": missing,
            "score": max(0, score),
            "summary": f"{len(present)}/{len(SECURITY_HEADERS)} security headers present"
        }
    except Exception as e:
        return {"error": str(e), "score": 0, "summary": "Could not fetch headers"}


# ── 4. PASSWORD STRENGTH CHECKER ─────────────────────────────────────────────
def check_password(password):
    issues = []
    suggestions = []
    score = 0

    length = len(password)
    has_upper = bool(re.search(r'[A-Z]', password))
    has_lower = bool(re.search(r'[a-z]', password))
    has_digit = bool(re.search(r'\d', password))
    has_special = bool(re.search(r'[!@#$%^&*(),.?":{}|<>_\-]', password))

    # Length scoring
    if length >= 16:
        score += 30
    elif length >= 12:
        score += 20
    elif length >= 8:
        score += 10
    else:
        issues.append("Too short — minimum 8 characters recommended")
        suggestions.append("Use at least 12 characters for better security")

    if has_upper:
        score += 15
    else:
        issues.append("No uppercase letters")
        suggestions.append("Add uppercase letters (A-Z)")

    if has_lower:
        score += 15
    else:
        issues.append("No lowercase letters")
        suggestions.append("Add lowercase letters (a-z)")

    if has_digit:
        score += 20
    else:
        issues.append("No numbers")
        suggestions.append("Add numbers (0-9)")

    if has_special:
        score += 20
    else:
        issues.append("No special characters")
        suggestions.append("Add special characters (!@#$%...)")

    # Pattern checks
    common_patterns = ["123456", "password", "qwerty", "abc123", "letmein", "admin"]
    for pattern in common_patterns:
        if pattern in password.lower():
            score -= 20
            issues.append(f"Contains common pattern: '{pattern}'")

    if re.search(r'(.)\1{2,}', password):
        score -= 10
        issues.append("Contains repeated characters (e.g. 'aaa')")

    score = max(0, min(100, score))

    if score >= 80:
        strength = "Strong"
        color = "green"
    elif score >= 60:
        strength = "Moderate"
        color = "yellow"
    elif score >= 40:
        strength = "Weak"
        color = "orange"
    else:
        strength = "Very Weak"
        color = "red"

    entropy = length * (
        (26 if has_upper else 0) +
        (26 if has_lower else 0) +
        (10 if has_digit else 0) +
        (32 if has_special else 0)
    )

    return {
        "score": score,
        "strength": strength,
        "color": color,
        "length": length,
        "has_upper": has_upper,
        "has_lower": has_lower,
        "has_digit": has_digit,
        "has_special": has_special,
        "issues": issues,
        "suggestions": suggestions,
        "entropy_pool": entropy,
        "summary": f"{strength} password — score {score}/100"
    }


# ── ROUTES ────────────────────────────────────────────────────────────────────
@app.route("/")
def index():
    return render_template("index.html")

@app.route("/api/scan", methods=["POST"])
def api_scan():
    data = request.json
    tool = data.get("tool")
    target = data.get("target", "").strip()

    if not target:
        return jsonify({"error": "No target provided"}), 400

    if tool == "ports":
        try:
            host = target.replace("https://", "").replace("http://", "").split("/")[0]
            ip = socket.gethostbyname(host)
            return jsonify(scan_ports(ip))
        except socket.gaierror:
            return jsonify({"error": f"Cannot resolve host: {target}", "score": 0}), 400

    elif tool == "ssl":
        host = target.replace("https://", "").replace("http://", "").split("/")[0]
        return jsonify(check_ssl(host))

    elif tool == "headers":
        return jsonify(check_headers(target))

    elif tool == "password":
        return jsonify(check_password(target))

    return jsonify({"error": "Unknown tool"}), 400


if __name__ == "__main__":
    app.run(debug=True, port=5050)
