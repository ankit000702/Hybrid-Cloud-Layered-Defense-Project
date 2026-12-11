from flask import Flask, render_template, request, jsonify
from modules.firewall import RULES, evaluate
from modules.ids_monitor import ALERTS, classify
from modules.malware_scanner import scan_name
from modules.risk_assessment import RISKS

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 1024 * 1024

@app.get("/")
def home():
    return render_template("index.html", rules=RULES, alerts=ALERTS, risks=RISKS)

@app.post("/api/firewall")
def firewall():
    return jsonify(evaluate(request.get_json(silent=True) or {}))

@app.post("/api/ids")
def ids():
    return jsonify(classify(request.get_json(silent=True) or {}))

@app.post("/api/malware")
def malware():
    return jsonify(scan_name(str((request.get_json(silent=True) or {}).get("filename", ""))[:180]))

@app.get("/health")
def health():
    return jsonify(status="ok", mode="educational-simulation")

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
