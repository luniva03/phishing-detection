from flask import Flask, jsonify, request
from urllib.parse import urlparse

import content as c
import lexical as l
import network as n
from scoring import combine_scores, verdict_for_score


app = Flask(__name__)


def normalize_url(value):
    value = value.strip()
    if not value:
        return None
    if "://" not in value:
        try:
            parsed = urlparse(value)
        except ValueError:
            return None
        if parsed.scheme:
            return None
        value = "https://" + value

    try:
        parsed = urlparse(value)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            return None
    except ValueError:
        return None
    return value


@app.get("/api/health")
def health():
    return jsonify({"status": "ok"})


@app.post("/api/analyze")
def analyze():
    data = request.get_json(silent=True) or {}
    url = normalize_url(str(data.get("url", "")))
    if not url:
        return jsonify({"error": "Please enter a URL"}), 400

    try:
        c.validate_url(url)
    except c.UnsafeDestinationError as exc:
        return jsonify({"error": str(exc)}), 400

    try:
        lex_ftrs = l.analyze_url(url)
        whois_ftrs = n.whois_features(lex_ftrs["domain"])
        dns_ftrs = n.dns_features(lex_ftrs["domain"])
        web_ftrs = c.fetch_page(url)
        all_ftrs = lex_ftrs | whois_ftrs | dns_ftrs | web_ftrs

        lex_score = l.lex_score(all_ftrs)
        net_score = n.net_score(whois_ftrs, dns_ftrs)
        content_score = c.content_score(c.content_features(web_ftrs))

        combined = combine_scores(lex_score, net_score, content_score)
        verdict = verdict_for_score(combined)
        return jsonify({
            "url": url,
            "lexical_score": round(lex_score, 3),
            "network_score": round(net_score, 3),
            "content_score": round(content_score, 3),
            "combined_score": round(combined, 3),
            "verdict": verdict,
        })
    except c.UnsafeDestinationError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        return jsonify({"error": f"Analysis failed: {exc}"}), 500


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
