# URL phishing-detector

## Run locally

Install the Python dependencies:

```bash
python3 -m pip install -r requirements.txt
```

Start the Python API:

```bash
python3 app.py
```

In a second terminal, start the React frontend:

```bash
cd phishing-frontend
npm install
npm start
```

Open http://localhost:3000.

## Example URLs to check

Try these in the detector:

- `https://example.com/` — expected **LIKELY SAFE**
- `http://secure-login.example/verify-account` — expected **SUSPICIOUS**
- `http://secure-login-verify-account-update.example/192.0.2.1@bank-password-confirm/%2Fsecurity/very-long-path-segment` — expected **PHISHING**

The `.example` domain is reserved for documentation and will not open as a
real site. Those two cases demonstrate URL-pattern scoring only; results for
real sites may vary with DNS and page-content checks.

## About
This project detects phishing URLs using a rule-based combination of lexical,
network, and page-content checks. It does not use a machine-learning model.

Scores range from 0 to 1. The combined score gives the strongest category
(lexical, network, or content) 60% weight and the other two 20% each. Scores
below 0.12 are **LIKELY SAFE**, scores from 0.12 to below 0.35 are
**SUSPICIOUS**, and scores of 0.35 or higher are **PHISHING**.

Unavailable WHOIS or DNS data is treated as unknown rather than suspicious.
These rule-based results are indicators, not a guarantee that a URL is safe.
Page fetching is limited to public hosts on standard HTTP/HTTPS ports, and
private destinations are blocked, including when reached through redirects.

