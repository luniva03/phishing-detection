# URL phishing-detector

## Run locally

Start the Python API:

```bash
python3 app.py
```

In a second terminal, start the React frontend:

```bash
cd phishing-frontend
npm start
```

Open http://localhost:3000.

## About
This project detects phishing URLs using a rule-based combination of lexical,
network, and page-content checks. It does not use a machine-learning model.

Scores range from 0 to 1. The combined score gives the strongest category
(lexical, network, or content) 60% weight and the other two 20% each. Scores
below 0.12 are **LIKELY SAFE**, scores from 0.12 to below 0.35 are
**SUSPICIOUS**, and scores of 0.35 or higher are **PHISHING**.

Unavailable WHOIS or DNS data is treated as unknown rather than suspicious.
These rule-based results are indicators, not a guarantee that a URL is safe.

