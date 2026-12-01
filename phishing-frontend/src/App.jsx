import React, { useState } from "react";
import "./App.css";

function App() {
  const [url, updateUrl] = useState("");
  const [result, updateResult] = useState(null);
  const [error, updateError] = useState("");
  const [loading, setLoading] = useState(false);

  const checkButton = async () => {
    if (url.trim() === "") {
      updateError("Please enter a URL");
      updateResult(null);
      return;
    }

    setLoading(true);
    updateError("");
    updateResult(null);
    try {
      const response = await fetch("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: url.trim() }),
      });
      if (!response.headers.get("content-type")?.includes("application/json")) {
        throw new Error(
          "The API returned an unexpected response. Start the Python backend with `python3 app.py` and try again."
        );
      }
      const data = await response.json();
      if (!response.ok) {
        throw new Error(data.error || "Could not analyze URL");
      }
      updateResult(data);
    } catch (error) {
      updateError(error.message);
    } finally {
      setLoading(false);
    }
  };
  return (
    <div className="app">
      <div className="card">
        <h1 className="title">Phishing URL Detector</h1>
        <p className="subtitle">
          Enter a URL below to analyze whether it looks safe, suspicious, or phishing.
        </p>

        <label className="input-label">Enter URL</label>
        <input
          type="text"
          placeholder="https://example.com"
          value={url}
          onChange={(e) => updateUrl(e.target.value)}
          onKeyDown={(event) => {
            if (event.key === "Enter") {
              checkButton();
            }
          }}
          className="url-input"
        />

        <button className="check-btn" onClick={checkButton} disabled={loading}>
          {loading ? "Checking..." : "Check URL"}
        </button>

        <div className="result-box">
          <h3>Result</h3>
          {loading && <p>Checking...</p>}
          {error && <p className="error-text">{error}</p>}
          {result && (
            <div className={`verdict verdict-${result.verdict.toLowerCase().replace(" ", "-")}`}>
              <strong>{result.verdict}</strong>
              <span>Combined score: {result.combined_score}</span>
              <div className="score-grid">
                <span>Lexical: {result.lexical_score}</span>
                <span>Network: {result.network_score}</span>
                <span>Content: {result.content_score}</span>
              </div>
            </div>
          )}
          {!loading && !error && !result && <p>No URL checked yet</p>}
        </div>
      </div>
    </div>
  );
}

export default App;