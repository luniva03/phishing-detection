def combine_scores(lexical: float, network: float, content: float) -> float:
    scores = (lexical, network, content)
    strongest = max(scores)
    return 0.6 * strongest + 0.2 * (sum(scores) - strongest)


def verdict_for_score(score: float) -> str:
    if score >= 0.35:
        return "PHISHING"
    if score >= 0.12:
        return "SUSPICIOUS"
    return "LIKELY SAFE"
