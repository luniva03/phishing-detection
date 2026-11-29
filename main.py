import lexical as l
import content as c
import network as n
from scoring import combine_scores, verdict_for_score
from urllib.parse import urlparse


def normalize_url(value):
    value = value.strip()
    if not value:
        return None
    parsed = urlparse(value)
    if parsed.scheme and "://" not in value:
        return None
    if "://" not in value:
        value = "https://" + value
        parsed = urlparse(value)

    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return None
    return value

url = normalize_url(input("Enter url to check: "))
if not url:
    raise SystemExit("Please enter a valid HTTP or HTTPS URL")

lex_ftrs   = l.analyze_url(url)
whois_ftrs = n.whois_features(lex_ftrs['domain'])
dns_ftrs   = n.dns_features(lex_ftrs['domain'])       
web_ftrs   = c.fetch_page(url)

all_ftrs = lex_ftrs | whois_ftrs | dns_ftrs | web_ftrs

l_score = l.lex_score(all_ftrs)
n_score = n.net_score(whois_ftrs, dns_ftrs)          
c_score = c.content_score(c.content_features(web_ftrs))

combined = combine_scores(l_score, n_score, c_score)
verdict = verdict_for_score(combined)

print(f"\nURL          : {url}")
print(f"Lexical score: {l_score:.3f}")
print(f"Network score: {n_score:.3f}")
print(f"Content score: {c_score:.3f}")
print(f"Combined     : {combined:.3f}")
print(f"Verdict      : {verdict}")
