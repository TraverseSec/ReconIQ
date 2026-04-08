
def score_artifact(enrichment_result):
    artifact_type = enrichment_result.get("artifact_type")
    score = 0
    reasons = []

    if artifact_type == "IP Address":
        score, reasons = score_ip(enrichment_result)
    elif artifact_type == "Domain":
        score, reasons = score_domain(enrichment_result)
    elif artifact_type == "URL":
        score, reasons = score_url(enrichment_result)
    elif artifact_type == "File Hash":
        score, reasons = score_hash(enrichment_result)
    else:
        reasons.append("Unknown artifact type")

    score = min(score, 100)
    severity = score_mapping(score)

    if not reasons:
        reasons.append("No notable risk indicators were found by the current rule set")

    return {
        "score": score,
        "severity": severity,
        "reasons": reasons,
    }


def score_mapping(score):
    if score >= 80:
        return "Critical"
    if score >= 60:
        return "High"
    if score >= 40:
        return "Medium"
    if score >= 20:
        return "Low"
    
    return "Informational"

def score_ip(enrichment_result):

    score = 0
    reasons = []

    if enrichment_result.get("is_global"):
        score += 25
        reasons.append("IP address is publicly routable")

    if not enrichment_result.get("is_private") and not enrichment_result.get("is_global"):
        score += 10
        reasons.append("IP address is not private")

    return score, reasons

def score_domain(enrichment_result):
    score = 0
    reasons = []

    value = enrichment_result.get("value", "").lower()
    tld = enrichment_result.get("tld", "").lower()
    label_count = enrichment_result.get("label_count", 0)

    suspicious_tlds = {"zip", "click", "top", "xyz"}

    if tld in suspicious_tlds:
        score += 25
        reasons.append(f"Domain uses a higher-risk TLD: .{tld}")

    if label_count >= 4:
        score += 15
        reasons.append("Domain has many subdomain levels") 

    if "xn--" in value:
        score += 20
        reasons.append("Domain contains punycode")

    if len(value) > 30:
        score += 10
        reasons.append("Domain is unusually long")

    return score, reasons

def score_url(enrichment_result):
    
    score = 0
    reasons = []

    value = enrichment_result.get("value", "")
    scheme = enrichment_result.get("scheme", "").lower()
    hostname = enrichment_result.get("hostname", "")
    path = enrichment_result.get("path", "").lower()

    suspicious_extensions = (
        ".exe", ".zip", ".js", ".bat", ".ps1", ".dll", ".scr", ".msi"
    )

    if scheme == "http":
        score += 20
        reasons.append("URL uses HTTP instead of HTTPS")

    if hostname and "." in hostname and all(part.isdigit() for part in hostname.split(".")):
        score += 25
        reasons.append("URL uses an IP address as the hostname")

    if path.endswith(suspicious_extensions):
        score += 30
        reasons.append("URL path ends with a potentially risky file type")

    if "@" in value:
        score += 15
        reasons.append("URL contains an @ symbol")

    if len(path) > 50:
        score += 10
        reasons.append("URL path is unusually long")

    return score, reasons

def score_hash(enrichment_result):

    score = 0
    reasons = []

    hash_type = enrichment_result.get("hash_type", "Unknown")
    length = enrichment_result.get("length", 0)

    if hash_type == "MD5":
        score += 15
        reasons.append("Hash uses MD5, which is an older weaker algorithm")
    elif hash_type == "SHA1":
        score += 10
        reasons.append("Hash uses SHA1, which is an older weaker algorithm")
    elif hash_type == "Unknown":
        score += 20
        reasons.append("Hash type is unknown")

    if length not in (32, 40, 64):
        score += 20
        reasons.append("Hash length is unusual")

    return score, reasons