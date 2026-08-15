
def normalize_checker_result(checker_name: str, raw_result: dict | None) -> dict:
    if not isinstance(raw_result, dict) or raw_result.get("error"):
        error_msg = raw_result.get("error", "No data / Timeout") if isinstance(raw_result, dict) else "None"
        return {
            "checker_name": checker_name,
            "probability": 0.0,
            "details": {
                "reason": f"Checker failed ({error_msg})",
                "raw": raw_result or {}
            }
        }


    if checker_name == "gsb_checker":
        is_malicious = raw_result.get("is_malicious")
        threat_type = raw_result.get("threat_type", "UNKNOWN_THREAT")
        
        if is_malicious is True:
            prob = 1.0
            reason = f"Flagged by Google Safe Browsing ({threat_type})"
        else:
            prob = 0.0
            reason = "Clean in Google Safe Browsing"


    elif checker_name == "urlhaus_checker":
        is_malicious = raw_result.get("is_malicious")
        threat_type = raw_result.get("threat_type", "UNKNOWN")
        
        if is_malicious is True:
            prob = 1.0
            reason = f"Flagged by URLhaus ({threat_type})"
        else:
            prob = 0.0
            reason = "Clean in URLhaus"

    
    elif checker_name == "virustotal":
        count = raw_result.get("malicious_count", 0)
        if count >= 3:
            prob = 1.0
            reason = f"High risk: Flagged by {count} engines on VirusTotal"
        elif count > 0:
            prob = 0.60
            reason = f"Suspicious: Flagged by {count} engine(s) on VirusTotal"
        else:
            prob = 0.0
            reason = "Clean on VirusTotal"

   
    elif checker_name == "domain_age":
        age = raw_result.get("age_days")
        if age is not None:
            if age <= 7:
                prob, reason = 0.90, f"Extremely new domain ({age} days old)"
            elif age <= 30:
                prob, reason = 0.60, f"Very new domain ({age} days old)"
            elif age <= 90:
                prob, reason = 0.35, f"Young domain ({age} days old)"
            else:
                prob, reason = 0.05, f"Established domain ({age} days old)"
        else:
            prob, reason = 0.40, "WHOIS data hidden or unreachable"


    elif checker_name == "ssl_cert":
        age = raw_result.get("age_days")
        if raw_result.get("invalid"):
            prob, reason = 0.85, "Invalid or untrusted SSL certificate"
        elif age is not None and age <= 3:
            prob, reason = 0.70, f"SSL cert issued very recently ({age} days ago)"
        else:
            prob, reason = 0.10, "Valid SSL certificate"


    elif checker_name == "content_checker":
        has_card = raw_result.get("card_fields", False)
        has_pwd = raw_result.get("password_fields", False)
        
        if has_card:
            prob, reason = 0.95, "Sensitive payment/card input fields detected"
        elif has_pwd:
            prob, reason = 0.80, "Login/password form detected"
        else:
            prob, reason = 0.0, "No sensitive input forms detected"


    elif checker_name == "llm_text_analysis":
        risk_score = raw_result.get("risk_score", 0)
        prob = round(risk_score / 100.0, 2)
        reason = f"LLM contextual phishing score: {risk_score}%"

    else:
        prob = 0.0
        reason = "Unknown checker"

    return {
        "checker_name": checker_name,
        "probability": prob,
        "details": {
            "reason": reason,
            "raw": raw_result
        }
    }