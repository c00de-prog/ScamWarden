CHECKER_CONFIDENCE = {
    "gsb_checker": 0.98,
    "urlhaus_checker": 0.98,
    "virustotal": 0.95,
    "domain_age": 0.60,
    "ssl_cert": 0.50,
    "content_checker": 0.85,
    "llm_text_analysis": 0.70
}


def calculate_noisy_or(normalized_results: list[dict]) -> dict:
    not_phishing_prob = 1.0
    evaluated_signals = []

    for item in normalized_results:
        name = item.get("checker_name", "unknown")
        
        p = float(item.get("probability", 0.0))
        w = float(CHECKER_CONFIDENCE.get(name, 0.50))
        
        
        effective_threat = p * w
        
        
        not_phishing_prob *= (1.0 - effective_threat)
        
        
        if effective_threat > 0.02:
            evaluated_signals.append({
                "effective_threat": effective_threat,
                "name": name,
                "reason": item.get("details", {}).get("reason", "Suspicious indicator")
            })

    
    final_prob = 1.0 - not_phishing_prob
    score_10 = round(final_prob * 10, 2)

    
    evaluated_signals.sort(key=lambda x: x["effective_threat"], reverse=True)
    
    if evaluated_signals:
        
        top_reasons = [f"[{s['name']}]: {s['reason']}" for s in evaluated_signals[:3]]
        final_reason = " | ".join(top_reasons)
    else:
        final_reason = "Clean domain (No threat indicators found)"

    return {
        "score": score_10,                          
        "final_probability": round(final_prob, 4), 
        "is_threat": score_10 >= 7.0,              
        "reason": final_reason,
        "checkers_evaluated": len(normalized_results)
    }