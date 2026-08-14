from datechecker import check_domain_age
from sslchecker import check_ssl_cert

def evaluate_domain_ssl(age_result, ssl_result):
    if not age_result or not ssl_result:
        return {"score": 0, "reason": "missing domain/ssl data"}

    domain_age = age_result.get("age_days", 0)
    cert_age = ssl_result.get("age_days", 0)

    if domain_age <= 30 and cert_age <= 3:
        return {"score": 8, "reason": "new domain + new cert"}
    elif domain_age >= 180 and cert_age <= 3:
        return {"score": 9, "reason": "old domain + sudden new cert"}
    else:
        return {"score": 1, "reason": "no strong domain/ssl pattern"}


def evaluate_site(vt_result, age_result, ssl_result, content_result):
    base_result = evaluate_domain_ssl(age_result, ssl_result)

    # 🛡️ ПРОВЕРКА КОНТЕНТА РАБОТАЕТ ВСЕГДА
    if content_result:
        has_sensitive_fields = bool(
            content_result.get("password_fields") or content_result.get("card_fields")
        )
        
        if has_sensitive_fields:
            # Если сайт просит пароли/карты, но WHOIS/SSL выдали None (score == 0) ИЛИ сайт подозрителен (score >= 8)
            if base_result["score"] >= 8:
                base_result["score"] = 10
                base_result["reason"] += " + login/payment form detected on suspicious site"
            elif base_result["score"] == 0:
                base_result["score"] = 8
                base_result["reason"] = "login/payment form detected on unverified host (no WHOIS/SSL)"

    return base_result