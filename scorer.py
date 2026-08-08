from contentchecker import contentchecker
from datechecker import check_domain_age
from sslchecker import check_ssl_cert
from cu import check_url

def evaluate_domain_ssl(age_result, ssl_result):
    if age_result is None or ssl_result is None:
        return {"score": 0, "reason": "missing domain/ssl data"}

    domain_age = age_result["age_days"]
    cert_age = ssl_result["age_days"]

    if domain_age <= 30 and cert_age <= 3:
        return {"score": 8, "reason": "new domain + ew cert"}
    elif domain_age >= 180 and cert_age <= 3:
        return {"score": 9, "reason": "old domain + sudden new cert"}
    else:
        return {"score": 1, "reason": "no strong domain/ssl pattern"}
    

def evaluate_site(url, hostname):
    vt_result = check_url(url)
    
    if vt_result is False:
        return {"score": 10, "reason": "VirusTotal confirmed malicious"}
    
    age_result = check_domain_age(hostname)
    ssl_result = check_ssl_cert(hostname)
    base_result = evaluate_domain_ssl(age_result, ssl_result)
    
    if base_result["score"] >= 8:
        content_result = contentchecker(url)
        if content_result and (content_result["password_fields"] or content_result["card_fields"]):
            base_result["score"] = 10
            base_result["reason"] += " + login/payment form detected on suspicious site"
    
    return base_result