import asyncio
from gsbchecker import gsb_check
from urlhauschecker import urlhaus_checker
from cu import check_url
from sslchecker import check_ssl_cert
from datechecker import check_domain_age
from contentchecker import contentchecker
from scorer import evaluate_site

async def check_url_algorithm(url, hostname):

    gsb_result, urlhaus_result = await asyncio.gather(
        gsb_check(url),
        urlhaus_checker(url)
    )
  
    if gsb_result.get("is_malicious") is True:
        return {"score": 10, "reason": f"GSB threat detected: {gsb_result.get('threat_type')}"}
        
    if urlhaus_result.get("is_malicious") is True:
        return {"score": 10, "reason": f"URLhaus threat detected: {urlhaus_result.get('threat_type')}"}


    vt_result = await asyncio.to_thread(check_url, url)
    
    if vt_result and vt_result.get("is_malicious") is True:
        return {
            "score": 10, 
            "reason": f"VirusTotal confirmed malicious ({vt_result.get('malicious_count')} detections)"
        }


    age_result, ssl_result, content_result = await asyncio.gather(
        asyncio.to_thread(check_domain_age, hostname),
        asyncio.to_thread(check_ssl_cert, hostname),
        asyncio.to_thread(contentchecker, url)
    )


    final_score = evaluate_site(vt_result, age_result, ssl_result, content_result)
    return final_score