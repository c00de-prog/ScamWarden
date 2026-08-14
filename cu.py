import os
import base64
import requests
import time
from dotenv import load_dotenv, find_dotenv

load_dotenv(find_dotenv())
API_KEY = os.getenv('API')

def check_url(target_url):
    headers = {
        "accept": "application/json", 
        "x-apikey": API_KEY
    }
    
    try:    
        url_id = base64.urlsafe_b64encode(target_url.encode()).decode().strip("=")
        url = f"https://www.virustotal.com/api/v3/urls/{url_id}"

        response = requests.get(url, headers=headers)

        if response.status_code == 200:
            data = response.json()["data"]["attributes"]
            stats = data["last_analysis_stats"]
            malicious_count = stats.get('malicious', 0)
            
            
            if malicious_count >= 3:
                return {
                    "is_malicious": True, 
                    "malicious_count": malicious_count,
                    "status": f"{malicious_count} engines flagged as malicious"
                }
            else:
                return {
                    "is_malicious": False, 
                    "malicious_count": malicious_count,
                    "status": "clean_or_low_risk"
                }

        elif response.status_code == 404:
            print("ℹ️ Ссылки нет в базе VT. Отправляем на принудительный анализ...")
            scan_url = "https://www.virustotal.com/api/v3/urls"
            payload = {"url": target_url}
            scan_response = requests.post(scan_url, data=payload, headers=headers)
            
            if scan_response.status_code == 200:
                analysis_id = scan_response.json()["data"]["id"]
                analysis_url = f"https://www.virustotal.com/api/v3/analyses/{analysis_id}"
                
                for attempt in range(20):
                    result_response = requests.get(analysis_url, headers=headers)
                    if result_response.status_code == 200:
                        analysis_data = result_response.json()["data"]["attributes"]
                        if analysis_data["status"] == "completed":
                            stats = analysis_data["stats"]
                            malicious_count = stats.get('malicious', 0)
                            
                            is_bad = malicious_count >= 3
                            return {
                                "is_malicious": is_bad,
                                "malicious_count": malicious_count,
                                "status": "sandboxed"
                            }
                    time.sleep(1.5)
            
            return {"is_malicious": None, "status": "vt_timeout"}
            
        else:
            return {"is_malicious": None, "status": f"error_{response.status_code}"}

    except Exception as er:
        print(f"\nОшибка внутри cu.py: [{er}]")
        return {"is_malicious": None, "status": "exception"}