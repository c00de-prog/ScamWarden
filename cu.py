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
        # Шаг 1: Проверяем по ID, есть ли ссылка в базе VirusTotal
        url_id = base64.urlsafe_b64encode(target_url.encode()).decode().strip("=")
        url = f"https://www.virustotal.com/api/v3/urls/{url_id}"

        response = requests.get(url, headers=headers)

        # Если ссылка найдена в базе
        if response.status_code == 200:
            data = response.json()["data"]["attributes"]
            stats = data["last_analysis_stats"]
            
            if stats['malicious'] == 0 and stats['suspicious'] == 0:
                print("site is safe")
                return True   
            else:
                print("site is dangerous")
                return False  

        # Шаг 2: Если ссылки НЕТ в базе (Код 404) — отправляем на живой POST-анализ
        # Шаг 2: Если ссылки НЕТ в базе (Код 404) — отправляем на живой POST-анализ
        elif response.status_code == 404:
            print("ℹ️ Ссылки нет в базе. Отправляем на принудительный анализ...")
            
            scan_url = "https://www.virustotal.com/api/v3/urls"
            payload = {"url": target_url}
            
            scan_response = requests.post(scan_url, data=payload, headers=headers)
            
            if scan_response.status_code == 200:
                analysis_id = scan_response.json()["data"]["id"]
                analysis_url = f"https://www.virustotal.com/api/v3/analyses/{analysis_id}"
                
                # Заводим счетчик для анимации точек
                dot_count = 1
                
                while True: 
                    result_response = requests.get(analysis_url, headers=headers)
                    if result_response.status_code == 200:
                        analysis_data = result_response.json()["data"]["attributes"]
                        
                        # Если анализ полностью завершён
                        if analysis_data["status"] == "completed":
                            stats = analysis_data["stats"]
                            # Очищаем строку перед выводом финального результата
                            print("\r" + " " * 50 + "\r", end="", flush=True)
                            print(f"📊 Живой анализ завершен: {stats}")
                            return stats['malicious'] == 0 and stats['suspicious'] == 0
                    
                    dots = "." * dot_count
                    print(f"\r⏳ Ожидание вердикта песочницы{dots:<3}", end="", flush=True)
                    
                    dot_count = dot_count + 1 if dot_count < 3 else 1
                    
                    time.sleep(1.5)
            
            return True
            
        else:
            print(f"Error API: {response.status_code}")
            return True

    except Exception as er:
        print(f"\nОшибка внутри cu.py: [{er}]")
        return True