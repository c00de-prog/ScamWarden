import os
import httpx
from dotenv import load_dotenv, find_dotenv

load_dotenv(find_dotenv())
URLHAUS_API_KEY = os.getenv('URl_HAUS')

async def urlhaus_checker(hostname):
    endpoint = "https://urlhaus-api.abuse.ch/v1/url/"
    data = {"url": hostname}
    headers = {"Auth-Key": URLHAUS_API_KEY} if URLHAUS_API_KEY else {}

    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            response = await client.post(endpoint, data=data, headers=headers)
            
            # Проверяем HTTP-статус вручную вместо raise_for_status()
            if response.status_code != 200:
                return {"is_malicious": None, "threat_type": None}
            
            payload = response.json()
            query_status = payload.get("query_status")

            if query_status == "ok":
                threat = payload.get("threat", "UNKNOWN")
                return {"is_malicious": True, "threat_type": threat}
            else:
                return {"is_malicious": None, "threat_type": None}

    except httpx.HTTPError:
        # Ловит сетевые ошибки, тайм-ауты и проблемы соединения httpx
        return {"is_malicious": None, "threat_type": None}
