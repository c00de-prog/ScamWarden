import requests
import os
from dotenv import load_dotenv, find_dotenv
import httpx
import asyncio

load_dotenv(find_dotenv())
GSB_API_KEY = os.getenv('GSB_API')

async def gsb_check(hostname):
    endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={GSB_API_KEY}"
    post = {
    "client" : {
        "clientId" : "ScamWarden",
        "clientVersion": "3.0.0"
    },
    "threatInfo" : {
      "threatTypes":      ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
      "platformTypes":    ["ANY_PLATFORM"],
      "threatEntryTypes": ["URL"],
      "threatEntries" : [
        {"url": hostname}
      ]
    }
}
    try:
        async with httpx.AsyncClient() as client:
            response = await client.post(endpoint, json=post)
            data = response.json()
            if response.status_code == 200:
                if "matches" in data and len(data["matches"]) > 0:
                    threat_type = data["matches"][0].get("threatType", "UNKNOWN")
                    return {"is_malicious": True, "threat_type": threat_type}
                
                return {"is_malicious": None, "threat_type": None}
            else:
                return {"is_malicious": None, "threat_type": None}
    except httpx.RequestError:
        return {"is_malicious": None, "threat_type": None}

