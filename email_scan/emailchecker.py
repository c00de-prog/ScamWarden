import os
from dotenv import find_dotenv, load_dotenv
from groq import Groq
import json

load_dotenv(find_dotenv())

client = Groq(api_key=os.getenv("GROQ_API"))

def email_checker(email_text):
    try:
        completion = client.chat.completions.create(
            model="openai/gpt-oss-20b",

            response_format={"type": "json_object"},
            
            messages = [
                {
                    "role":"system",
                    "content": "You are a phishing detection engine. Analyze the given email text for signs of "
                            "phishing or scam: urgency language, requests for passwords/credentials, suspicious "
                            "or shortened links, generic greetings, threats of account suspension, too-good-to-be-true offers.\n\n"
                            "Respond with ONLY a valid JSON object, no extra text, in exactly this format:\n"
                            '{"is_phishing": true or false, "risk_score": 0-100, "reasons": ["short reason 1", "short reason 2"]}'
                },
                {
                    "role":"user",
                    "content": email_text

                }
            ]
        )     
        result = json.loads(completion.choices[0].message.content)
        return result
    except Exception as e:
        return None