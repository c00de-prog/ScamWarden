import asyncio
import os
import re
import time
import pyperclip
import tldextract
from core.pipeline import check_url_algorithm

white_list = "whitelist.txt"
if not os.path.exists(white_list):
    with open(white_list, "w") as f:
        f.write("")

url_pattern = re.compile(r"https?://[^\s]+")
bare_domain_pattern = re.compile(
    r"\b[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.[a-zA-Z]{2,}\b"
)

def is_valid_domain(candidate):
    extracted = tldextract.extract(candidate)
    return bool(extracted.suffix) and bool(extracted.domain)

# Кэш для хранения результатов проверок: { "url": result_dict }
checked_urls_cache = {}

last_checked_text = pyperclip.paste().strip()


while True:
    try:
        text = pyperclip.paste().strip()

        if text and text != last_checked_text:
            last_checked_text = text

            found_urls = url_pattern.findall(text)
            bare_candidates = bare_domain_pattern.findall(text)
            found_urls += [
                c
                for c in bare_candidates
                if is_valid_domain(c)
                and not any(c in full_url for full_url in found_urls)
            ]

            # Оставляем только уникальные ссылки из текущего скопированного текста
            unique_urls = list(dict.fromkeys(found_urls))

            if unique_urls:
                with open(white_list, "r") as f:
                    allowed_domains = [
                        line.strip().lower()
                        for line in f.readlines()
                        if line.strip()
                    ]

                modified_text = text
                was_cleared = False

                for url in unique_urls:
                    extracted = tldextract.extract(url.lower())
                    current_domain = extracted.top_domain_under_public_suffix

                    if current_domain in allowed_domains:
                        print(f"this link is safe {url}")
                        continue

                    # 🧠 ПРОВЕРКА КЭША: Если ссылка уже проверялась ранее
                    if url in checked_urls_cache:
                        result = checked_urls_cache[url]
                    else:
                        print(f"⚠️ Unknown link found: {url}\nChecking...")
                        url_for_check = (
                            url
                            if url.lower().startswith(("https://", "http://"))
                            else "http://" + url
                        )
                        result = asyncio.run(
                            check_url_algorithm(url_for_check, current_domain)
                        )
                        # Сохраняем результат в кэш
                        checked_urls_cache[url] = result
                        print(f"Score: {result['score']} — {result['reason']}")

                    if result["score"] >= 7:
                        modified_text = modified_text.replace(url, "")
                        modified_text = re.sub(r" {2,}", " ", modified_text)
                        was_cleared = True
                    elif result["score"] == 0:
                        print(f"⚠️ Не удалось проверить ссылку {url}.")

                if was_cleared:
                    cleaned_text = modified_text.strip()
                    pyperclip.copy(cleaned_text)
                    last_checked_text = cleaned_text
                    print("✅ Dangerous link was cleaned")

    except Exception as e:
        print(f"something went wrong: [{e}]")
        last_checked_text = ""

    time.sleep(0.5)