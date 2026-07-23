import tldextract
import pyperclip
import time
import os
import re
from cu import check_url
#variable for memory
last_checked_text = ""

white_list = "whitelist.txt"
if not os.path.exists(white_list):
    with open(white_list, "w") as f:
        f.write('')

url_pattern = re.compile(r'https?://[^\s]+')
bare_domain_pattern = re.compile(r'\b[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.[a-zA-Z]{2,}\b')

def is_valid_domain(condidate):
    extracted = tldextract.extract(condidate)
    return bool(extracted.suffix) and bool(extracted.domain)

while True:
    try:    
        # reading clipboard
        text = pyperclip.paste().strip()

        #checking if clipboard info changed
        if text != last_checked_text:
            
            # writing in a memory
            last_checked_text = text 

            # finds all links in a text
            found_urls = url_pattern.findall(text)
            bare_candidates = bare_domain_pattern.findall(text)
            found_urls +=  [c for c in bare_candidates if is_valid_domain(c) and not any(c in full_url for full_url in found_urls)]
                
            # checks it in whitelist
            if found_urls:
                # reads whitelist
                with open(white_list, 'r') as f:
                    allowed_domains = [line.strip().lower() for line in f.readlines() if line.strip()]

                modified_text = text
                was_cleared = False
                 
                for url in found_urls:
                    extracted = tldextract.extract(url.lower())
                    current_domain = extracted.top_domain_under_public_suffix

                    if current_domain in allowed_domains:
                        print(f'this link is safe {url}')
                        continue
                    
                    print(f"⚠️ Unknown link found: {url}\nChecking...")
                    
                    url_for_check = url if url.lower().startswith(('https://', 'http://')) else 'http://' + url
                    is_safe = check_url(url_for_check)


                    if is_safe is False:
                        modified_text = modified_text.replace(url, "")
                        modified_text = re.sub(r' {2,}', ' ', modified_text)
                        was_cleared = True
                    elif is_safe is None:
                        print(f"⚠️ Не удалось проверить ссылку {url} Будьте осторожны!")

                if was_cleared:
                    pyperclip.copy(modified_text.strip())
                    last_checked_text = modified_text
                    print("✅ Dangerous link was cleaned")


    # working only if smth went wrong
    except Exception as e:
        print(f'something went wrong:[{e}')
        # just in case reset varible memory in case of error
        # so that you can try checking the same link again
        last_checked_text = ""

    # sleep
    time.sleep(0.5)