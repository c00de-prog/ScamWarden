import requests
from bs4 import BeautifulSoup
import re
from urllib.parse import urljoin

def contentchecker(url):
    try:
        response = requests.get(url, timeout=5)
        parse = BeautifulSoup(response.text, "html.parser")
        
        password_fields = parse.find_all("input", {"type": "password"})
        
        card_pattern = re.compile(
            r"card|cc|pan|cvv|cvc|cvn|cnum|creditcard|card[_-]?number|cardnumber|"
            r"security[_-]?code|verification[_-]?code|cardholder|cc[_-]?name|name[_-]?on[_-]?card",
            re.IGNORECASE,
        )

        card_fields = []
        for input_tag in parse.find_all('input'):
            attrs_to_check = [
                input_tag.get("type", ""),
                input_tag.get("name", ""),
                input_tag.get("id", ""),
                input_tag.get("placeholder", ""),
                input_tag.get("aria-label", ""),
                input_tag.get("autocomplete", ""),
                ]

            if any(card_pattern.search(attr) for attr in attrs_to_check) or looks_like_card_number(input_tag):
                card_fields.append(input_tag)
        
        login_link = find_login_link(url, parse)  
        
        return {
            "url": url,
            "status_code": response.status_code,
            "password_fields": password_fields,
            "card_fields": card_fields,
            "login_link": login_link,
        }
    except Exception as e:
        return None

def find_login_link(url, soup):
    links = soup.find_all("a")
    for link in links:
        text = link.get_text().lower()
        href = link.get("href", "")
        if "login" in text or "log in" in text or "sign in" in text or "login" in href.lower():
            return urljoin(url, href)
    return None


def looks_like_card_number(input_tag):
    # Гарантируем, что переменные всегда строки, даже если ключ равен None
    maxlength = str(input_tag.get("maxlength") or "")
    placeholder = str(input_tag.get("placeholder") or "")
    input_type = str(input_tag.get("type") or "")

    # Номера карт (13-19 цифр)
    if maxlength.isdigit() and 13 <= int(maxlength) <= 19:
        digits_and_spaces = re.fullmatch(r"[\d\s]+", placeholder)
        if digits_and_spaces and input_type.lower() == "text":
            return True

    # Паттерн срока действия (MM/YY или ММ/ГГ)
    if re.search(r"mm\s*/\s*yy|мм\s*/\s*гг", placeholder, re.IGNORECASE):
        return True

    return False