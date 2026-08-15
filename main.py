import asyncio
import os
import re
from urllib.parse import urlparse

import pyperclip
import tldextract

from core.pipeline import check_url_algorithm


WHITE_LIST = "whitelist.txt"
MAX_CACHE_SIZE = 5000
CHECK_INTERVAL = 0.5

TRAILING_CHARS = ".,!?;:)]}\"'"

URL_PATTERN = re.compile(
    r"https?://[^\s<>\[\]{}]+",
    re.IGNORECASE
)

DOMAIN_PATTERN = re.compile(
    r"(?<![@\w.-])"
    r"[a-zA-Z0-9]"
    r"(?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
    r"(?:\.[a-zA-Z0-9]"
    r"(?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+"
    r"(?![@\w.-])"
)

IP_PATTERN = re.compile(
    r"(?<![\w.])"
    r"(?:\d{1,3}\.){3}\d{1,3}"
    r"(?::\d{1,5})?"
    r"(?:/[^\s<>\[\]{}]*)?"
    r"(?![\w.])"
)

checked_urls_cache = {}


def ensure_whitelist():
    if not os.path.exists(WHITE_LIST):
        with open(
            WHITE_LIST,
            "w",
            encoding="utf-8"
        ):
            pass


def clean_url(url):
    return url.strip().rstrip(TRAILING_CHARS)


def has_scheme(url):
    return url.lower().startswith(
        ("http://", "https://")
    )


def normalize_url(url):
    url = clean_url(url)

    if has_scheme(url):
        return url

    return f"http://{url}"


def is_valid_ip(value):
    value = clean_url(value)

    host = value.split("/", 1)[0]

    if ":" in host:
        host, port = host.rsplit(":", 1)

        if not port.isdigit():
            return False

        if not 1 <= int(port) <= 65535:
            return False

    parts = host.split(".")

    if len(parts) != 4:
        return False

    for part in parts:
        if not part.isdigit():
            return False

        if len(part) > 1 and part.startswith("0"):
            return False

        number = int(part)

        if not 0 <= number <= 255:
            return False

    return True


def get_hostname(url):
    try:
        normalized = normalize_url(url)
        parsed = urlparse(normalized)

        if not parsed.hostname:
            return None

        return parsed.hostname.lower().rstrip(".")

    except (
        ValueError,
        TypeError
    ):
        return None


def get_domain(hostname):
    if not hostname:
        return None

    hostname = hostname.lower().rstrip(".")

    if is_valid_ip(hostname):
        return hostname

    extracted = tldextract.extract(hostname)

    domain = extracted.top_domain_under_public_suffix

    if domain:
        return domain.lower()

    return hostname


def is_valid_domain(value):
    value = clean_url(value)

    if not value:
        return False

    if is_valid_ip(value):
        return False

    extracted = tldextract.extract(value)

    return bool(
        extracted.domain
        and extracted.suffix
    )


def extract_unique_urls(text):
    candidates = []

    candidates.extend(
        URL_PATTERN.findall(text)
    )

    candidates.extend(
        IP_PATTERN.findall(text)
    )

    candidates.extend(
        DOMAIN_PATTERN.findall(text)
    )

    result = []
    seen_hosts = set()
    seen_exact = set()

    for candidate in candidates:
        candidate = clean_url(candidate)

        if not candidate:
            continue

        hostname = get_hostname(candidate)

        if not hostname:
            continue

        if is_valid_ip(hostname):
            valid_candidate = candidate
        elif is_valid_domain(hostname):
            valid_candidate = candidate
        else:
            continue

        exact_key = valid_candidate.lower()

        if exact_key in seen_exact:
            continue

        if hostname in seen_hosts:
            continue

        seen_exact.add(exact_key)
        seen_hosts.add(hostname)
        result.append(valid_candidate)

    return result


def load_whitelist():
    ensure_whitelist()

    allowed_domains = set()
    allowed_hosts = set()

    try:
        with open(
            WHITE_LIST,
            "r",
            encoding="utf-8"
        ) as file:
            for line in file:
                value = line.strip()

                if not value:
                    continue

                if value.startswith("#"):
                    continue

                value = value.lower()

                hostname = get_hostname(value)

                if not hostname:
                    continue

                allowed_hosts.add(hostname)

                domain = get_domain(hostname)

                if domain:
                    allowed_domains.add(domain)

    except OSError as exc:
        print(
            f"⚠️ Whitelist error: {exc}"
        )

    return allowed_hosts, allowed_domains


def is_allowed(
    hostname,
    allowed_hosts,
    allowed_domains
):
    if not hostname:
        return False

    hostname = hostname.lower().rstrip(".")

    if hostname in allowed_hosts:
        return True

    domain = get_domain(hostname)

    if domain and domain in allowed_domains:
        return True

    return False


def get_protocol(url):
    url_lower = url.lower()

    if url_lower.startswith("https://"):
        return "HTTPS"

    if url_lower.startswith("http://"):
        return "HTTP"

    return "NO SCHEME"


def remove_dangerous_urls(
    text,
    dangerous_urls
):
    if not dangerous_urls:
        return text

    result = text

    for url in sorted(
        dangerous_urls,
        key=len,
        reverse=True
    ):
        start = 0

        while True:
            index = result.find(
                url,
                start
            )

            if index == -1:
                break

            before = (
                index == 0
                or not (
                    result[index - 1].isalnum()
                    or result[index - 1] in "._-"
                )
            )

            end_index = index + len(url)

            after = (
                end_index == len(result)
                or not (
                    result[end_index].isalnum()
                    or result[end_index] in "._-"
                )
            )

            if before and after:
                result = (
                    result[:index]
                    + result[end_index:]
                )
                start = index
            else:
                start = end_index

    result = re.sub(
        r"[ \t]{2,}",
        " ",
        result
    )

    result = re.sub(
        r"[ \t]+([,.!?;:])",
        r"\1",
        result
    )

    return result.strip()


async def check_url(
    url,
    allowed_hosts,
    allowed_domains
):
    url_for_check = normalize_url(url)
    hostname = get_hostname(url_for_check)

    if not hostname:
        return None, None, None

    if is_allowed(
        hostname,
        allowed_hosts,
        allowed_domains
    ):
        print(
            f"✅ This link is safe: {url}"
        )
        return None, hostname, None

    domain = get_domain(hostname)

    if not domain:
        return None, hostname, None

    cache_key = hostname

    if cache_key in checked_urls_cache:
        return (
            checked_urls_cache[cache_key],
            hostname,
            domain
        )

    protocol = get_protocol(url)

    print(
        f"⚠️ Unknown link found: {url}"
    )
    print(
        f"Protocol: {protocol}"
    )
    print(
        f"Checking: {url_for_check}"
    )

    try:
        result = await check_url_algorithm(
            url_for_check,
            domain
        )

        if not isinstance(result, dict):
            result = {
                "score": 0,
                "reason": "Invalid checker response"
            }

    except Exception as exc:
        print(
            f"❌ Check failed for {url}: {exc}"
        )

        result = {
            "score": 0,
            "reason": str(exc)
        }

    if len(checked_urls_cache) >= MAX_CACHE_SIZE:
        checked_urls_cache.clear()

    checked_urls_cache[cache_key] = result

    print(
        f"Score: {result.get('score', 0)} — "
        f"{result.get('reason', '')}"
    )

    return result, hostname, domain


async def main():
    ensure_whitelist()

    last_checked_text = (
        pyperclip.paste().strip()
    )

    allowed_hosts, allowed_domains = (
        load_whitelist()
    )

    try:
        whitelist_mtime = os.path.getmtime(
            WHITE_LIST
        )
    except OSError:
        whitelist_mtime = None

    while True:
        try:
            try:
                current_mtime = (
                    os.path.getmtime(
                        WHITE_LIST
                    )
                )

                if current_mtime != whitelist_mtime:
                    (
                        allowed_hosts,
                        allowed_domains
                    ) = load_whitelist()

                    whitelist_mtime = (
                        current_mtime
                    )

            except OSError:
                pass

            text = pyperclip.paste().strip()

            if (
                text
                and text != last_checked_text
            ):
                last_checked_text = text

                urls = extract_unique_urls(
                    text
                )

                dangerous_urls = []

                for url in urls:
                    result, _, _ = await check_url(
                        url,
                        allowed_hosts,
                        allowed_domains
                    )

                    if result is None:
                        continue

                    score = result.get(
                        "score",
                        0
                    )

                    if score >= 7:
                        dangerous_urls.append(url)

                    elif score == 0:
                        print(
                            f"⚠️ Не удалось проверить "
                            f"ссылку: {url}"
                        )

                if dangerous_urls:
                    cleaned_text = (
                        remove_dangerous_urls(
                            text,
                            dangerous_urls
                        )
                    )

                    if cleaned_text != text:
                        pyperclip.copy(
                            cleaned_text
                        )

                        last_checked_text = (
                            cleaned_text
                        )

                        print(
                            f"✅ Removed "
                            f"{len(dangerous_urls)} "
                            f"dangerous link(s)"
                        )

            await asyncio.sleep(
                CHECK_INTERVAL
            )

        except KeyboardInterrupt:
            break

        except Exception as exc:
            print(
                f"❌ Something went wrong: "
                f"[{exc}]"
            )

            await asyncio.sleep(1)


if __name__ == "__main__":
    asyncio.run(main())