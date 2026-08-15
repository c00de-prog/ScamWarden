# pipeline.py

import asyncio
from checkers.gsbchecker import gsb_check
from checkers.urlhauschecker import urlhaus_checker
from checkers.virustotal import check_url
from checkers.sslchecker import check_ssl_cert
from checkers.datechecker import check_domain_age
from checkers.contentchecker import contentchecker
from email_scan.emailchecker import email_checker  # LLM проверка (Groq)

from core.normalizer import normalize_checker_result
from core.scorer import calculate_noisy_or


async def check_url_algorithm(url: str, hostname: str, email_context: str = None) -> dict:
    """
    Главный асинхронный пайплайн проверки URL.
    """
    normalized_results = []

    # ==========================================
    # ЭТАП 1: Быстрые сигнатуры (GSB & URLhaus)
    # ==========================================
    gsb_raw, urlhaus_raw = await asyncio.gather(
        gsb_check(hostname),
        urlhaus_checker(hostname),
        return_exceptions=True
    )

    norm_gsb = normalize_checker_result("gsb_checker", gsb_raw if not isinstance(gsb_raw, Exception) else {"error": str(gsb_raw)})
    norm_urlhaus = normalize_checker_result("urlhaus_checker", urlhaus_raw if not isinstance(urlhaus_raw, Exception) else {"error": str(urlhaus_raw)})

    normalized_results.extend([norm_gsb, norm_urlhaus])

    # Fast Path: Если домен 100% в базах вредоносных сайтов — сразу отдаем блок
    if any(res["probability"] == 1.0 for res in normalized_results):
        return calculate_noisy_or(normalized_results)

    # ==========================================
    # ЭТАП 2: Параллельные фоновые проверки
    # ==========================================
    vt_task = asyncio.to_thread(check_url, url)
    age_task = asyncio.to_thread(check_domain_age, hostname)
    ssl_task = asyncio.to_thread(check_ssl_cert, hostname)
    content_task = asyncio.to_thread(contentchecker, url)
    llm_task = asyncio.to_thread(email_checker, email_context) if email_context else None

    tasks = [vt_task, age_task, ssl_task, content_task]
    if llm_task:
        tasks.append(llm_task)

    raw_outputs = await asyncio.gather(*tasks, return_exceptions=True)

    # Вытаскиваем ответы с изоляцией падений
    def safe_get(res):
        return res if not isinstance(res, Exception) else {"error": str(res)}

    vt_raw = safe_get(raw_outputs[0])
    age_raw = safe_get(raw_outputs[1])
    ssl_raw = safe_get(raw_outputs[2])
    content_raw = safe_get(raw_outputs[3])
    llm_raw = safe_get(raw_outputs[4]) if llm_task else None

    # ==========================================
    # ЭТАП 3: Нормализация всех ответов
    # ==========================================
    normalized_results.append(normalize_checker_result("virustotal", vt_raw))
    normalized_results.append(normalize_checker_result("domain_age", age_raw))
    normalized_results.append(normalize_checker_result("ssl_cert", ssl_raw))
    normalized_results.append(normalize_checker_result("content_checker", content_raw))

    if llm_raw:
        normalized_results.append(normalize_checker_result("llm_text_analysis", llm_raw))

    # ==========================================
    # ЭТАП 4: Расчет риска через Noisy-OR
    # ==========================================
    return calculate_noisy_or(normalized_results)