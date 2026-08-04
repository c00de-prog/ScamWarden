import whois
from datetime import datetime, timezone

def check_domain_age(hostname):
    try:
        result = whois.whois(hostname)
        creation_date = result.creation_date
        date = datetime.now(timezone.utc)

        if isinstance(creation_date, list) and len(creation_date) > 0:
            creation_date = min(creation_date)
        else:
            return None

        age = date - creation_date

        return {
            "creation_date": creation_date,
            "age_days": age.days,
        }

    except Exception as e:
        print(f'WHOIS failed: {e}')
        return None
