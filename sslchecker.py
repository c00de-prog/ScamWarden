import ssl
import base64 as b64
from cryptography import x509
from cryptography.x509.oid import AttributeOID, NameOID
from datetime import datetime, timezone

def check_ssl_cert(hostname):
    try:
        cefr = ssl.get_server_certificate((hostname, 443))
        cefr2 = ssl.PEM_cert_to_DER_cert(cefr)

        pemem = x509.load_der_x509_certificate(cefr2)
        issuer_cn = pemem.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value

        validity_period = pemem.not_valid_after_utc - pemem.not_valid_before_utc
        now = datetime.now(timezone.utc)
        age = now - pemem.not_valid_before_utc

        

        return {
            "issuer_cn": issuer_cn,
            "validity_days": validity_period.days,
            "age_days": age
        }
    except Exception as e:
        return None

print(check_ssl_cert('www.python.org'))