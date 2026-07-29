import ssl
import base64 as b64
from cryptography import x509
from cryptography.x509.oid import AttributeOID, NameOID
from datetime import datetime, timezone

hostname = 'www.python.org'
cefr = ssl.get_server_certificate((hostname, 443))
cefr2 = ssl.PEM_cert_to_DER_cert(cefr)


# cefr3 = x509.load_pem_x509_certificates(cefr)
pemem = x509.load_der_x509_certificate(cefr2)
issuer_cn = pemem.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value

print(issuer_cn)
print(pemem.issuer)
print(pemem.not_valid_before_utc)
print(pemem.not_valid_after_utc)
print(pemem.subject)

now = datetime.now(timezone.utc)
age = now - pemem.not_valid_before_utc 

if age.days < 90:
    print(",")