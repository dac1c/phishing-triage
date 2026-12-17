import sys
from email.utils import parseaddr
from email import policy
from email.parser import BytesParser

path = sys.argv[1]

with open(path, "rb") as f:
    msg = BytesParser(policy=policy.default).parse(f)

def get_domain(value):
	if not value:
		return None
	name, addr = parseaddr(str(value))
	return addr.split("@")[-1].lower()

def get_return_domain(value):
	if not value:
		return None
	text = str(value).strip().strip("<>")
	if "@" not in text:
		return None
	return text.rsplit("@", 1)[-1].lower()

def base_domain(domain):
	parts = domain.split(".")
	return ".".join(parts[-2:])

def same_org(domain, base):
	return base_domain(domain) == base_domain(base) 

from_name, from_addr = parseaddr(str(msg["From"]))
from_domain = from_addr.split("@")[-1].lower()
reply_domain = get_domain(msg["Reply-To"])
return_domain = get_return_domain(msg["Return-Path"])

print("From:", msg["From"])
print("To:", msg["To"])
print("Subject:", msg["Subject"])
print("Reply-To:", msg["Reply-To"])
print("Return-Path:", msg["Return-Path"])
print("From-Name:", from_name)
print("From domain:", from_domain) 

findings = []

if reply_domain and not same_org(reply_domain, from_domain):
	findings.append("Reply-To domain differs from From domain")
if return_domain and not same_org(return_domain, from_domain):
	findings.append("Return-Path domain differs from From domain")

has_non_ascii = any(ord(ch) > 127 for ch in from_name)
if has_non_ascii:
	findings.append("Display name contains non-ASCII characters (possible homoglyph)")

for label, domain in [("From", from_domain), ("Reply-To", reply_domain), ("Return-Path", return_domain)]:
	if domain and "." not in domain:
		findings.append(label + " domain has no top-level domain: " + domain)

lookalikes = {
	 "\u0430": "a",
	 "\u0435": "e",
	 "\u043e": "o",
	 "\u0440": "p",
	 "\u0441": "c",
	 "\u0445": "x",
	 "\u0443": "y",
	 "\u0456": "i",
}

clean_name = ""
for ch in from_name.lower():
	clean_name = clean_name + lookalikes.get(ch, ch)

brands = ["metamask", "paypal", "microsoft", "amazon", "apple"]
for brand in brands:
	if brand in clean_name and brand not in from_domain:
		findings.append("Display name mentions " + brand +  " but domain is " + from_domain)	

print()
print("Findings:", len(findings))
for item in findings:
	print(" -", item)
