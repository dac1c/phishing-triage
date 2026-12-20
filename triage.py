import sys
import re
import html
from urllib.parse import urlparse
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

body = msg.get_body(preferencelist=("html", "plain"))
body_text = ""
if body:
	body_text = body.get_content()

urls = re.findall(r"""<a\s[^>]*href=["'](https?://[^"']+)""", body_text, flags=re.IGNORECASE)
if not urls:
	urls = re.findall(r'https?://[^\s<>"]+', body_text)
clean_urls = [] 
for u in urls:
	u = html.unescape(u).rstrip("'.,;)")
	if u not in clean_urls:
		clean_urls.append(u)
urls = clean_urls

link_domains = []
for u in urls: 
	host = urlparse(u).hostname
	if host and base_domain(host) not in link_domains:
		link_domains.append(base_domain(host))

print("URLs found:", len(urls))
for u in urls[:10]:
	print(" -", u)

findings = []

if reply_domain and not same_org(reply_domain, from_domain):
	findings.append((1, "Reply-To domain differs from From domain"))
if return_domain and not same_org(return_domain, from_domain):
	findings.append((1, "Return-Path domain differs from From domain"))

auth_text = ""
for header in msg.get_all("Authentication-Results", []): 
	auth_text = auth_text + " " + str(header).lower()

for check in ["spf=fail", "spf=softfail", "dkim=fail", "dmarc=fail"]:
	if check in auth_text:
		findings.append((2, "Authentication failed: " + check))

free_mail = ["gmail.com", "outlook.com", "hotmail.com", "yahoo.com", "mailinator.com", "proton.me", "protonmail.com"]
if reply_domain in free_mail and from_domain not in free_mail:
	findings.append((3, "Reply-To uses a free mail service: " + reply_domain))

has_non_ascii = any(ord(ch) > 127 for ch in from_name)
if has_non_ascii:
	findings.append((3, "Display name contains non-ASCII characters (possible homoglyph)"))

for label, domain in [("From", from_domain), ("Reply-To", reply_domain), ("Return-Path", return_domain)]:
	if domain and "." not in domain:
		findings.append((3, label + " domain has no top-level domain: " + domain))

common_domains = ["instagram.com", "facebook.com", "twitter.com", "x.com", "linkedin.com", "youtube.com"]

foreign = []
for d in link_domains:
	if d != base_domain(from_domain) and d not in common_domains:
		foreign.append(d)
if foreign:
	findings.append((1, "Links point to other domains than sender: " + ", ".join(foreign)))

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
		findings.append((3, "Display name mentions " + brand +  " but domain is " + from_domain))	

score = 0
for points, text in findings:
	score = score + points

if score >= 3: 
	verdict = "HIGH RISK"
elif score >= 1:
	verdict = "LOW RISK / REVIEW"
else:
	verdict = "NO INDICATORS"

print ()
print("Score:", score, "->", verdict)
for points, text in findings:
	print(" -", points, "pts:", text)
