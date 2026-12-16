import sys
from email import policy
from email.parser import BytesParser

path = sys.argv[1]

with open(path, "rb") as f:
    msg = BytesParser(policy=policy.default).parse(f)

print("From:", msg["From"])
print("To:", msg["To"])
print("Subject:", msg["Subject"])
print("Reply-To", msg["Reply-To"])
print("Return-Path", msg["Return-Path"])
