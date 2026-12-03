import ssl

import aiohttp
import httpx
import requests


def fetch(url):
    # ruleid: py-tls-verification-disabled
    requests.get(url, verify=False)
    # ruleid: py-tls-verification-disabled
    httpx.Client(verify=False)
    # ok: py-tls-verification-disabled
    requests.get(url, timeout=5)
    # ok: py-tls-verification-disabled
    requests.get(url, verify="/etc/ssl/private-ca.pem")


def session(url):
    s = requests.Session()
    # ruleid: py-tls-verification-disabled
    s.verify = False
    # ruleid: py-tls-verification-disabled
    s.post(url, verify=False)


def contexts():
    # ruleid: py-tls-verification-disabled
    a = ssl._create_unverified_context()
    b = ssl.create_default_context()
    # ruleid: py-tls-verification-disabled
    b.verify_mode = ssl.CERT_NONE
    # ruleid: py-tls-verification-disabled
    aiohttp.TCPConnector(ssl=False)
    # ok: py-tls-verification-disabled
    c = ssl.create_default_context(cafile="ca.pem")


def token(jwt, raw):
    # ok: py-tls-verification-disabled
    return jwt.decode(raw, verify=False)
