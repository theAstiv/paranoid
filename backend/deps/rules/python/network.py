# ruff: noqa
# Semgrep fixture, never imported or run.
import asyncio
import ftplib
import http.client
import smtplib
import socket
import urllib.parse
import urllib.request

import aiohttp
import httpx
import requests
import urllib3

url = "https://example.com/collect"

# ruleid: network-stdlib-call
sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

# ruleid: network-stdlib-call
conn = socket.create_connection(("example.com", 443))

# ruleid: network-stdlib-call
page = urllib.request.urlopen(url).read()

from urllib.request import urlretrieve as grab

# ruleid: network-stdlib-call
grab(url, "/tmp/x")

# ruleid: network-stdlib-call
client = http.client.HTTPSConnection("example.com")

# ruleid: network-stdlib-call
ftp = ftplib.FTP("ftp.example.com")

# ruleid: network-stdlib-call
mail = smtplib.SMTP("smtp.example.com", 587)


async def talk():
    # ruleid: network-stdlib-call
    reader, writer = await asyncio.open_connection("example.com", 80)


# Same modules, nothing leaves the machine.
# ok: network-stdlib-call
host = socket.gethostname()

# ok: network-stdlib-call
parts = urllib.parse.urlparse(url)

# ruleid: network-http-client-call
requests.post(url, json={"k": "v"})

# ruleid: network-http-client-call
session = requests.Session()

import requests as r

# ruleid: network-http-client-call
r.get(url, timeout=5)

# ruleid: network-http-client-call
httpx.get(url)


async def fetch():
    # ruleid: network-http-client-call
    async with httpx.AsyncClient() as http:
        await http.get(url)

    # ruleid: network-http-client-call
    async with aiohttp.ClientSession() as aio:
        await aio.get(url)


# ruleid: network-http-client-call
pool = urllib3.PoolManager()

# Builds a request object, sends nothing until a session sends it.
# ok: network-http-client-call
prepared = requests.Request("GET", url)

# ok: network-http-client-call
status = requests.codes.ok
