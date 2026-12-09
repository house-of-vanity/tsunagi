"""Client-side public HTTP reads and provider capability negotiation."""
import asyncio
import ipaddress
import json
import os
import socket
from urllib.parse import urlsplit, urlunsplit


def classify(status, body):
    if status in (400, 422) and any(word in str(body.get("error", "")).lower()
                                     for word in ("tool", "function", "template")):
        return "legacy"
    if status != 200 or not body.get("choices"):
        return None
    for call in body["choices"][0].get("message", {}).get("tool_calls", []) or []:
        function = call.get("function", {})
        try:
            if function.get("name") == "tsunagi_probe" and json.loads(function.get("arguments", "")) == {"value": "ok"}:
                return "native"
        except (ValueError, TypeError):
            pass
    return "legacy"


async def public_target(url):
    if len(url) > 2048 or any(ord(c) < 33 for c in url) or "\\" in url:
        raise ValueError("Invalid public HTTP URL")
    parsed = urlsplit(url)
    if parsed.scheme not in ("https", "http") or parsed.username is not None or not parsed.hostname:
        raise ValueError("Enter a public HTTP(S) URL without credentials")
    host = parsed.hostname.encode("idna").decode("ascii")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    if port not in (80, 443) or "%" in host:
        raise ValueError("Use a public HTTP(S) port")
    try:
        addresses = [ipaddress.ip_address(host)]
    except ValueError:
        entries = await asyncio.wait_for(asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM), 5)
        addresses = [ipaddress.ip_address(row[4][0]) for row in entries]
    if not addresses or any(not ip.is_global or ip.is_multicast or getattr(ip, "ipv4_mapped", None)
                            for ip in addresses):
        raise ValueError("The web tool can read only public destinations")
    address = addresses[0]
    return host, port, f"[{address}]" if address.version == 6 else str(address)


async def read_public_url(url):
    host, port, address = await public_target(url)
    parsed = urlsplit(url)
    authority = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    url = urlunsplit((parsed.scheme, authority, parsed.path or "/", parsed.query, ""))
    # Pin DNS at admission. Redirects require a fresh destination check.
    command = ["curl.exe" if os.name == "nt" else "curl", "--disable", "--silent", "--fail",
               "--globoff", "--noproxy", "*", "--proto", "=http,https", "--max-time", "12",
               "--max-filesize", "65536"]
    if ":" not in host:
        command.extend(["--resolve", f"{host}:{port}:{address}"])
    process = await asyncio.create_subprocess_exec(*command, "--", url, stdout=asyncio.subprocess.PIPE,
                                                   stderr=asyncio.subprocess.DEVNULL)
    try:
        data = bytearray()
        async with asyncio.timeout(15):
            while chunk := await process.stdout.read(8192):
                if len(data) + len(chunk) > 65536:
                    raise ValueError("Web response exceeds 64 KiB")
                data.extend(chunk)
            if await process.wait():
                raise ValueError("Public HTTP request failed")
        return data.decode("utf-8", errors="replace")
    finally:
        if process.returncode is None:
            process.kill()
            await process.wait()
