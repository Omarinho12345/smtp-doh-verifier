import json, socket, ssl, sys, urllib.parse, urllib.request

def doh(name, rtype="A", server="https://cloudflare-dns.com/dns-query"):
    url = "%s?name=%s&type=%s" % (server, urllib.parse.quote(name), rtype)
    req = urllib.request.Request(url, headers={"accept": "application/dns-json"})
    with urllib.request.urlopen(req, timeout=12) as r:
        j = json.load(r)
    out = []
    for a in j.get("Answer") or []:
        if a.get("type") == 1 and rtype == "A":
            out.append(a["data"])
        if a.get("type") == 28 and rtype == "AAAA":
            out.append(a["data"])
    return out, j.get("Status")

def get_via_ip(host, path, ip=None, timeout=15):
    """HTTPS GET that ignores the local resolver: resolve via DoH, connect to the IP, SNI = host."""
    if ip is None:
        ips, st = doh(host)
        if not ips:
            return None, "no A record (doh status=%s)" % st
        ip = ips[0]
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    raw = socket.create_connection((ip, 443), timeout=timeout)
    s = ctx.wrap_socket(raw, server_hostname=host)
    req = "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0\r\nAccept: application/json\r\nConnection: close\r\n\r\n" % (path, host)
    s.sendall(req.encode())
    buf = b""
    while True:
        try:
            chunk = s.recv(4096)
        except Exception:
            break
        if not chunk:
            break
        buf += chunk
    s.close()
    head, _, body = buf.partition(b"\r\n\r\n")
    return body.decode("utf-8", "replace"), head.decode("utf-8", "replace").split("\r\n")[0]

if __name__ == "__main__":
    ips, st = doh("api.eva.pingutil.com")
    print("DoH api.eva.pingutil.com ->", ips[:2], "status", st)
    for em in (json.loads(sys.argv[1]) if len(sys.argv) > 1 else []):
        body, line = get_via_ip("api.eva.pingutil.com", "/email?email=" + urllib.parse.quote(em), ip=(ips[0] if ips else None))
        print("\n%-36s %s" % (em, line))
        print("   ", (body or "")[:400].replace("\n", " "))
