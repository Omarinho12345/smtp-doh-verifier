import json, socket, ssl, sys, urllib.request

def mx_records(domain):
    """MX via DNS-over-HTTPS (bypasses the LAN resolver)."""
    url = "https://cloudflare-dns.com/dns-query?name=%s&type=MX" % domain
    req = urllib.request.Request(url, headers={"accept": "application/dns-json"})
    with urllib.request.urlopen(req, timeout=12) as r:
        j = json.load(r)
    ans = [(a.get("data", ""), a.get("type")) for a in j.get("Answer") or []]
    mxs = []
    for data, typ in ans:
        if typ == 15 and data:
            parts = data.split()
            if len(parts) == 2:
                mxs.append((int(parts[0]), parts[1].rstrip(".")))
    mxs.sort()
    return [h for _, h in mxs], j.get("Status")

def probe(mx_host, target, sender="postmaster@google.com", helo="mail.example.org"):
    """Return (code, text) from RCPT TO."""
    s = socket.socket()
    s.settimeout(12)
    try:
        s.connect((mx_host, 25))
    except Exception as e:
        return None, "connect-fail: %s" % e
    def recv():
        try: return s.recv(2048).decode("utf-8", "replace")
        except Exception: return ""
    def cmd(c):
        try:
            s.sendall((c + "\r\n").encode())
        except Exception as e:
            return "send-fail: %s" % e
        return recv()
    try:
        banner = recv()
        cmd("EHLO %s" % helo)
        mf = cmd("MAIL FROM:<%s>" % sender)
        if not mf.startswith("2"):
            return None, "mail-from-rejected: %s" % mf.strip()[:120]
        rc = cmd("RCPT TO:<%s>" % target)
        try: cmd("QUIT")
        except Exception: pass
        code = rc[:3]
        return code, " ".join(rc.split())[:160]
    finally:
        try: s.close()
        except Exception: pass

if __name__ == "__main__":
    targets = json.loads(sys.argv[1]) if len(sys.argv) > 1 else ["enrico.silani@e-novia.it"]
    for t in targets:
        dom = t.split("@")[1]
        hosts, status = mx_records(dom)
        print("== %s | MX status=%s hosts=%s" % (dom, status, hosts[:3]))
        if not hosts:
            print("   no MX via DoH"); continue
        code, txt = probe(hosts[0], t)
        print("   -> %s %s" % (code, txt))
