import json, socket, ssl, sys, urllib.parse, urllib.request

def mx_via_doh(domain):
    url = "https://cloudflare-dns.com/dns-query?name=%s&type=MX" % urllib.parse.quote(domain)
    req = urllib.request.Request(url, headers={"accept": "application/dns-json"})
    with urllib.request.urlopen(req, timeout=12) as r:
        j = json.load(r)
    mxs = []
    for a in j.get("Answer") or []:
        if a.get("type") == 15:
            p = a["data"].split()
            if len(p) == 2:
                mxs.append((int(p[0]), p[1].rstrip(".")))
    mxs.sort()
    return [h for _, h in mxs]

class SMTP:
    def __init__(self, host, port=25, timeout=15):
        self.s = socket.create_connection((host, port), timeout=timeout)
        self.s.settimeout(timeout)
        self.helo = "mail.verifier.local"

    def r(self):
        buf = b""
        while True:
            chunk = self.s.recv(4096)
            if not chunk:
                break
            buf += chunk
            if len(chunk) < 4096:
                break
        return buf.decode("utf-8", "replace")

    def c(self, line):
        self.s.sendall((line + "\r\n").encode())
        return self.r()

    def starttls(self):
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        self.s = ctx.wrap_socket(self.s, server_hostname=self.helo)

def probe(target, sender_domain=None):
    local, dom = target.split("@")
    hosts = mx_via_doh(dom)
    if not hosts:
        return "NOMX", "no MX record"
    host = hosts[0]
    out = {"mx": host}
    try:
        m = SMTP(host)
    except Exception as e:
        return "CONNFAIL", str(e)[:100]
    try:
        banner = m.r()
        out["banner"] = banner.strip()[:80]
        ehlo = m.c(("EHLO %s" % m.helo))
        if any(c in ehlo for c in ("250", "220")):
            if "STARTTLS" in ehlo.upper():
                t = m.c("STARTTLS")
                if t.startswith("220"):
                    try:
                        m.starttls()
                        ehlo = m.c(("EHLO %s" % m.helo))
                        out["tls"] = True
                    except Exception as e:
                        out["tls_err"] = str(e)[:60]
            mf = m.c("MAIL FROM:<verify@%s>" % (sender_domain or "gmail.com"))
            out["mailfrom"] = mf.strip()[:90]
            if mf.startswith("2"):
                rc = m.c("RCPT TO:<%s>" % target)
                out["rcpt"] = rc.strip()[:160]
                code = rc[:3]
                try: m.c("QUIT")
                except Exception: pass
                return code, out
            return "MF_REJECT", out
        return "EHLO_FAIL", out
    except Exception as e:
        return "ERR", dict(out, err=str(e)[:100])
    finally:
        try: m.s.close()
        except Exception: pass

if __name__ == "__main__":
    targets = json.loads(sys.argv[1])
    for t in targets:
        code, info = probe(t)
        print("%-42s %-9s %s" % (t, code, json.dumps(info, ensure_ascii=False)[:220]))
