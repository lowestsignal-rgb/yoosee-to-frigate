#!/usr/bin/env python3
"""RTSP relay for Yoosee/Gwell cameras (header fix + camera-side digest auth).

Fixes the camera bug where a SETUP asking for TCP interleaving is answered with
"Transport: RTP/AVP;..." although interleaved TCP is sent: the header is
rewritten to "RTP/AVP/TCP;" (see https://github.com/Pasblinn/yoosee-nvr).

Clients connect WITHOUT credentials (rtsp://127.0.0.1:15554/onvif1). The proxy
rewrites request URLs to the camera address and does the Digest auth itself
(uri = camera URL), so the camera never sees a mismatched digest uri.
Protects the camera from login lockout: one new upstream session per path per
MIN_INTERVAL seconds, a single auth retry per challenge, and a BAD_COOLDOWN
after 400 / repeated 401 on DESCRIBE. Never logs credentials.
"""
import asyncio, hashlib, logging, os, re, socket, time

CAM_HOST = os.environ.get("CAM_HOST", "192.168.1.152")
CAM_PORT = int(os.environ.get("CAM_PORT", "554"))
CAM_USER = os.environ.get("CAM_USER", "admin")
CAM_PASS = os.environ.get("CAM_PASS") or os.environ.get("FRIGATE_YOOSEE_PASSWORD", "")
LISTEN = [h.strip() for h in os.environ.get("LISTEN_HOSTS", "127.0.0.1").split(",") if h.strip()]
LISTEN_PORT = int(os.environ.get("LISTEN_PORT", "15554"))
MIN_INTERVAL = float(os.environ.get("MIN_INTERVAL", "60"))
BAD_COOLDOWN = float(os.environ.get("BAD_COOLDOWN", "600"))
CAM_PREFIX = (f"rtsp://{CAM_HOST}" if os.environ.get("CAM_URI_NOPORT") == "1" else f"rtsp://{CAM_HOST}:{CAM_PORT}").encode()
DIGEST_ALGO = os.environ.get("DIGEST_ALGO_FIELD") == "1"

log = logging.getLogger("yoosee-proxy")
last_connect = {}
blocked_until = 0.0

def md5(s): return hashlib.md5(s.encode("latin-1")).hexdigest()

def safe(b: bytes) -> str:
    return re.sub(r"rtsp://[^/@\s]*@", "rtsp://***@", b.decode("latin-1", "replace"))

async def read_msg(reader, first=b""):
    head = first + await reader.readuntil(b"\r\n\r\n")
    m = re.search(rb"(?im)^Content-Length:\s*(\d+)", head)
    body = await reader.readexactly(int(m.group(1))) if m else b""
    return head, body

class Session:
    def __init__(self, cw, uw):
        self.cw, self.uw = cw, uw
        self.challenge = None  # dict(realm, nonce, qop, opaque)
        self.nc = 0
        self.pending = {}      # cseq -> (method, head_without_auth, body, retried)
        self.frames = 0; self.bytes = 0; self.t0 = time.monotonic(); self.n401 = 0

    def auth_header(self, method, uri):
        c = self.challenge
        ha1 = md5(f"{CAM_USER}:{c['realm']}:{CAM_PASS}")
        ha2 = md5(f"{method}:{uri}")
        parts = [f'username="{CAM_USER}"', f'realm="{c["realm"]}"', f'nonce="{c["nonce"]}"', f'uri="{uri}"']
        if c.get("qop") and "auth" in c["qop"].split(","):
            self.nc += 1
            nc = f"{self.nc:08x}"; cn = os.urandom(8).hex()
            resp = md5(f"{ha1}:{c['nonce']}:{nc}:{cn}:auth:{ha2}")
            parts += ["qop=auth", f"nc={nc}", f'cnonce="{cn}"']
        else:
            resp = md5(f"{ha1}:{c['nonce']}:{ha2}")
        parts.append(f'response="{resp}"')
        if DIGEST_ALGO: parts.append("algorithm=\"MD5\"")
        if c.get("opaque"): parts.append(f'opaque="{c["opaque"]}"')
        return ("Authorization: Digest " + ", ".join(parts) + "\r\n").encode()

    async def send_req(self, method, head, body):
        line_end = head.index(b"\r\n")
        uri = head.split(b" ")[1].decode("latin-1")
        out = head
        if self.challenge:
            out = head[:line_end + 2] + self.auth_header(method, uri) + head[line_end + 2:]
        self.uw.write(out + body)
        await self.uw.drain()

async def client_to_cam(cr, s: Session):
    while True:
        b0 = await cr.readexactly(1)
        if b0 == b"$":  # interleaved RTCP from client
            hdr = await cr.readexactly(3); n = int.from_bytes(hdr[1:3], "big")
            s.uw.write(b0 + hdr + await cr.readexactly(n)); await s.uw.drain(); continue
        head, body = await read_msg(cr, b0)
        # rewrite request line URL host (and strip any userinfo) -> camera
        head = re.sub(rb"^([A-Z_]+ )rtsp://[^/\s]+", rb"\g<1>" + CAM_PREFIX, head, count=1)
        head = re.sub(rb"(?im)^Authorization:[^\r\n]*\r\n", b"", head)
        method = head.split(b" ", 1)[0].decode()
        m = re.search(rb"(?im)^CSeq:\s*(\d+)", head)
        cseq = m.group(1) if m else b"?"
        s.pending[cseq] = (method, head, body, False)
        log.info("C> %s", safe(head.split(b"\r\n", 1)[0]))
        await s.send_req(method, head, body)

def parse_chal(h: bytes):
    m = re.search(rb'(?im)^WWW-Authenticate:\s*Digest\s+([^\r\n]+)', h)
    if not m: return None
    d = {k.decode().lower(): (v1 or v2).decode() for k, v1, v2 in re.findall(rb'(\w+)=(?:"([^"]*)"|([^,\s]+))', m.group(1))}
    return d if "nonce" in d else None

async def cam_to_client(ur, s: Session):
    global blocked_until
    while True:
        b0 = await ur.readexactly(1)
        if b0 == b"$":
            hdr = await ur.readexactly(3); n = int.from_bytes(hdr[1:3], "big")
            payload = await ur.readexactly(n)
            s.frames += 1; s.bytes += n
            s.cw.write(b0 + hdr + payload)
            if s.cw.transport.get_write_buffer_size() > 1 << 20: await s.cw.drain()
            continue
        head, body = await read_msg(ur, b0)
        status = head.split(b"\r\n", 1)[0]
        code = status.split(b" ")[1] if len(status.split(b" ")) > 1 else b""
        m = re.search(rb"(?im)^CSeq:\s*(\d+)", head); cseq = m.group(1) if m else b"?"
        if cseq not in s.pending and s.pending:  # camera sometimes answers with CSeq 0
            cseq = list(s.pending)[-1]
        method, rh, rb, retried = s.pending.get(cseq, ("?", None, b"", True))
        log.info("S< %s (for %s cseq %s)", safe(status), method, cseq.decode())
        if code == b"401":
            s.n401 += 1
            chal = parse_chal(head)
            if chal and not retried and rh is not None and s.n401 <= 2:
                s.challenge = chal; s.nc = 0
                s.pending[cseq] = (method, rh, rb, True)
                log.info("digest challenge realm=%s qop=%s -> retrying %s once with auth", chal.get("realm"), chal.get("qop"), method)
                await s.send_req(method, rh, rb)
                continue
            blocked_until = time.monotonic() + BAD_COOLDOWN
            log.warning("auth failed for %s: cooling down %ds", method, BAD_COOLDOWN)
        elif code == b"400" and method == "DESCRIBE":
            blocked_until = time.monotonic() + BAD_COOLDOWN
            log.warning("camera returned 400 to DESCRIBE (lockout?): cooling down %ds", BAD_COOLDOWN)
        if re.search(rb"(?im)^Transport:\s*RTP/AVP;", head):
            head = re.sub(rb"(?im)^(Transport:\s*)RTP/AVP;", rb"\1RTP/AVP/TCP;", head)
            log.info("rewrote Transport header -> RTP/AVP/TCP")
        s.pending.pop(cseq, None)
        s.cw.write(head + body); await s.cw.drain()

async def handle(cr, cw):
    peer = cw.get_extra_info("peername"); s = None
    try:
        try:
            first = await asyncio.wait_for(cr.readexactly(1), 15)
        except (asyncio.TimeoutError, asyncio.IncompleteReadError):
            return
        now = time.monotonic()
        if now < blocked_until:
            log.warning("refusing %s: camera cooldown %.0fs left", peer, blocked_until - now)
            cw.write(b"RTSP/1.0 503 Service Unavailable\r\nCSeq: 1\r\n\r\n"); return
        if now - last_connect.get("cam", -1e9) < MIN_INTERVAL and not active:
            log.info("refusing %s: rate limit (%.0fs since last upstream)", peer, now - last_connect["cam"])
            cw.write(b"RTSP/1.0 503 Service Unavailable\r\nCSeq: 1\r\n\r\n"); return
        last_connect["cam"] = now
        log.info("client %s -> connecting camera %s:%d", peer, CAM_HOST, CAM_PORT)
        ur, uw = await asyncio.wait_for(asyncio.open_connection(CAM_HOST, CAM_PORT), 10)
        uw.get_extra_info("socket").setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        s = Session(cw, uw); active.add(s)
        # push back the first byte
        cr._buffer[0:0] = first
        t1 = asyncio.create_task(client_to_cam(cr, s)); t2 = asyncio.create_task(cam_to_client(ur, s))
        done, pending = await asyncio.wait({t1, t2}, return_when=asyncio.FIRST_COMPLETED)
        for t in pending: t.cancel()
        for t in done:
            e = t.exception()
            if e and not isinstance(e, (asyncio.IncompleteReadError, ConnectionError)):
                log.warning("relay error: %r", e)
        log.info("session %s closed after %.0fs, %d frames, %.1f MB", peer, time.monotonic() - s.t0, s.frames, s.bytes / 1e6)
    except Exception as e:
        log.warning("session error %s: %r", peer, e)
    finally:
        if s: active.discard(s)
        for w in (cw, s.uw if s else None):
            if w is not None:
                try: w.close()
                except Exception: pass

active = set()

async def main():
    if not CAM_PASS: log.warning("no camera password configured")
    servers = []
    for h in LISTEN:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setsockopt(socket.SOL_IP, 15, 1)  # IP_FREEBIND
        sock.bind((h, LISTEN_PORT)); sock.listen(8); sock.setblocking(False)
        servers.append(await asyncio.start_server(handle, sock=sock))
        log.info("listening on %s:%d -> %s:%d", h, LISTEN_PORT, CAM_HOST, CAM_PORT)
    await asyncio.gather(*(s.serve_forever() for s in servers))

if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    asyncio.run(main())
