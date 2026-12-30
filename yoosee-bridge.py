#!/usr/bin/env python3
"""yoosee-bridge: pull video from a Yoosee "HIipCamera" camera and publish it to go2rtc.

Attribution: the RTSP flow (SETUP without DESCRIBE, Digest only on a 401 to SETUP,
GET_PARAMETER/OPTIONS keepalive every 10 s, never retrying a rejected password)
is adapted from YooFree desktop/yoofree/rtsp.py
(https://github.com/Wennington123/YooFree, GPL-3.0). Personal use.

These firmwares answer DESCRIBE with 400 when the client sends Authorization, so
ffmpeg/go2rtc can't read the SDP. We do OPTIONS -> SETUP -> PLAY by hand over
TCP-interleaved RTP, depacketize H.264/H.265 into Annex-B, and pipe it into
ffmpeg, which publishes RTSP to go2rtc (rtsp://127.0.0.1:8554/<stream>).

Safety rules (camera locks out after bad logins):
 * at most ONE Authorization attempt per connection; a 401/403 after it is fatal:
   write the AUTH_FAILED marker file and exit 78 (systemd won't restart).
 * a drop while a not-yet-proven Authorization is in flight is treated as fatal too.
 * while the marker file exists the bridge refuses to start.
 * reconnects are spaced >= 30 s (exponential up to 300 s).
Never logs the password or URLs that contain it.
"""

import base64
import hashlib
import os
import re
import secrets
import signal
import socket
import subprocess
import sys
import threading
import queue
import time

HOSTS = os.environ.get("YB_HOSTS", "192.168.1.152,192.168.20.152").split(",")
HOST = HOSTS[0]
def pick_host():
    """Camera roams between main Wi-Fi (.1.152) and IoT Wi-Fi (.20.152); use whichever answers on 554."""
    global HOST
    import socket as _s
    for h in HOSTS:
        try:
            c = _s.create_connection((h, 554), timeout=3); c.close(); HOST = h; return h
        except OSError:
            pass
    return HOST
PORT = int(os.environ.get("YB_PORT", "554"))
PATH = os.environ.get("YB_PATH", "onvif1").strip("/")
USER = os.environ.get("YB_USER", "admin")
ENV_FILE = os.path.expanduser(os.environ.get("YB_ENV_FILE", "~/frigate/.env"))
ENV_KEY = os.environ.get("YB_ENV_KEY", "FRIGATE_YOOSEE_PASSWORD")
PUBLISH = os.environ.get("YB_PUBLISH", "rtsp://127.0.0.1:8554/yoosee_cam")
STATE_DIR = os.path.expanduser(os.environ.get("YB_STATE_DIR", "~/.local/state/yoosee-bridge"))
MARKER = os.path.join(STATE_DIR, "AUTH_FAILED")
UA = "LibVLC/2.2.6 (LIVE555 Streaming Media v2016.02.22)"
KEEPALIVE = 10
STALL = 15
MIN_BACKOFF = 30
MAX_BACKOFF = 300
EXIT_AUTH = 78
DEBUG = bool(os.environ.get("YB_DEBUG"))


def log(msg):
    print(time.strftime("%Y-%m-%d %H:%M:%S"), msg, flush=True)


class AuthFatal(Exception):
    pass


class Fatal(Exception):
    pass


def read_password():
    try:
        with open(ENV_FILE) as f:
            for line in f:
                line = line.rstrip("\n")
                if line.startswith(ENV_KEY + "="):
                    v = line.split("=", 1)[1]
                    if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
                        v = v[1:-1]
                    return v
    except OSError:
        pass
    return ""


def md5(s):
    return hashlib.md5(s.encode()).hexdigest()


def hdr(resp, name):
    m = re.search(rf"^{name}:[ \t]*(.*?)\r?$", resp, re.I | re.M)
    return m.group(1).strip() if m else ""


def status(resp):
    m = re.match(r"RTSP/\d\.\d\s+(\d{3})", resp)
    if not m:
        raise ConnectionError("invalid/empty RTSP response")
    return int(m.group(1))


# ---------------------------------------------------------------- publisher

class Publisher:
    """ffmpeg reading Annex-B on stdin, publishing RTSP to go2rtc.

    Runs in its own thread behind a bounded queue so a slow/dead ffmpeg or a
    restarting go2rtc never blocks reading from the camera (the camera drops
    the session if we stop reading). Frames are dropped while ffmpeg is down.
    """

    def __init__(self):
        self.q = queue.Queue(maxsize=120)
        self.proc = None
        self.codec = None
        self.need_key = True
        self.last_start = 0.0
        self.alive = True
        self.t = threading.Thread(target=self._worker, name="publisher", daemon=True)
        self.t.start()

    def write_au(self, nals, keyframe, codec):
        try:
            self.q.put_nowait((nals, keyframe, codec))
        except queue.Full:
            # drop everything queued; resync on next keyframe
            try:
                while True:
                    self.q.get_nowait()
            except queue.Empty:
                pass
            self.need_key = True

    def _spawn(self, codec):
        self._kill()
        wait = 5 - (time.time() - self.last_start)
        if wait > 0:
            time.sleep(wait)
        self.codec = codec
        self.last_start = time.time()
        fmt = "h264" if codec == "h264" else "hevc"
        cmd = ["ffmpeg", "-hide_banner", "-loglevel", "warning", "-nostdin",
               "-fflags", "+genpts+nobuffer", "-use_wallclock_as_timestamps", "1",
               "-probesize", "500000", "-analyzeduration", "0",
               "-f", fmt, "-i", "pipe:0",
               "-map", "0:v", "-c", "copy",
               "-f", "rtsp", "-rtsp_transport", "tcp", PUBLISH]
        dump = os.environ.get("YB_DUMP")
        if dump:
            cmd = ["sh", "-c", 'cat > "$0"', dump]
        log(f"starting {'dump' if dump else 'ffmpeg publisher'} ({fmt}) -> {dump or PUBLISH}")
        self.proc = subprocess.Popen(cmd, stdin=subprocess.PIPE)
        self.need_key = True

    def _kill(self):
        if self.proc:
            try:
                self.proc.stdin.close()
            except OSError:
                pass
            try:
                self.proc.terminate()
                self.proc.wait(5)
            except Exception:
                try:
                    self.proc.kill()
                    self.proc.wait(2)
                except Exception:
                    pass
            self.proc = None

    def _worker(self):
        while self.alive:
            try:
                nals, key, codec = self.q.get(timeout=1)
            except queue.Empty:
                continue
            if self.proc is not None and self.proc.poll() is not None:
                log(f"ffmpeg exited ({self.proc.returncode}); will restart publisher")
                self.proc = None
            if self.proc is None or self.codec != codec:
                if not key:
                    continue  # only (re)start on a keyframe
                self._spawn(codec)
            if self.need_key:
                if not key:
                    continue
                self.need_key = False
            data = b"".join(b"\x00\x00\x00\x01" + n for n in nals)
            try:
                self.proc.stdin.write(data)
                self.proc.stdin.flush()
            except (BrokenPipeError, OSError, ValueError):
                log("ffmpeg pipe broke; publisher will restart on next keyframe")
                self._kill()

    def stop(self):
        self.alive = False
        self._kill()


# ---------------------------------------------------------------- depacketizer

class Depack:
    """RTP -> access units of NAL units (H.264 RFC 6184 / H.265 RFC 7798)."""

    def __init__(self, codec):
        self.codec = codec
        self.nals = []
        self.fu = None
        self.ts = None
        self.sps = self.pps = self.vps = None

    def ntype(self, n):
        return (n[0] & 0x1F) if self.codec == "h264" else ((n[0] >> 1) & 0x3F)

    def is_key(self, nals):
        t = {self.ntype(n) for n in nals if n}
        return (5 in t) if self.codec == "h264" else bool(t & set(range(16, 22)))

    def _add(self, n):
        # This firmware packs SPS+PPS+IDR into one payload with embedded Annex-B
        # start codes; split them (00 00 01 can't occur inside a real NAL).
        if b"\x00\x00\x01" in n:
            for part in re.split(b"\x00\x00\x01", n):
                part = part.rstrip(b"\x00") if part else part
                if part:
                    self._add_one(part)
            return
        self._add_one(n)

    def _add_one(self, n):
        if not n:
            return
        t = self.ntype(n)
        if self.codec == "h264":
            if t == 7:
                self.sps = n
            elif t == 8:
                self.pps = n
        else:
            if t == 32:
                self.vps = n
            elif t == 33:
                self.sps = n
            elif t == 34:
                self.pps = n
        self.nals.append(n)

    def _flush(self):
        nals, self.nals = self.nals, []
        if not nals:
            return None
        if self.is_key(nals):
            params = [self.sps, self.pps] if self.codec == "h264" else [self.vps, self.sps, self.pps]
            have = {self.ntype(n) for n in nals}
            ptypes = (7, 8) if self.codec == "h264" else (32, 33, 34)
            if not (set(ptypes) <= have):
                if any(p is None for p in params):
                    return nals  # no params yet; publisher will wait
                nals = params + [n for n in nals if self.ntype(n) not in ptypes]
        return nals

    def push(self, payload, marker, ts):
        out = []
        if self.ts is not None and ts != self.ts and self.nals:
            au = self._flush()
            if au:
                out.append(au)
            self.fu = None
        self.ts = ts
        if self.codec == "h264":
            t = payload[0] & 0x1F
            if 1 <= t <= 23:
                self._add(payload)
            elif t == 24:  # STAP-A
                i = 1
                while i + 2 <= len(payload):
                    sz = (payload[i] << 8) | payload[i + 1]
                    i += 2
                    self._add(payload[i:i + sz])
                    i += sz
            elif t == 28 and len(payload) > 2:  # FU-A
                fh = payload[1]
                if fh & 0x80:
                    self.fu = bytearray([(payload[0] & 0xE0) | (fh & 0x1F)]) + payload[2:]
                elif self.fu is not None:
                    self.fu += payload[2:]
                if fh & 0x40 and self.fu is not None:
                    self._add(bytes(self.fu))
                    self.fu = None
        else:
            t = (payload[0] >> 1) & 0x3F
            if t == 48:  # AP
                i = 2
                while i + 2 <= len(payload):
                    sz = (payload[i] << 8) | payload[i + 1]
                    i += 2
                    self._add(payload[i:i + sz])
                    i += sz
            elif t == 49 and len(payload) > 3:  # FU
                fh = payload[2]
                if fh & 0x80:
                    ft = fh & 0x3F
                    h0 = (payload[0] & 0x81) | (ft << 1)
                    self.fu = bytearray([h0, payload[1]]) + payload[3:]
                elif self.fu is not None:
                    self.fu += payload[3:]
                if fh & 0x40 and self.fu is not None:
                    self._add(bytes(self.fu))
                    self.fu = None
            else:
                self._add(payload)
        if marker and self.nals:
            au = self._flush()
            if au:
                out.append(au)
            self.ts = None
        return out


def probe_codec(first_bytes):
    avc = hevc = 0
    for b in first_bytes:
        if b in (0x67, 0x68, 0x65):
            avc += 2
        elif b in (0x40, 0x42, 0x44, 0x26):
            hevc += 2
        elif b in (0x5C, 0x7C):
            avc += 3
        elif b == 0x62:
            hevc += 3
        elif (b & 0x1F) == 28:
            avc += 1
        elif ((b >> 1) & 0x3F) == 49:
            hevc += 1
    if max(avc, hevc) < 6:
        return None
    return "hevc" if hevc > avc else "h264"


# ---------------------------------------------------------------- RTSP client

class Session:
    def __init__(self, password, publisher, stats):
        self.password = password
        self.pub = publisher
        self.stats = stats
        self.sock = None
        self.cseq = 0
        self.session = ""
        self.challenge = None
        self.nc = 0
        self.cnonce = secrets.token_hex(16)
        self.auth_pending = False
        self.auth_proven = False
        self.base = f"rtsp://{HOST}/{PATH}" if PORT == 554 else f"rtsp://{HOST}:{PORT}/{PATH}"
        self.buf = b""

    # -- io
    def connect(self):
        s = socket.create_connection((HOST, PORT), timeout=5)
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        self.sock = s
        self.buf = b""
        self.session = ""
        self.challenge = None
        self.nc = 0

    def close(self):
        if self.sock:
            try:
                if self.session:
                    self.send("TEARDOWN", self.base)
            except OSError:
                pass
            try:
                self.sock.close()
            except OSError:
                pass
        self.sock = None

    def auth(self, method, uri):
        if not self.challenge:
            return None
        ch = self.challenge
        realm, nonce, qop = ch.get("realm", ""), ch.get("nonce", ""), ch.get("qop", "")
        ha1 = md5(f"{USER}:{realm}:{self.password}")
        ha2 = md5(f"{method}:{uri}")
        if "auth" in qop:
            self.nc += 1
            nc = f"{self.nc:08x}"
            r = md5(f"{ha1}:{nonce}:{nc}:{self.cnonce}:auth:{ha2}")
            return (f'Digest username="{USER}", realm="{realm}", nonce="{nonce}", uri="{uri}", '
                    f'response="{r}", qop=auth, nc={nc}, cnonce="{self.cnonce}"')
        r = md5(f"{ha1}:{nonce}:{ha2}")
        return f'Digest username="{USER}", realm="{realm}", nonce="{nonce}", uri="{uri}", response="{r}"'

    def send(self, method, url, headers=()):
        self.cseq += 1
        parts = [f"{method} {url} RTSP/1.0", f"CSeq: {self.cseq}", f"User-Agent: {UA}"]
        if self.session:
            parts.append(f"Session: {self.session}")
        parts += list(headers)
        a = self.auth(method, url)
        if a:
            parts.append(f"Authorization: {a}")
            if not self.auth_proven:
                self.auth_pending = True
        self.sock.sendall(("\r\n".join(parts) + "\r\n\r\n").encode())

    def _fill(self):
        chunk = self.sock.recv(65536)
        if not chunk:
            raise ConnectionError("camera closed the connection")
        self.buf += chunk

    def read_response(self):
        """Read one RTSP response, skipping interleaved RTP before it."""
        while True:
            while len(self.buf) < 4:
                self._fill()
            if self.buf[0] == 0x24:
                ln = (self.buf[2] << 8) | self.buf[3]
                while len(self.buf) < 4 + ln:
                    self._fill()
                self.buf = self.buf[4 + ln:]
                continue
            while b"\r\n\r\n" not in self.buf:
                if len(self.buf) > 16384:
                    raise ConnectionError("oversized RTSP header")
                self._fill()
            end = self.buf.index(b"\r\n\r\n") + 4
            head = self.buf[:end].decode("ascii", "replace")
            cl = hdr(head, "Content-Length")
            n = int(cl) if cl.isdigit() else 0
            while len(self.buf) < end + n:
                self._fill()
            self.buf = self.buf[end + n:]
            return head

    def verdict(self, resp):
        code = status(resp)
        if self.auth_pending:
            self.auth_pending = False
            if code == 200:
                if not self.auth_proven:
                    log("password accepted by camera")
                self.auth_proven = True
        return code

    def request(self, method, url, headers=()):
        self.send(method, url, headers)
        resp = self.read_response()
        code = self.verdict(resp)
        if code == 401:
            ch = hdr(resp, "WWW-Authenticate")
            if self.challenge is not None or not ch.lower().startswith("digest"):
                raise AuthFatal(f"{method}: 401 (challenge type: {ch.split(' ')[0] or 'none'})")
            if not self.password:
                raise AuthFatal("camera asks for a password but none configured")
            self.challenge = {m.group(1).lower(): (m.group(2) if m.group(2) is not None else m.group(3))
                              for m in re.finditer(r'(\w+)=(?:"([^"]*)"|([^,\s]+))', ch)}
            log(f"{method}: 401, answering Digest once")
            self.send(method, url, headers)
            resp = self.read_response()
            code = self.verdict(resp)
            if code in (401, 403):
                raise AuthFatal(f"{method}: camera rejected the password ({code})")
        elif code == 403:
            raise AuthFatal(f"{method}: 403 forbidden")
        return code, resp

    # -- flow
    def open(self):
        self.connect()
        ka_method = "GET_PARAMETER"
        try:
            code, resp = self.request("OPTIONS", self.base)
            pub = hdr(resp, "Public").upper()
            log(f"OPTIONS {code} server={hdr(resp, 'Server') or '?'} public={pub or '?'}")
            if code == 200 and pub and "GET_PARAMETER" not in pub:
                ka_method = "OPTIONS"
        except (ConnectionError, OSError) as e:
            log(f"OPTIONS failed ({e}); continuing to SETUP")
            self.close()
            self.connect()
        targets = [self.base + "/track1", self.base, self.base + "/trackID=0", self.base + "/trackID=1"]
        transports = ["RTP/AVP/TCP;unicast;interleaved=0-1",
                      'RTP/AVP/TCP;unicast;interleaved=0-1;mode="PLAY"']
        last = -1
        for target in targets:
            for tr in transports:
                if self.sock is None:
                    self.connect()
                try:
                    code, resp = self.request("SETUP", target, [f"Transport: {tr}"])
                except AuthFatal:
                    raise
                except (ConnectionError, OSError, socket.timeout) as e:
                    if self.auth_pending and not self.auth_proven:
                        raise AuthFatal("connection dropped during unproven login")
                    # camera busy/still releasing an old session: don't scan, back off
                    raise ConnectionError(f"camera closed the connection on SETUP ({e})")
                last = code
                log(f"SETUP {target[len(self.base):] or '/'} [{'mode' if 'mode' in tr else 'plain'}] -> {code}")
                if code == 200:
                    self.session = hdr(resp, "Session").split(";")[0].strip()
                    m = re.search(r"interleaved=(\d+)", hdr(resp, "Transport"))
                    chan = int(m.group(1)) if m else 0
                    agg = re.sub(r"/(trackID=\d+|track\d+)$", "", target)
                    self.send("PLAY", agg, ["Range: npt=0.000-"])
                    log(f"PLAY sent (session established, channel {chan})")
                    return agg, chan, ka_method
        if last == 404:
            raise Fatal("SETUP 404 on all paths")
        raise ConnectionError(f"SETUP failed on all targets (last {last})")

    def stream(self):
        url, chan, ka = self.open()
        self.sock.settimeout(1.0)
        last_ka = time.time()
        last_au = time.time()
        started = time.time()
        depack = None
        probe_bytes = []
        pending = []
        ka_405 = False
        self.stats["live"] = None
        while True:
            now = time.time()
            if now - last_au > STALL:
                raise ConnectionError(f"no video for {STALL}s")
            if now - last_ka >= KEEPALIVE:
                self.send(ka, url)
                last_ka = now
            try:
                self._fill()
            except socket.timeout:
                continue
            while len(self.buf) >= 4:
                if self.buf[0] == 0x24:
                    ln = (self.buf[2] << 8) | self.buf[3]
                    if len(self.buf) < 4 + ln:
                        break
                    ch = self.buf[1]
                    pkt = self.buf[4:4 + ln]
                    self.buf = self.buf[4 + ln:]
                    if ch != chan or len(pkt) < 12 or (pkt[0] >> 6) != 2:
                        continue
                    pt = pkt[1] & 0x7F
                    if pt in (0, 8):
                        continue
                    marker = bool(pkt[1] & 0x80)
                    ts = int.from_bytes(pkt[4:8], "big")
                    h = 12 + 4 * (pkt[0] & 0x0F)
                    if pkt[0] & 0x10:
                        if len(pkt) < h + 4:
                            continue
                        h += 4 + 4 * int.from_bytes(pkt[h + 2:h + 4], "big")
                    if h >= len(pkt):
                        continue
                    payload = bytes(pkt[h:])
                    if depack is None:
                        pending.append((payload, marker, ts))
                        probe_bytes.append(payload[0])
                        c = probe_codec(probe_bytes)
                        if c is None and len(pending) > 200:
                            raise Fatal("could not identify codec from RTP payloads")
                        if c is None:
                            continue
                        log(f"codec detected: {c} (pt {pt})")
                        depack = Depack(c)
                        items, pending = pending, []
                    else:
                        items = [(payload, marker, ts)]
                    for p, mk, t in items:
                        for au in depack.push(p, mk, t):
                            last_au = time.time()
                            key = depack.is_key(au)
                            self.stats["aus"] += 1
                            if DEBUG and self.stats["aus"] <= 80:
                                log(f"AU#{self.stats['aus']} ts={t} types={[depack.ntype(n) for n in au]} sizes={[len(n) for n in au]}")
                            if self.stats["live"] is None:
                                self.stats["live"] = time.time()
                                log("LIVE: first access unit received")
                            if key:
                                have = {depack.ntype(n) for n in au}
                                need = {7, 8} if depack.codec == "h264" else {32, 33, 34}
                                if not need <= have:
                                    key = False
                            self.pub.write_au(au, key, depack.codec)
                else:
                    end = self.buf.find(b"\r\n\r\n")
                    if end < 0:
                        if len(self.buf) > 16384:
                            raise ConnectionError("garbage on control channel")
                        break
                    head = self.buf[:end + 4].decode("ascii", "replace")
                    cl = hdr(head, "Content-Length")
                    n = int(cl) if cl.isdigit() else 0
                    if len(self.buf) < end + 4 + n:
                        break
                    self.buf = self.buf[end + 4 + n:]
                    try:
                        code = status(head)
                    except ConnectionError:
                        continue
                    if code == 405 and ka == "GET_PARAMETER":
                        log("keepalive GET_PARAMETER -> 405; switching to OPTIONS")
                        ka = "OPTIONS"
                    elif code == 454:
                        raise ConnectionError("session expired (454)")
                    elif code in (401, 403):
                        raise AuthFatal(f"keepalive rejected ({code})")
                    elif code >= 400 and code != 405:
                        raise ConnectionError(f"keepalive/PLAY rejected ({code})")
            # periodic progress
            if now - self.stats["last_report"] >= 60:
                self.stats["last_report"] = now
                up = int(now - started)
                fps = (self.stats["aus"] - self.stats["aus_at_report"]) / 60.0
                self.stats["aus_at_report"] = self.stats["aus"]
                log(f"session up {up}s, ~{fps:.1f} fps, keepalive={ka}")


def main():
    os.makedirs(STATE_DIR, exist_ok=True)
    if os.path.exists(MARKER):
        log(f"refusing to start: {MARKER} exists (camera rejected the password earlier). "
            "Fix the password, then delete the marker and restart the service.")
        sys.exit(EXIT_AUTH)
    password = read_password()
    log(f"yoosee-bridge starting: camera {HOST}:{PORT}/{PATH}, password {'set' if password else 'NOT set'}")
    pub = Publisher()
    stop = {"flag": False}

    def on_sig(*_):
        stop["flag"] = True
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, on_sig)
    cur = {"s": None}
    backoff = MIN_BACKOFF
    try:
        while not stop["flag"]:
            stats = {"aus": 0, "live": None, "last_report": time.time(), "aus_at_report": 0}
            pick_host()
            s = Session(password, pub, stats)
            cur["s"] = s
            t0 = time.time()
            try:
                s.stream()
            except AuthFatal as e:
                log(f"AUTH FAILURE: {e}. Not retrying (camera locks out on bad logins).")
                with open(MARKER, "w") as f:
                    f.write(time.strftime("%Y-%m-%d %H:%M:%S") + " " + str(e) + "\n")
                s.close()
                pub.stop()
                sys.exit(EXIT_AUTH)
            except Fatal as e:
                log(f"FATAL: {e}")
                s.close()
                pub.stop()
                sys.exit(2)
            except (ConnectionError, OSError, socket.timeout) as e:
                log(f"session ended after {int(time.time() - t0)}s: {e}")
            s.close()
            if stats["live"] and time.time() - stats["live"] > 300:
                backoff = MIN_BACKOFF
            log(f"reconnecting in {backoff}s")
            time.sleep(backoff)
            backoff = min(backoff * 2, MAX_BACKOFF)
    except KeyboardInterrupt:
        pass
    if cur["s"] is not None:
        try:
            cur["s"].sock.settimeout(2)
        except Exception:
            pass
        cur["s"].close()  # sends TEARDOWN so the camera frees the session
    pub.stop()
    log("stopped")


if __name__ == "__main__":
    main()
