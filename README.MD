RTSP relay for Yoosee/Gwell cameras (header fix + camera-side digest auth).

Fixes the camera bug where a SETUP asking for TCP interleaving is answered with
"Transport: RTP/AVP;..." although interleaved TCP is sent: the header is
rewritten to "RTP/AVP/TCP;" (see https://github.com/Pasblinn/yoosee-nvr).

Clients connect WITHOUT credentials (rtsp://127.0.0.1:15554/onvif1). The proxy
rewrites request URLs to the camera address and does the Digest auth itself
(uri = camera URL), so the camera never sees a mismatched digest uri.
Protects the camera from login lockout: one new upstream session per path per
MIN_INTERVAL seconds, a single auth retry per challenge, and a BAD_COOLDOWN
after 400 / repeated 401 on DESCRIBE. Never logs credentials.
