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

This is a work in progress and you will, in its current state need to be running Frigate in a similar configuration to me (.env file stored in the ~/frigate/ directory. I will include a copy of an example config in this repo once I get there. But for the most part you will only need to change the IP address of your camera which could change the way the feed is accessed. Seems like a lot of people have struggled to get a useful feed off these cameras for certain models. This worked for me on firmware 37.1.50. Stream is reliable in Frigate now. The camnera needs to have the option for NVR access enabled. That option requires the creation of a password but in this case it is not used to create the stream.
