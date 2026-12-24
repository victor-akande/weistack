"""Downloads JetBrains Mono (SIL Open Font License 1.1), checked by SHA-256."""
import hashlib
import os
import urllib.request

URL = "https://raw.githubusercontent.com/JetBrains/JetBrainsMono/v2.304/fonts/ttf/"
FONTS = {
    "JetBrainsMono-Regular.ttf": "a0bf60ef0f83c5ed4d7a75d45838548b1f6873372dfac88f71804491898d138f",
    "JetBrainsMono-Bold.ttf": "5590990c82e097397517f275f430af4546e1c45cff408bde4255dad142479dcb",
}

for name, want in FONTS.items():
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), name)
    if not os.path.exists(path):
        data = urllib.request.urlopen(URL + name, timeout=60).read()
        if hashlib.sha256(data).hexdigest() != want:
            raise SystemExit(f"{name}: wrong SHA-256")
        with open(path, "wb") as f:
            f.write(data)
    with open(path, "rb") as f:
        if hashlib.sha256(f.read()).hexdigest() != want:
            raise SystemExit(f"{path}: wrong SHA-256; delete it to download it again")
