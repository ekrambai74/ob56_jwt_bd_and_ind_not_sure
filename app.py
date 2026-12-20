import re
import uuid
import time
from datetime import datetime, timezone

import gevent.monkey
gevent.monkey.patch_all()

from flask import Flask, request, Response
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
import requests
import urllib3
from google.protobuf.internal.decoder import _DecodeVarint, _DecodeVarint32

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

try:
    import jwt as pyjwt
    HAS_JWT = True
except ImportError:
    HAS_JWT = False

try:
    import orjson
    def _jsonify(data, status=200):
        return Response(orjson.dumps(data), status=status, mimetype='application/json')
except ImportError:
    import json
    def _jsonify(data, status=200):
        return Response(json.dumps(data, separators=(',', ':'), ensure_ascii=False), status=status, mimetype='application/json')

app = Flask(__name__)

session = requests.Session()
adapter = requests.adapters.HTTPAdapter(pool_connections=100, pool_maxsize=100, max_retries=0, pool_block=False)
session.mount('https://', adapter)
session.mount('http://', adapter)

AES_KEY = b'4>!?DMF*4U+:T$.4'
AES_IV  = b'tru1*eN!tIC.b}j~'

OB_VERSION = "OB56"
UNITY_VERSION = "2018.4.12f1"
UNITY_USER_AGENT = f"UnityPlayer/{UNITY_VERSION} (UnityWebRequest/1.0, libcurl/8.5.0-DEV)"

# =====================================================================
#  COMMON HELPERS
# =====================================================================
def encode_varint(value):
    out = []
    while True:
        b = value & 0x7F
        value >>= 7
        if value: out.append(b | 0x80)
        else: out.append(b); break
    return bytes(out)

def build_proto(fields_dict):
    payload = b''
    for key, value in sorted(fields_dict.items()):
        fn = int(key)
        if isinstance(value, bool):
            payload += encode_varint((fn << 3) | 0) + encode_varint(1 if value else 0)
        elif isinstance(value, int):
            payload += encode_varint((fn << 3) | 0) + encode_varint(value)
        elif isinstance(value, str):
            d = value.encode('utf-8')
            payload += encode_varint((fn << 3) | 2) + encode_varint(len(d)) + d
        elif isinstance(value, bytes):
            payload += encode_varint((fn << 3) | 2) + encode_varint(len(value)) + value
        elif isinstance(value, dict):
            sub = build_proto(value)
            payload += encode_varint((fn << 3) | 2) + encode_varint(len(sub)) + sub
    return payload

def decode_protobuf(data, depth=0):
    pos, length, fields = 0, len(data), {}
    while pos < length:
        key, pos = _DecodeVarint(data, pos)
        if key == 0: raise ValueError("Invalid tag 0")
        fn, wt = key >> 3, key & 7
        if wt == 0:
            value, pos = _DecodeVarint(data, pos)
        elif wt == 2:
            size, pos = _DecodeVarint32(data, pos)
            if pos + size > length: raise ValueError("Bad length")
            value = data[pos:pos + size]; pos += size
        elif wt == 5:
            if pos + 4 > length: raise ValueError("Short 32")
            value = int.from_bytes(data[pos:pos+4], 'little'); pos += 4
        elif wt == 1:
            if pos + 8 > length: raise ValueError("Short 64")
            value = int.from_bytes(data[pos:pos+8], 'little'); pos += 8
        else:
            raise ValueError(f"Unsupported wt {wt}")
        if fn in fields:
            if not isinstance(fields[fn], list): fields[fn] = [fields[fn]]
            fields[fn].append(value)
        else:
            fields[fn] = value
    return fields

def aes_encrypt(data: bytes) -> bytes:
    return AES.new(AES_KEY, AES.MODE_CBC, AES_IV).encrypt(pad(data, AES.block_size))

def strip_prefix(body: bytes) -> bytes:
    if len(body) <= 64: return body
    try:
        if 8 in decode_protobuf(body): return body
    except Exception: pass
    try:
        if 8 in decode_protobuf(body[64:]): return body[64:]
    except Exception: pass
    return body[64:]

def _clean_nick(raw: bytes) -> str:
    if not raw: return ""
    try: s = raw.decode("utf-8")
    except UnicodeDecodeError: s = raw.decode("latin1", errors="ignore")
    return "".join(c for c in s if c.isprintable() and ord(c) >= 32).strip()

# =====================================================================
#  OAUTH (common for both regions)
# =====================================================================
OAUTH_HEADERS = {
    "User-Agent": "GarenaMSDK/5.5.0P1(SM-G998B;Android 13;en-US;USA;)",
    "Content-Type": "application/x-www-form-urlencoded",
    "Accept-Encoding": "gzip, deflate, br",
    "Connection": "close"
}
OAUTH_TEMPLATE = {
    "response_type": "token", "client_type": "2",
    "client_secret": "2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3",
    "client_id": "100067"
}

def oauth_guest(uid, password):
    payload = OAUTH_TEMPLATE.copy()
    payload["uid"] = uid; payload["password"] = password
    try:
        r = session.post("https://100067.connect.garena.com/oauth/guest/token/grant",
                         data=payload, headers=OAUTH_HEADERS, timeout=10)
    except requests.RequestException as e:
        return None, f"OAuth request error: {e}"
    if r.status_code != 200:
        return None, f"OAuth HTTP {r.status_code}: {r.text[:200]}"
    try: j = r.json()
    except ValueError: return None, "OAuth invalid JSON"
    oid, tok = j.get("open_id"), j.get("access_token")
    if not oid or not tok:
        return None, f"OAuth missing fields: {list(j.keys())}"
    return (oid, tok), None

def decode_jwt(token):
    if not token: return {}
    if HAS_JWT:
        try: return pyjwt.decode(token, options={"verify_signature": False})
        except Exception: pass
    try:
        import base64, json as _json
        parts = token.split('.')
        if len(parts) >= 2:
            padded = parts[1] + '=' * (-len(parts[1]) % 4)
            return _json.loads(base64.urlsafe_b64decode(padded).decode('utf-8'))
    except Exception: pass
    return {}

def build_response(open_id, access_token, jwt):
    d = decode_jwt(jwt)
    plat = d.get("external_type")
    try: plat = int(plat) if plat is not None else None
    except: pass
    return {
        "account_id": d.get("account_id"),
        "account_name": d.get("nickname"),
        "open_id": open_id,
        "access_token": access_token,
        "platform": plat,
        "region": d.get("lock_region"),
        "status": "success",
        "token": jwt,
    }

# =====================================================================
#  BD — ALADA FUNCTIONS (হুবহু আগের সফল লজিক)
# =====================================================================
BD_LOGIN_URL = "https://loginbp.ppmainecoonghj.com"
BD_OB102 = bytes.fromhex("4a521717585a5f0848530e170e58110d173a5d0508545c730914076a1507525b436b5a0162")
BD_OB108 = bytes.fromhex(
    "474752450101010074020000a1c032da9739fca9d42675b36ae2d8bb1eb62363db9e9aacf5e31b69bba429f196af2a8d"
    "07fc613241718f7b614109fa3ad737f74ed07d8102719606abe4a08b9535b4edebc820f32a71b5ec6c13691b95ff26dc"
    "3fc04c7b56961743ba398580cc82fe653005f417a05814f4d9a724a4b0c88954c141c765de7ee4833cf72db56cb65b04"
    "1440fbc85cb901eb6a8c391989645e18233d40eb488411d71cda9af027b9746d05a8d4eafa737db9dd4a876eee8ccb5a"
    "7d76ae9ac3c786a2e601bc0ebd50696a34b3b0e0e6ba74b4608cd73b3a513acda9eddc05d23dad74b4840d99e1c7abb7"
    "d880c1519806124ba63aeda42a5658e45b7311d5a7d0e1d1e17c95bb83c9f23c6d5ffa32ef2aa1314084727fff95704f"
    "5194e2f79cd02c5dd5407a31fade65f53246d7f1f2672ebad8ecbd5cef2f55358f20307b80642f2b694bb34bb51a3eeb"
    "f615f9e0dc8157f15adea4fb1187daeaf11141c5f4299bdfebf5da802ffcaa2d2c1dcda0ecba2af2fb95a03a93a60189"
    "508f1d55a3e8759fc12f1589a40be776f941250127a3a4c50cfb3c5272201181c615a479ff73b269f4d0ad427ec9579fe"
    "c714ce46821db1285f3aa6c4ac08c18d209dd1db665c497f24926fb63ffc299236bc12b8b0a8eec7b02fa1bd2a0d163b"
    "52520706a96aeda5b715144ad6f43760ac1b8e64d5513c4eb0a7beb8f1fc45acc92a8f7cee77fee3e3411a94fb81921a"
    "b347a61284d2031899677a0efe11a4fa40a46e53ff3d9e1e333de215eeaab16d8f16885c45f1a11cf28d4fe3d08f58d3"
    "4a0a326bb9bc4374fc5ebf3f8df781630b04d106791397c26a37f891aeb1722b72c3c21789f0753d63d508b2705d62a4b"
    "5671aefae8e902c041dea04bdbf71523a85bbbb3798e162133017d4751665cd1f6f3959dd5d48d7873541b8c0ade5731"
    "e94b8177f6b089"
)

def build_bd_payload(open_id, access_token):
    """BD MajorLogin/GetLoginData payload — হুবহু আগের সফল লজিক"""
    fields = {
        3: str(datetime.now())[:-7],
        4: "free fire", 5: 2, 7: "1.135.4",
        8: "Android OS 14 / API-34 (UP1A.231005.007/E135FXXSEEZE2)",
        9: "Handheld", 10: "airtel", 11: "CarrierDataNetwork",
        12: 1672, 13: 750, 14: "338",
        15: "ARMv7 VFPv3 NEON | 2002 | 8", 16: 3702,
        17: "Mali-G52",
        18: "OpenGL ES 3.2 v1.r38p1-01bet0-mbs2v41_0.6d20ec041e51b2f2d25dfc265586ebe8",
        19: f"Google|{uuid.uuid4()}",
        20: "103.145.112.210", 21: "en",
        22: str(open_id), 23: "4", 24: "Handheld",
        25: "samsung SM-E135F", 26: "BD",
        29: str(access_token), 30: 1,
        41: "airtel", 42: "Cellular",
        57: "7428b253defc164018c604a1ebbfebdf",
        60: 52037, 61: 5355, 62: 3723, 63: 3, 64: 5483,
        65: 52037, 66: 5483, 67: 52037, 73: 1,
        74: "/data/app/com.dts.freefireth-luEmAzOfnaLrcevaINXDzw==/lib/arm64",
        76: 1,
        77: "2005116b63d621a3d42d55a46afff998|/data/app/com.dts.freefireth-luEmAzOfnaLrcevaINXDzw==/base.apk",
        78: 3, 79: 2, 81: "64", 83: "2019121489",
        86: "OpenGLES2", 87: 8191, 88: 4,
        90: "Khulna", 91: "D", 92: 9000, 93: "android",
        94: "KqsHT3Yeqo3RLRl8efNiL3aL/1SHwlSrtK0DwNAqdkNBQz70TeVy+icaIwuR3UK4b65Uf3IG5xBFEv0uu+jQZI+rOYCmNCsXjJT4QcZaYgoaaUGG",
        95: 111107,
        96: '{"cur_rate":null,"support_etc2":false}',
        97: 1, 98: 1, 99: "4", 100: "4",
        102: BD_OB102, 103: 1, 104: 53792,
        106: "https://dl-bs.ggpolarbear.com/live/ABHotUpdates/|https://core-bs.ggpolarbear.com/live/ABHotUpdates/|6a424c8e961f5b2ca2bb70259b5a2685",
        107: "1.d730388340c30660",
        108: BD_OB108,
    }
    return aes_encrypt(build_proto(fields))

def major_login_bd(open_id, access_token):
    encrypted = build_bd_payload(open_id, access_token)
    headers = {
        "User-Agent": UNITY_USER_AGENT, "Accept": "*/*",
        "Accept-Encoding": "deflate, gzip",
        "X-Ga-Sv": str(int(time.time())),
        "Authorization": "Bearer", "X-Ga": "v1 1",
        "ReleaseVersion": OB_VERSION,
        "Content-Type": "application/x-www-form-urlencoded",
        "X-Unity-Version": UNITY_VERSION,
    }
    last = ""
    for attempt in range(3):
        try:
            r = session.post(BD_LOGIN_URL + "/MajorLogin", data=encrypted, headers=headers, verify=False, timeout=15)
            if r.status_code == 200:
                dec = decode_protobuf(strip_prefix(r.content))
                tok = dec.get(8); srv = dec.get(10)
                if isinstance(tok, bytes): tok = tok.decode("utf-8", errors="replace")
                if isinstance(srv, bytes): srv = srv.decode("utf-8", errors="replace")
                if srv and not srv.startswith(("http://", "https://")): srv = "https://" + srv
                if tok and srv:
                    return {"jwt": tok, "client_url": srv, "enc_payload": encrypted}, None
                last = "Missing JWT/client_url (8/10)"
            else:
                last = f"HTTP {r.status_code}: {r.content[:150]!r}"
        except requests.RequestException as e:
            last = f"Request error: {e}"
        print(f"[BD MajorLogin] attempt {attempt+1} failed: {last}")
        time.sleep(1)
    return None, f"BD MajorLogin failed after 3 attempts: {last}"

def get_nickname_bd(jwt_token, client_url, enc_payload):
    headers = {
        "User-Agent": UNITY_USER_AGENT, "Accept": "*/*",
        "Accept-Encoding": "deflate, gzip",
        "X-Ga-Sv": str(int(time.time())),
        "Authorization": f"Bearer {jwt_token}", "X-Ga": "v1 1",
        "ReleaseVersion": OB_VERSION,
        "Content-Type": "application/x-www-form-urlencoded",
        "X-Unity-Version": UNITY_VERSION,
    }
    for p in (enc_payload, aes_encrypt(build_proto({1: 1}))):
        try:
            r = session.post(f"{client_url.rstrip('/')}/GetLoginData", headers=headers, data=p, timeout=15, verify=False)
        except Exception as e:
            print(f"[BD GetLoginData] err: {e}"); continue
        if r.status_code != 200:
            print(f"[BD GetLoginData] HTTP {r.status_code}"); continue
        body = r.content
        for off in (0, 64, 32, 48, 16, 8):
            if off >= len(body): continue
            try: d = decode_protobuf(body[off:])
            except: continue
            n = d.get(4)
            if isinstance(n, bytes):
                nick = _clean_nick(n)
                if nick and len(nick) <= 20: return nick
            elif isinstance(n, str) and n.strip():
                nick = _clean_nick(n.encode("utf-8", errors="ignore"))
                if nick and len(nick) <= 20: return nick
    return None

def full_login_bd(uid, password):
    creds, err = oauth_guest(uid, password)
    if err: return None, err
    oid, tok = creds
    ml, err = major_login_bd(oid, tok)
    if err: return None, err
    resp = build_response(oid, tok, ml["jwt"])
    nick = get_nickname_bd(ml["jwt"], ml["client_url"], ml.get("enc_payload", b""))
    if nick: resp["account_name"] = nick
    return resp, None

# =====================================================================
#  IND — ALADA FUNCTIONS (নতুন জেনারেটরের সফল লজিক)
# =====================================================================
IND_LOGIN_URL = "https://loginbp.ppmainecoonghj.com"
IND_OB102 = bytes.fromhex("4a521717585a5f0848530e170e58110d173a5d0508545c730914076a1507525b436b5a0162")
IND_OB108 = bytes.fromhex(
    "474752450101010071020000b71a36d81e6c85948ec6d11e28c3c95d2cc7b43d33face8e41"
    "6473efe9adb8801e96e4c9a4f6bb2ade2e535afca479cad8d5eb3847b4bbf6b43dde8389"
    "00f3e34874c12603ffbe82b5c8a542aad4900986c4a9c87c8d5beeedacc3ff8ec5a8ea69"
    "a255ef8b4b960acf83bb15750798d9ea59f601bf0a13e7f2724ce926ad3b5db819978e56"
    "e12b2fa8a0966828fe242c62417e287fbe4501148b064a25e47fcb34566f656a732d3290"
    "80a35ff3cf4428699b4d7deaccd2b65a1291fea201e7f14a97ec298c424e45c6655d39f7"
    "8de51bc0b8e62c771bb604ebcab4223536a87c08d368fe8c9a3fb3f3a6f41724a0935ca0"
    "c9a1205be59444197cc269a7a440aa11978a3b0b7cab25795350e721386938c0d9e63b83"
    "0db73a77be5df80a2c9cb4f2f6efac24d86f4c404df729cf985e09e1d4df7e24fcd5003e"
    "8e79367d8e16630b36a2485fae2d42df8b828b573df4b9ed3a1af671e8de6add92041fa6"
    "7a4f7f1ce2c7a1409f9c0e69183c49c4c722806c9822ffd022d4ac4a9b0dd5708c3250"
    "02a05726f96297e8f1e32cce4a3f8bf7b56cb17d02d1e62b2047ffac74adbb7f5cafb118"
    "108b7538a6561b8f87594f5480c9561e7a594cd8f4cb1b8abaa198ee175c7a28e7658d67"
    "fea0c782a1c281d4c7b5a61511d3f80007bda0e61319ced80a150e99dde76be294751198"
    "cb7e065d4a54ddfbc6783d339689a3fedeb3d7ecda364780ed44e9cba0acd48d85e5210c"
    "b7f4cf44ea585def989d43897481a2271fa4f13296bf2944afd810cce29e0bfba569a299"
    "4991e9d9dd0f3ddc34484a3bff4bcdc8ef58e971eb207836ace8d4ae137717792938206e"
    "a07d3f534583cb4b69dfe30d025ece5bf8afb4797628513800098aff10a4a382ae521c38"
    "84149ae45e1d0b977a7b2676ce31eb627033a8a64fd9469e1b6ccadbd9"
)
IND_F94 = "KqsHT5MBY79p5BkHU7gXnLO87Dnz2DCdyFER7oFJSwOmfsO3zITK/+eGJM47v9GpPcyWg/jWyaRFNaZEYntv66Fc2Z3HCaCUDjfSIjgpB1XCUrdC"

def build_ind_payload(open_id, access_token):
    """IND MajorLogin/GetLoginData payload — নতুন জেনারেটরের সফল লজিক
       platform=4 (যেটা ind.py-তে ২০০ এনেছিল)"""
    fields = {
        3: datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
        4: "free fire", 5: 1, 7: "1.135.3",
        8: "Android OS 13 / API-33 (TP1A.220624.014/00WW_3_39R)",
        9: "Handheld", 10: "45412", 11: "WIFI",
        12: 1280, 13: 720, 14: "360",
        15: "ARM64 FP ASIMD AES | 2352 | 8", 16: 5460,
        17: "Mali-G610",
        18: "OpenGL ES 3.2 v1.g18p0-01eac0.b33b817028390e264da1d545106aea44",
        19: f"Google|{uuid.uuid4()}",
        20: "27.56.12.45", 21: "hi",
        22: str(open_id), 23: "4", 24: "Handheld",
        25: "Nokia Nokia G10", 26: "IND",
        29: str(access_token), 30: 1,
        41: "45412", 42: "WIFI",
        57: "7428b253defc164018c604a1ebbfebdf",
        60: 28294, 61: 25314, 62: 2268, 64: 25442,
        65: 28294, 66: 25442, 67: 28294, 70: 4, 73: 1,
        74: "/data/app/~~-mErar03--5K0DUxMgnYfg==/com.garena.game.ffi-sfX3lzLuop7lL8lN15uj4Q==/lib/arm64",
        76: 3,
        77: "c36f629f511d029e451d306176defc22|/data/app/~~-mErar03--5K0DUxMgnYfg==/com.garena.game.ffi-sfX3lzLuop7lL8lN15uj4Q==/base.apk",
        78: 3, 79: 2, 81: "64", 83: "2019121492",
        85: 3, 86: "OpenGLES2", 87: 8191, 88: 4,
        90: "Coimbatore", 91: "TN", 92: 3394, 93: "android",
        94: IND_F94, 95: 2000000,
        96: '{"cur_rate":[30,45,60],"support_etc2":false}',
        97: 1, 98: 1, 99: "4", 100: "4",
        102: b"", 103: 1, 104: 33603, 105: 1,
        106: "https://dl.cdn.freefiremobile.com/live/ABHotUpdates/|https://dl-core.cdn.freefiremobile.com/live/ABHotUpdates/|6a424c8e961f5b2ca2bb70259b5a2685",
        107: "1.4ef81b4991eb0446",
        108: IND_OB108,
    }
    return aes_encrypt(build_proto(fields))

def major_login_ind(open_id, access_token):
    encrypted = build_ind_payload(open_id, access_token)
    headers = {
        "User-Agent": UNITY_USER_AGENT, "Accept": "*/*",
        "Accept-Encoding": "deflate, gzip",
        "X-Ga-Sv": str(int(time.time())),
        "Authorization": "Bearer", "X-Ga": "v1 1",
        "ReleaseVersion": OB_VERSION,
        "Content-Type": "application/x-www-form-urlencoded",
        "X-Unity-Version": UNITY_VERSION,
    }
    last = ""
    for attempt in range(3):
        try:
            r = session.post(IND_LOGIN_URL + "/MajorLogin", data=encrypted, headers=headers, verify=False, timeout=15)
            if r.status_code == 200:
                dec = decode_protobuf(strip_prefix(r.content))
                tok = dec.get(8); srv = dec.get(10)
                if isinstance(tok, bytes): tok = tok.decode("utf-8", errors="replace")
                if isinstance(srv, bytes): srv = srv.decode("utf-8", errors="replace")
                if srv and not srv.startswith(("http://", "https://")): srv = "https://" + srv
                # IND server_url fix
                if srv and ("client.ind.freefiremobile.com" in srv or "ppmainecoonghj.com" in srv):
                    srv = "https://clientbp.freefireind.in"
                if tok and srv:
                    return {"jwt": tok, "client_url": srv, "enc_payload": encrypted}, None
                last = "Missing JWT/client_url (8/10)"
            else:
                last = f"HTTP {r.status_code}: {r.content[:150]!r}"
        except requests.RequestException as e:
            last = f"Request error: {e}"
        print(f"[IND MajorLogin] attempt {attempt+1} failed: {last}")
        time.sleep(1)
    return None, f"IND MajorLogin failed after 3 attempts: {last}"

def get_nickname_ind(jwt_token, client_url, enc_payload):
    headers = {
        "User-Agent": UNITY_USER_AGENT, "Accept": "*/*",
        "Accept-Encoding": "deflate, gzip",
        "X-Ga-Sv": str(int(time.time())),
        "Authorization": f"Bearer {jwt_token}", "X-Ga": "v1 1",
        "ReleaseVersion": OB_VERSION,
        "Content-Type": "application/x-www-form-urlencoded",
        "X-Unity-Version": UNITY_VERSION,
    }
    for p in (enc_payload, aes_encrypt(build_proto({1: 1}))):
        try:
            r = session.post(f"{client_url.rstrip('/')}/GetLoginData", headers=headers, data=p, timeout=15, verify=False)
        except Exception as e:
            print(f"[IND GetLoginData] err: {e}"); continue
        if r.status_code != 200:
            print(f"[IND GetLoginData] HTTP {r.status_code}"); continue
        body = r.content
        for off in (0, 64, 32, 48, 16, 8):
            if off >= len(body): continue
            try: d = decode_protobuf(body[off:])
            except: continue
            n = d.get(4)
            if isinstance(n, bytes):
                nick = _clean_nick(n)
                if nick and len(nick) <= 20: return nick
            elif isinstance(n, str) and n.strip():
                nick = _clean_nick(n.encode("utf-8", errors="ignore"))
                if nick and len(nick) <= 20: return nick
    return None

def full_login_ind(uid, password):
    creds, err = oauth_guest(uid, password)
    if err: return None, err
    oid, tok = creds
    ml, err = major_login_ind(oid, tok)
    if err: return None, err
    resp = build_response(oid, tok, ml["jwt"])
    nick = get_nickname_ind(ml["jwt"], ml["client_url"], ml.get("enc_payload", b""))
    if nick: resp["account_name"] = nick
    return resp, None

# =====================================================================
#  DISPATCHER (region ট্যাগ অনুযায়ী আলাদা ফাংশন)
# =====================================================================
def full_login(uid, password, region="BD"):
    reg = (region or "BD").strip().upper()
    if reg in ("IND", "IN"):
        return full_login_ind(uid, password)
    return full_login_bd(uid, password)

# =====================================================================
#  ROUTES
# =====================================================================
@app.route('/token', methods=['GET'])
@app.route('/login', methods=['GET'])
def route_login():
    uid = request.args.get('uid')
    password = request.args.get('password')
    region = request.args.get('region', 'BD')
    if not uid or not password:
        return _jsonify({"status": "failed", "message": "Missing uid or password"}, 400)
    result, err = full_login(uid, password, region)
    if err: return _jsonify({"status": "failed", "message": err}, 400)
    return _jsonify(result)

@app.route('/access-jwt', methods=['GET'])
def route_access_jwt():
    access_token = request.args.get('access_token')
    open_id = request.args.get('open_id')
    region = request.args.get('region', 'BD')
    if not access_token: return _jsonify({"status": "failed", "message": "Missing access_token"}, 400)
    if not open_id: return _jsonify({"status": "failed", "message": "Missing open_id"}, 400)
    reg = (region or "BD").strip().upper()
    if reg in ("IND", "IN"):
        ml, err = major_login_ind(open_id, access_token)
        if err: return _jsonify({"status": "failed", "message": err}, 400)
        resp = build_response(open_id, access_token, ml["jwt"])
        nick = get_nickname_ind(ml["jwt"], ml["client_url"], ml.get("enc_payload", b""))
    else:
        ml, err = major_login_bd(open_id, access_token)
        if err: return _jsonify({"status": "failed", "message": err}, 400)
        resp = build_response(open_id, access_token, ml["jwt"])
        nick = get_nickname_bd(ml["jwt"], ml["client_url"], ml.get("enc_payload", b""))
    if nick: resp["account_name"] = nick
    return _jsonify(resp)

@app.route('/version', methods=['GET'])
def route_version():
    return _jsonify({"ob_version": OB_VERSION, "regions": ["BD", "IND"]})

@app.route('/', methods=['GET'])
@app.route('/health', methods=['GET'])
def route_health():
    return _jsonify({"status": "ok", "ob_version": OB_VERSION, "regions": ["BD", "IND"], "jwt_decode": HAS_JWT})

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=1080, debug=False)