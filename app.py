import re
import uuid
import time
from datetime import datetime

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

# ---------- HTTP Session ----------
session = requests.Session()
adapter = requests.adapters.HTTPAdapter(
    pool_connections=100, pool_maxsize=100, max_retries=0, pool_block=False
)
session.mount('https://', adapter)
session.mount('http://', adapter)

# ---------- AES Keys ----------
AES_KEY = b'4>!?DMF*4U+:T$.4'
AES_IV  = b'tru1*eN!tIC.b}j~'

# ---------- REGION CONFIG ----------
OB_VERSION = "OB56"
UNITY_VERSION = "2018.4.12f1"
UNITY_USER_AGENT = f"UnityPlayer/{UNITY_VERSION} (UnityWebRequest/1.0, libcurl/8.5.0-DEV)"

# BD blocks (unchanged)
_OB56_102_BD = bytes.fromhex(
    "4a521717585a5f0848530e170e58110d173a5d0508545c730914076a1507525b436b5a0162"
)
_OB56_108_BD = bytes.fromhex(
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

# IND blocks (from new generator)
_OB56_102_IND = bytes.fromhex(
    "4a521717585a5f0848530e170e58110d173a5d0508545c730914076a1507525b436b5a0162"
)
_OB56_108_IND = bytes.fromhex(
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

FIELD_94_IND = "KqsHT5MBY79p5BkHU7gXnLO87Dnz2DCdyFER7oFJSwOmfsO3zITK/+eGJM47v9GpPcyWg/jWyaRFNaZEYntv66Fc2Z3HCaCUDjfSIjgpB1XCUrdC"

REGIONS = {
    "BD": {
        "login_url": "https://loginbp.ppmainecoonghj.com",
        "client_version": "1.135.4",
        "client_version_code": "2019121489",
        "region_code": "BD",
        "carrier": "airtel",
        "city": "Khulna",
        "state": "D",
        "ip": "103.145.112.210",
        "lib_path": "/data/app/com.dts.freefireth-luEmAzOfnaLrcevaINXDzw==/lib/arm64",
        "apk_path": "2005116b63d621a3d42d55a46afff998|/data/app/com.dts.freefireth-luEmAzOfnaLrcevaINXDzw==/base.apk",
        "hot_update": "https://dl-bs.ggpolarbear.com/live/ABHotUpdates/|https://core-bs.ggpolarbear.com/live/ABHotUpdates/|6a424c8e961f5b2ca2bb70259b5a2685",
        "sign": "1.d730388340c30660",
        "field_102": _OB56_102_BD,
        "field_108": _OB56_108_BD,
        "field_94": "KqsHT3Yeqo3RLRl8efNiL3aL/1SHwlSrtK0DwNAqdkNBQz70TeVy+icaIwuR3UK4b65Uf3IG5xBFEv0uu+jQZI+rOYCmNCsXjJT4QcZaYgoaaUGG",
        "device": "samsung SM-E135F",
        "android_full": "Android OS 14 / API-34 (UP1A.231005.007/E135FXXSEEZE2)",
        "cpu": "ARMv7 VFPv3 NEON | 2002 | 8",
        "ram": 3702,
        "gpu": "Mali-G52",
        "gpu_full": "OpenGL ES 3.2 v1.r38p1-01bet0-mbs2v41_0.6d20ec041e51b2f2d25dfc265586ebe8",
        "screen_w": 1672,
        "screen_h": 750,
        "dpi": "338",
        "field_60": 52037, "field_61": 5355, "field_62": 3723, "field_64": 5483,
        "field_95": 111107, "field_104": 53792,
        "field_96": '{"cur_rate":null,"support_etc2":false}',
        "field_92": 9000,
    },
    "IND": {
        "login_url": "https://loginbp.freefireind.in",
        "client_version": "1.135.3",
        "client_version_code": "2019121492",
        "region_code": "IND",
        "carrier": "45412",
        "city": "Coimbatore",
        "state": "TN",
        "ip": "27.56.12.45",
        "lib_path": "/data/app/~~-mErar03--5K0DUxMgnYfg==/com.garena.game.ffi-sfX3lzLuop7lL8lN15uj4Q==/lib/arm64",
        "apk_path": "c36f629f511d029e451d306176defc22|/data/app/~~-mErar03--5K0DUxMgnYfg==/com.garena.game.ffi-sfX3lzLuop7lL8lN15uj4Q==/base.apk",
        "hot_update": "https://dl.cdn.freefiremobile.com/live/ABHotUpdates/|https://dl-core.cdn.freefiremobile.com/live/ABHotUpdates/|6a424c8e961f5b2ca2bb70259b5a2685",
        "sign": "1.4ef81b4991eb0446",
        "field_102": _OB56_102_IND,
        "field_108": _OB56_108_IND,
        "field_94": FIELD_94_IND,
        "device": "Nokia Nokia G10",
        "android_full": "Android OS 13 / API-33 (TP1A.220624.014/00WW_3_39R)",
        "cpu": "ARM64 FP ASIMD AES | 2352 | 8",
        "ram": 5460,
        "gpu": "Mali-G610",
        "gpu_full": "OpenGL ES 3.2 v1.g18p0-01eac0.b33b817028390e264da1d545106aea44",
        "screen_w": 1280,
        "screen_h": 720,
        "dpi": "360",
        "field_60": 28294, "field_61": 25314, "field_62": 2268, "field_64": 25442,
        "field_95": 2000000, "field_104": 33603,
        "field_96": '{"cur_rate":[30,45,60],"support_etc2":false}',
        "field_92": 3394,
    },
}

# ---------- Protobuf Helpers ----------
def encode_varint(value):
    out = []
    while True:
        b = value & 0x7F
        value >>= 7
        if value:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)

def build_payload_from_dict(fields_dict):
    payload = b''
    for key, value in sorted(fields_dict.items()):
        field_num = int(key)
        if isinstance(value, bool):
            payload += encode_varint((field_num << 3) | 0) + encode_varint(1 if value else 0)
        elif isinstance(value, int):
            payload += encode_varint((field_num << 3) | 0) + encode_varint(value)
        elif isinstance(value, str):
            data = value.encode('utf-8')
            payload += encode_varint((field_num << 3) | 2) + encode_varint(len(data)) + data
        elif isinstance(value, bytes):
            payload += encode_varint((field_num << 3) | 2) + encode_varint(len(value)) + value
        elif isinstance(value, dict):
            sub = build_payload_from_dict(value)
            payload += encode_varint((field_num << 3) | 2) + encode_varint(len(sub)) + sub
        else:
            raise TypeError(f"Unsupported type for field {field_num}")
    return payload

def decode_protobuf(data, depth=0):
    pos = 0
    length = len(data)
    fields = {}
    while pos < length:
        key, pos = _DecodeVarint(data, pos)
        if key == 0:
            raise ValueError("Invalid tag 0")
        field_number = key >> 3
        wire_type = key & 7
        if wire_type == 0:
            value, pos = _DecodeVarint(data, pos)
        elif wire_type == 2:
            size, pos = _DecodeVarint32(data, pos)
            if pos + size > length:
                raise ValueError("Bad length")
            raw = data[pos:pos + size]
            pos += size
            value = raw
        elif wire_type == 5:
            if pos + 4 > length:
                raise ValueError("Short 32")
            value = int.from_bytes(data[pos:pos + 4], 'little')
            pos += 4
        elif wire_type == 1:
            if pos + 8 > length:
                raise ValueError("Short 64")
            value = int.from_bytes(data[pos:pos + 8], 'little')
            pos += 8
        else:
            raise ValueError(f"Unsupported wire type {wire_type}")
        if field_number in fields:
            if not isinstance(fields[field_number], list):
                fields[field_number] = [fields[field_number]]
            fields[field_number].append(value)
        else:
            fields[field_number] = value
    return fields

def build_major_login_payload(open_id, access_token, region="BD"):
    reg = region.upper()
    cfg = REGIONS.get(reg, REGIONS["BD"])
    is_ind = reg in ("IND", "IN")

    if is_ind:
        fields = {
            3: datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
            4: "free fire",
            5: 1,
            7: cfg["client_version"],
            8: cfg["android_full"],
            9: "Handheld",
            10: cfg["carrier"],
            11: "WIFI",
            12: cfg["screen_w"],
            13: cfg["screen_h"],
            14: cfg["dpi"],
            15: cfg["cpu"],
            16: cfg["ram"],
            17: cfg["gpu"],
            18: cfg["gpu_full"],
            19: f"Google|{uuid.uuid4()}",
            20: cfg["ip"],
            21: "hi",
            22: str(open_id),
            23: "4",
            24: "Handheld",
            25: cfg["device"],
            26: cfg["region_code"],
            29: str(access_token),
            30: 1,
            41: cfg["carrier"],
            42: "WIFI",
            57: "7428b253defc164018c604a1ebbfebdf",
            60: cfg["field_60"],
            61: cfg["field_61"],
            62: cfg["field_62"],
            64: cfg["field_64"],
            65: cfg["field_60"],
            66: cfg["field_64"],
            67: cfg["field_60"],
            70: 4,
            73: 1,
            74: cfg["lib_path"],
            76: 3,
            77: cfg["apk_path"],
            78: 3,
            79: 2,
            81: "64",
            83: cfg["client_version_code"],
            85: 3,
            86: "OpenGLES2",
            87: 8191,
            88: 4,
            90: cfg["city"],
            91: cfg["state"],
            92: cfg["field_92"],
            93: "android",
            94: cfg["field_94"],
            95: cfg["field_95"],
            96: cfg["field_96"],
            97: 1,
            98: 1,
            99: "4",
            100: "4",
            102: b"",
            103: 1,
            104: cfg["field_104"],
            105: 1,
            106: cfg["hot_update"],
            107: cfg["sign"],
            108: cfg["field_108"],
        }
    else:
        fields = {
            3: str(datetime.now())[:-7],
            4: "free fire",
            5: 2,
            7: cfg["client_version"],
            8: cfg["android_full"],
            9: "Handheld",
            10: cfg["carrier"],
            11: "CarrierDataNetwork",
            12: cfg["screen_w"],
            13: cfg["screen_h"],
            14: cfg["dpi"],
            15: cfg["cpu"],
            16: cfg["ram"],
            17: cfg["gpu"],
            18: cfg["gpu_full"],
            19: f"Google|{uuid.uuid4()}",
            20: cfg["ip"],
            21: "en",
            22: str(open_id),
            23: "4",
            24: "Handheld",
            25: cfg["device"],
            26: cfg["region_code"],
            29: str(access_token),
            30: 1,
            41: cfg["carrier"],
            42: "Cellular",
            57: "7428b253defc164018c604a1ebbfebdf",
            60: cfg["field_60"],
            61: cfg["field_61"],
            62: cfg["field_62"],
            63: 3,
            64: cfg["field_64"],
            65: cfg["field_60"],
            66: cfg["field_64"],
            67: cfg["field_60"],
            73: 1,
            74: cfg["lib_path"],
            76: 1,
            77: cfg["apk_path"],
            78: 3,
            79: 2,
            81: "64",
            83: cfg["client_version_code"],
            86: "OpenGLES2",
            87: 8191,
            88: 4,
            90: cfg["city"],
            91: cfg["state"],
            92: cfg["field_92"],
            93: "android",
            94: cfg["field_94"],
            95: cfg["field_95"],
            96: cfg["field_96"],
            97: 1,
            98: 1,
            99: "4",
            100: "4",
            102: cfg["field_102"],
            103: 1,
            104: cfg["field_104"],
            106: cfg["hot_update"],
            107: cfg["sign"],
            108: cfg["field_108"],
        }
    return build_payload_from_dict(fields)

def encrypt_message(plaintext: bytes) -> bytes:
    cipher = AES.new(AES_KEY, AES.MODE_CBC, AES_IV)
    return cipher.encrypt(pad(plaintext, AES.block_size))

def strip_major_login_prefix(body: bytes) -> bytes:
    if len(body) <= 64:
        return body
    try:
        d0 = decode_protobuf(body)
        if 8 in d0:
            return body
    except Exception:
        pass
    try:
        d64 = decode_protobuf(body[64:])
        if 8 in d64:
            return body[64:]
    except Exception:
        pass
    return body[64:]

def _clean_nickname(raw: bytes) -> str:
    if not raw:
        return ""
    try:
        s = raw.decode("utf-8")
    except UnicodeDecodeError:
        s = raw.decode("latin1", errors="ignore")
    s = "".join(ch for ch in s if ch.isprintable() and ord(ch) >= 32).strip()
    return s

# ---------- OAuth ----------
OAUTH_HEADERS = {
    "User-Agent": "GarenaMSDK/5.5.0P1(SM-G998B;Android 13;en-US;USA;)",
    "Content-Type": "application/x-www-form-urlencoded",
    "Accept-Encoding": "gzip, deflate, br",
    "Connection": "close"
}
OAUTH_PAYLOAD_TEMPLATE = {
    "response_type": "token",
    "client_type": "2",
    "client_secret": "2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3",
    "client_id": "100067"
}

def oauth_guest(uid: str, password: str):
    payload = OAUTH_PAYLOAD_TEMPLATE.copy()
    payload["uid"] = uid
    payload["password"] = password
    try:
        r = session.post(
            "https://100067.connect.garena.com/oauth/guest/token/grant",
            data=payload, headers=OAUTH_HEADERS, timeout=10
        )
    except requests.RequestException as e:
        return None, f"OAuth request error: {e}"

    if r.status_code != 200:
        return None, f"OAuth HTTP {r.status_code}: {r.text[:200]}"
    try:
        j = r.json()
    except ValueError:
        return None, "OAuth invalid JSON"

    open_id = j.get("open_id")
    access_token = j.get("access_token")
    if not open_id or not access_token:
        return None, f"OAuth missing fields: keys={list(j.keys())}"
    return (open_id, access_token), None

# ---------- MajorLogin ----------
def major_login(open_id: str, access_token: str, region: str = "BD"):
    if not access_token or not access_token.strip():
        return None, "Missing access_token for MajorLogin"

    reg = (region or "BD").upper()
    cfg = REGIONS.get(reg, REGIONS["BD"])
    plain = build_major_login_payload(open_id, access_token, reg)
    encrypted = encrypt_message(plain)

    headers = {
        "User-Agent": UNITY_USER_AGENT,
        "Accept": "*/*",
        "Accept-Encoding": "deflate, gzip",
        "X-Ga-Sv": str(int(time.time())),
        "Authorization": "Bearer",
        "X-Ga": "v1 1",
        "ReleaseVersion": OB_VERSION,
        "Content-Type": "application/x-www-form-urlencoded",
        "X-Unity-Version": UNITY_VERSION,
    }

    url = cfg["login_url"].rstrip('/') + "/MajorLogin"
    last_error = ""

    for attempt in range(3):
        try:
            r = session.post(url, data=encrypted, headers=headers, verify=False, timeout=15)
            if r.status_code == 200:
                body = strip_major_login_prefix(r.content)
                decoded = decode_protobuf(body)

                token = decoded.get(8)
                if isinstance(token, bytes):
                    token = token.decode('utf-8', errors='replace')
                client_url = decoded.get(10)
                if isinstance(client_url, bytes):
                    client_url = client_url.decode('utf-8', errors='replace')
                if client_url and not client_url.startswith(('http://', 'https://')):
                    client_url = 'https://' + client_url

                # IND server_url fix
                if reg == "IND" and client_url:
                    if "client.ind.freefiremobile.com" in client_url or "ppmainecoonghj.com" in client_url:
                        client_url = "https://clientbp.freefireind.in"

                if token and client_url:
                    return {"jwt": token, "client_url": client_url, "enc_payload": encrypted}, None
                else:
                    last_error = "Missing JWT or client URL (Field 8/10)"
            else:
                last_error = f"HTTP {r.status_code}: {r.content[:150]!r}"
        except requests.RequestException as e:
            last_error = f"Request error: {e}"

        print(f"[!] MajorLogin Attempt {attempt+1} failed: {last_error}")
        time.sleep(1)

    return None, f"MajorLogin failed after 3 attempts: {last_error}"

# ---------- Nickname via GetLoginData ----------
def get_nickname(jwt_token: str, client_url: str, enc_payload: bytes, region: str = "BD"):
    headers = {
        "User-Agent": UNITY_USER_AGENT,
        "Accept": "*/*",
        "Accept-Encoding": "deflate, gzip",
        "X-Ga-Sv": str(int(time.time())),
        "Authorization": f"Bearer {jwt_token}",
        "X-Ga": "v1 1",
        "ReleaseVersion": OB_VERSION,
        "Content-Type": "application/x-www-form-urlencoded",
        "X-Unity-Version": UNITY_VERSION,
    }

    payloads_to_try = []
    if enc_payload:
        payloads_to_try.append(enc_payload)
    # GetLoginData variant: field 99="0", 103=1
    reg = (region or "BD").upper()
    cfg = REGIONS.get(reg, REGIONS["BD"])
    ld_fields = {
        3: datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
        4: "free fire", 5: 1, 7: cfg["client_version"],
        8: cfg["android_full"], 9: "Handheld", 10: cfg["carrier"],
        11: "WIFI" if reg == "IND" else "CarrierDataNetwork",
        12: cfg["screen_w"], 13: cfg["screen_h"], 14: cfg["dpi"],
        15: cfg["cpu"], 16: cfg["ram"], 17: cfg["gpu"], 18: cfg["gpu_full"],
        19: f"Google|{uuid.uuid4()}", 20: cfg["ip"], 21: "hi" if reg == "IND" else "en",
        23: "4", 24: "Handheld", 25: cfg["device"], 26: cfg["region_code"],
        30: 1, 41: cfg["carrier"], 42: "WIFI" if reg == "IND" else "Cellular",
        57: "7428b253defc164018c604a1ebbfebdf",
        60: cfg["field_60"], 61: cfg["field_61"], 62: cfg["field_62"],
        64: cfg["field_64"], 65: cfg["field_60"], 66: cfg["field_64"], 67: cfg["field_60"],
        70: 4, 73: 1, 74: cfg["lib_path"], 76: 3 if reg == "IND" else 1,
        77: cfg["apk_path"], 78: 3, 79: 2, 81: "64",
        83: cfg["client_version_code"], 85: 3, 86: "OpenGLES2",
        87: 8191, 88: 4, 90: cfg["city"], 91: cfg["state"],
        92: cfg["field_92"], 93: "android", 94: cfg["field_94"],
        95: cfg["field_95"], 96: cfg["field_96"], 97: 1, 98: 1,
        99: "0", 100: "4", 102: b"" if reg == "IND" else cfg["field_102"],
        103: 1, 104: cfg["field_104"], 105: 1,
        106: cfg["hot_update"], 107: cfg["sign"], 108: cfg["field_108"],
    }
    payloads_to_try.append(encrypt_message(build_payload_from_dict(ld_fields)))

    for p in payloads_to_try:
        try:
            r = session.post(
                f"{client_url.rstrip('/')}/GetLoginData",
                headers=headers, data=p, timeout=15, verify=False
            )
        except Exception as e:
            print(f"[!] GetLoginData error: {e}")
            continue

        if r.status_code != 200:
            print(f"[!] GetLoginData HTTP {r.status_code}")
            continue

        body = r.content
        for off in (0, 64, 32, 48, 16, 8):
            if off >= len(body):
                continue
            try:
                d = decode_protobuf(body[off:])
            except Exception:
                continue

            nick_raw = d.get(4)
            if isinstance(nick_raw, bytes):
                nick = _clean_nickname(nick_raw)
                if nick and len(nick) <= 20:
                    return nick
            elif isinstance(nick_raw, str) and nick_raw.strip():
                nick = _clean_nickname(nick_raw.encode("utf-8", errors="ignore"))
                if nick and len(nick) <= 20:
                    return nick
    return None

# ---------- JWT & Response ----------
def decode_jwt(token: str) -> dict:
    if not token:
        return {}
    if HAS_JWT:
        try:
            return pyjwt.decode(token, options={"verify_signature": False})
        except Exception:
            pass
    try:
        import base64, json as _json
        parts = token.split('.')
        if len(parts) >= 2:
            padded = parts[1] + '=' * (-len(parts[1]) % 4)
            return _json.loads(base64.urlsafe_b64decode(padded).decode('utf-8'))
    except Exception:
        pass
    return {}

def _build_response(open_id, access_token, jwt_token):
    decoded = decode_jwt(jwt_token)
    platform_raw = decoded.get("external_type")
    try:
        platform = int(platform_raw) if platform_raw is not None else None
    except (TypeError, ValueError):
        platform = platform_raw

    return {
        "account_id": decoded.get("account_id"),
        "account_name": decoded.get("nickname"),
        "open_id": open_id,
        "access_token": access_token,
        "platform": platform,
        "region": decoded.get("lock_region"),
        "status": "success",
        "token": jwt_token,
    }

def full_login(uid: str, password: str, region: str = "BD"):
    reg = (region or "BD").upper()
    creds, err = oauth_guest(uid, password)
    if err:
        return None, err
    open_id, access_token = creds
    ml, err = major_login(open_id, access_token, reg)
    if err:
        return None, err

    resp = _build_response(open_id, access_token, ml["jwt"])

    nick = get_nickname(ml["jwt"], ml["client_url"], ml.get("enc_payload", b""), reg)
    if nick:
        resp["account_name"] = nick

    return resp, None

# ---------- Routes ----------
@app.route('/token', methods=['GET'])
@app.route('/login', methods=['GET'])
def route_login():
    uid = request.args.get('uid')
    password = request.args.get('password')
    region = request.args.get('region', 'BD')
    if not uid or not password:
        return _jsonify({"status": "failed", "message": "Missing uid or password"}, 400)
    result, err = full_login(uid, password, region)
    if err:
        return _jsonify({"status": "failed", "message": err}, 400)
    return _jsonify(result)

@app.route('/access-jwt', methods=['GET'])
def route_access_jwt():
    access_token = request.args.get('access_token')
    open_id = request.args.get('open_id')
    region = request.args.get('region', 'BD')
    if not access_token:
        return _jsonify({"status": "failed", "message": "Missing access_token"}, 400)
    if not open_id:
        return _jsonify({"status": "failed", "message": "Missing open_id"}, 400)
    ml, err = major_login(open_id, access_token, region)
    if err:
        return _jsonify({"status": "failed", "message": err}, 400)

    resp = _build_response(open_id, access_token, ml["jwt"])

    nick = get_nickname(ml["jwt"], ml["client_url"], ml.get("enc_payload", b""), region)
    if nick:
        resp["account_name"] = nick

    return _jsonify(resp)

@app.route('/version', methods=['GET'])
def route_version():
    return _jsonify({"ob_version": OB_VERSION, "regions": list(REGIONS.keys())})

@app.route('/', methods=['GET'])
@app.route('/health', methods=['GET'])
def route_health():
    return _jsonify({"status": "ok", "ob_version": OB_VERSION, "regions": list(REGIONS.keys()), "jwt_decode": HAS_JWT})

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=1080, debug=False)