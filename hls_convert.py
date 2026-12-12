import os
import json
import time
import base64
import hashlib
import shutil
import subprocess
from urllib.parse import quote
import requests
import boto3
from botocore.config import Config
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

SUPABASE_URL = os.environ["SUPABASE_URL"].rstrip("/")
SUPABASE_SERVICE_KEY = os.environ["SUPABASE_SERVICE_KEY"]
BOT_MASTER_KEY = os.environ["BOT_MASTER_KEY"]
APP_SECRET = os.environ.get("APP_SECRET", "").strip()
TG_BOT_TOKEN = os.environ["TG_BOT_TOKEN"]
BOT_WEBHOOK_URL = os.environ.get("BOT_WEBHOOK_URL", "").strip().rstrip("/")

SRC_B2_ID = os.environ["SRC_B2_ID"].strip().lower()
DST_B2_ID = os.environ["DST_B2_ID"].strip().lower()
FILE_KEY = os.environ["FILE_KEY"].strip().lstrip("/")
TG_CHAT_ID = os.environ["TG_CHAT_ID"].strip()
TG_MSG_ID = os.environ.get("TG_MSG_ID", "").strip()
AUTO_MODE = os.environ.get("AUTO_MODE", "0").strip() == "1"

BUCKET_LIMIT_BYTES = 10.0 * (1024 ** 3)
BUCKET_SAFE_BYTES = 9.85 * (1024 ** 3)

HLS_SEG_SECONDS = 6

PROFILES = [
    {"name": "1080p",           "max_w": 1920, "max_h": 1080, "min_long": 1600, "min_short": 960, "v_bitrate": "1600k", "bw": 1750000},
    {"name": "720p",            "max_w": 1280, "max_h": 720,  "min_long": 1100, "min_short": 650, "v_bitrate": "950k",  "bw": 1060000},
    {"name": "480p",            "max_w": 854,  "max_h": 480,  "min_long": 640,  "min_short": 420, "v_bitrate": "450k",  "bw": 520000},
    {"name": "Data_Saver_360p", "max_w": 640,  "max_h": 360,  "min_long": 0,    "min_short": 0,   "v_bitrate": "300k",  "bw": 375000},
]

DOLBY_CODECS = ("ac3", "eac3", "truehd", "dts")
TS_COPY_AUDIO_CODECS = ("aac", "ac3", "eac3", "mp3", "mp2")

LANG_MAP = {
    "tel": "Telugu", "te": "Telugu", "telugu": "Telugu",
    "hin": "Hindi", "hi": "Hindi", "hindi": "Hindi",
    "tam": "Tamil", "ta": "Tamil", "tamil": "Tamil",
    "eng": "English", "en": "English", "english": "English",
    "mal": "Malayalam", "ml": "Malayalam", "malayalam": "Malayalam",
    "kan": "Kannada", "kn": "Kannada", "kannada": "Kannada",
    "ben": "Bengali", "bn": "Bengali", "bengali": "Bengali",
    "mar": "Marathi", "mr": "Marathi", "marathi": "Marathi",
    "jpn": "Japanese", "ja": "Japanese", "japanese": "Japanese",
    "kor": "Korean", "ko": "Korean", "korean": "Korean",
}

SPINNER_FRAMES = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"]
_spin_idx = 0


def next_spinner():
    global _spin_idx
    ch = SPINNER_FRAMES[_spin_idx % len(SPINNER_FRAMES)]
    _spin_idx += 1
    return ch


def make_bar(pct, length=10):
    pct = max(0, min(100, int(pct)))
    filled = int(round((pct / 100.0) * length))
    return "▰" * filled + "▱" * (length - filled)


def fmt_mb(b):
    return f"{b / (1024 * 1024):.1f} MB"


def double_bitrate(br_str):
    s = str(br_str).strip().lower()
    if s.endswith("k") and s[:-1].isdigit():
        return f"{int(s[:-1]) * 2}k"
    return br_str


def send_tg(text):
    try:
        r = requests.post(
            f"https://api.telegram.org/bot{TG_BOT_TOKEN}/sendMessage",
            json={"chat_id": TG_CHAT_ID, "text": text, "parse_mode": "HTML", "disable_web_page_preview": True},
            timeout=15,
        )
        if r.status_code == 200:
            return r.json().get("result", {}).get("message_id")
    except Exception as e:
        print("TG notify error:", e)
    return None


def edit_tg(msg_id, text):
    if not msg_id:
        return send_tg(text)
    try:
        r = requests.post(
            f"https://api.telegram.org/bot{TG_BOT_TOKEN}/editMessageText",
            json={
                "chat_id": TG_CHAT_ID,
                "message_id": int(msg_id),
                "text": text,
                "parse_mode": "HTML",
                "disable_web_page_preview": True,
            },
            timeout=15,
        )
        if r.status_code == 429:
            return msg_id
        if r.status_code != 200:
            if "message is not modified" in r.text:
                return msg_id
            return send_tg(text)
    except Exception as e:
        print("TG edit error:", e)
    return msg_id


def decrypt_vault_text(packed):
    if not packed or not BOT_MASTER_KEY:
        return packed or ""
    s = str(packed)
    if ":" not in s:
        return s
    iv_b64, ct_b64 = s.split(":", 1)
    try:
        key = hashlib.sha256(BOT_MASTER_KEY.encode("utf-8")).digest()
        iv = base64.b64decode(iv_b64)
        ct = base64.b64decode(ct_b64)
        pt = AESGCM(key).decrypt(iv, ct, None)
        return pt.decode("utf-8")
    except Exception:
        return s


def sb_headers(service_key=None):
    k = service_key or SUPABASE_SERVICE_KEY
    return {
        "apikey": k,
        "Authorization": f"Bearer {k}",
        "Content-Type": "application/json",
    }


def get_all_supabase_stores():
    stores = [{"url": SUPABASE_URL, "key": SUPABASE_SERVICE_KEY}]
    try:
        r = requests.get(
            f"{SUPABASE_URL}/rest/v1/sb_accounts?select=project_url,service_key_enc&is_main=eq.false",
            headers=sb_headers(),
            timeout=15,
        )
        if r.ok:
            for row in r.json() or []:
                u = (row.get("project_url") or "").strip().rstrip("/")
                k = decrypt_vault_text(row.get("service_key_enc"))
                if u and k:
                    stores.append({"url": u, "key": k})
    except Exception as e:
        print("Child SB lookup warning:", e)
    return stores


def detect_audio_badge(audio_tracks, file_key=""):
    has_atmos = False
    has_dolby = False

    for t in audio_tracks or []:
        codec = (t.get("codec") or "").lower()
        label = (t.get("label") or "").lower()
        channels = int(t.get("channels") or 0)
        if "atmos" in label or codec == "truehd":
            has_atmos = True
        elif codec in ("ac3", "eac3", "dts") or channels >= 6 or "5.1" in label or "dolby" in label:
            has_dolby = True

    if not has_atmos and not has_dolby and file_key:
        fk = file_key.lower()
        if "atmos" in fk or "truehd" in fk:
            has_atmos = True
        elif any(k in fk for k in ("ddp", "eac3", "ac3", "dolby", "dts", "5.1", "7.1")):
            has_dolby = True

    if has_atmos:
        return "Dolby Atmos Audio"
    if has_dolby:
        return "Dolby 5.1 Audio"
    return None


def update_media_records_with_hls(old_b2_id, old_file_key, new_stream_id, dst_bucket_name, hls_size, audio_badge=None):
    old_full = f"{old_b2_id}/{old_file_key}"
    candidates = [old_full, old_file_key]
    updated_hits = []
    stores = get_all_supabase_stores()

    for st in stores:
        for table in ("movies", "episodes"):
            for col in ("stream_url_1", "stream_url_2"):
                for cand in candidates:
                    try:
                        q_url = f"{st['url']}/rest/v1/{table}?select=id,{col}&{col}=eq.{quote(cand)}"
                        res = requests.get(q_url, headers=sb_headers(st["key"]), timeout=15)
                        if res.ok:
                            rows = res.json() or []
                            if rows:
                                patch_url = f"{st['url']}/rest/v1/{table}?{col}=eq.{quote(cand)}"
                                row_patch = {col: new_stream_id}
                                if audio_badge:
                                    row_patch["audio_badge"] = audio_badge
                                p_res = requests.patch(
                                    patch_url,
                                    headers=sb_headers(st["key"]),
                                    json=row_patch,
                                    timeout=15,
                                )
                                if p_res.ok:
                                    updated_hits.append(f"{table}.{col} ({len(rows)})")
                    except Exception as e:
                        print(f"DB update warning ({table}.{col}):", e)

        try:
            hls_rel = new_stream_id.split("/", 1)[1] if "/" in new_stream_id else new_stream_id
            dst_id = new_stream_id.split("/", 1)[0]
            requests.post(
                f"{st['url']}/rest/v1/b2_permanent_files?on_conflict=b2_id,file_name",
                headers={**sb_headers(st["key"]), "Prefer": "resolution=merge-duplicates"},
                json=[{
                    "b2_id": dst_id,
                    "bucket_name": dst_bucket_name,
                    "file_name": hls_rel,
                    "stream_id": new_stream_id,
                    "file_size": hls_size,
                }],
                timeout=15,
            )
        except Exception as e:
            print("Permanent file record warning:", e)

    return ", ".join(dict.fromkeys(updated_hits)) if updated_hits else "No matching row (ready to paste)"


def notify_bot_hls_done(payload):
    if not BOT_WEBHOOK_URL or not BOT_MASTER_KEY:
        return
    try:
        requests.post(
            f"{BOT_WEBHOOK_URL}/hls-complete",
            headers={"X-Bot-Secret": BOT_MASTER_KEY, "Content-Type": "application/json"},
            json=payload,
            timeout=15,
        )
    except Exception as e:
        print("Bot callback warning:", e)


def get_active_worker_url():
    env_url = os.environ.get("STREAM_WORKER_URL", "").strip().rstrip("/")
    if env_url:
        return env_url
    try:
        r = requests.get(
            f"{SUPABASE_URL}/rest/v1/cf_accounts?select=stream_url,is_active&order=is_active.desc,created_at.asc&limit=5",
            headers=sb_headers(),
            timeout=15,
        )
        r.raise_for_status()
        for row in r.json() or []:
            u = (row.get("stream_url") or "").strip().rstrip("/")
            if u:
                return u
    except Exception as e:
        print("Active CF URL lookup warning:", e)
    return ""


def get_b2_s3_endpoint(key_id, app_key):
    auth_str = base64.b64encode(f"{key_id}:{app_key}".encode("utf-8")).decode("utf-8")
    r = requests.get(
        "https://api.backblazeb2.com/b2api/v2/b2_authorize_account",
        headers={"Authorization": f"Basic {auth_str}"},
        timeout=20,
    )
    if r.status_code != 200:
        raise RuntimeError(f"B2 Auth failed ({r.status_code}): {r.text}")
    s3_url = (r.json().get("s3ApiUrl") or "").strip()
    if not s3_url:
        raise RuntimeError("B2 authorize response missing s3ApiUrl")
    return s3_url


def get_b2_account(b2_id):
    r = requests.get(
        f"{SUPABASE_URL}/rest/v1/b2_accounts?id=eq.{quote(b2_id)}&select=*&limit=1",
        headers=sb_headers(),
        timeout=15,
    )
    r.raise_for_status()
    rows = r.json()
    if not rows:
        raise ValueError(f"B2 account not found: {b2_id}")
    row = rows[0]
    key_id = decrypt_vault_text(row.get("key_id"))
    app_key = decrypt_vault_text(row.get("app_key"))
    bucket_name = decrypt_vault_text(row.get("bucket_name"))
    endpoint = get_b2_s3_endpoint(key_id, app_key)
    return {
        "id": row["id"],
        "key_id": key_id,
        "app_key": app_key,
        "bucket_name": bucket_name,
        "endpoint": endpoint,
    }


def make_s3(acc):
    ep = acc["endpoint"].strip()
    if not ep.startswith("http"):
        ep = f"https://{ep}"
    return boto3.client(
        "s3",
        endpoint_url=ep,
        aws_access_key_id=acc["key_id"],
        aws_secret_access_key=acc["app_key"],
        config=Config(
            signature_version="s3v4",
            connect_timeout=30,
            read_timeout=60,
            retries={"max_attempts": 10, "mode": "adaptive"},
        ),
    )


def get_bucket_bytes(s3, bucket):
    total = 0
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for v in page.get("Versions", []):
                total += int(v.get("Size", 0))
        return total
    except Exception as e:
        print("Versioned size check failed, using object list:", e)

    total = 0
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            total += int(obj.get("Size", 0))
    return total


def find_fallback_b2_account(exclude_id, needed_bytes):
    try:
        r = requests.get(
            f"{SUPABASE_URL}/rest/v1/b2_accounts?select=*",
            headers=sb_headers(),
            timeout=15,
        )
        r.raise_for_status()
        rows = r.json() or []
    except Exception as e:
        print("Fallback B2 lookup failed:", e)
        return None, None, 0

    candidates = []
    for row in rows:
        bid = row.get("id")
        if not bid or bid == exclude_id:
            continue
        try:
            key_id = decrypt_vault_text(row.get("key_id"))
            app_key = decrypt_vault_text(row.get("app_key"))
            bucket_name = decrypt_vault_text(row.get("bucket_name"))
            if not (key_id and app_key and bucket_name):
                continue
            acc = {
                "id": bid,
                "key_id": key_id,
                "app_key": app_key,
                "bucket_name": bucket_name,
                "endpoint": get_b2_s3_endpoint(key_id, app_key),
            }
            s3 = make_s3(acc)
            used = get_bucket_bytes(s3, bucket_name)
            if used + needed_bytes <= BUCKET_SAFE_BYTES:
                fill_pct = (used / BUCKET_LIMIT_BYTES) * 100.0
                tier = 0 if 60 <= fill_pct <= 92 else (1 if fill_pct >= 25 else 2)
                candidates.append((tier, abs(fill_pct - 70), -fill_pct, acc, s3, used))
        except Exception as e:
            print(f"Fallback check skipped for {bid}:", e)

    if not candidates:
        return None, None, 0
    candidates.sort(key=lambda x: (x[0], x[1], x[2]))
    _, _, _, best_acc, best_s3, best_used = candidates[0]
    return best_acc, best_s3, best_used


def permanent_delete_b2_file(s3, bucket, key, acc=None):
    # 1. Native B2 API delete (wipes all versions & hide markers permanently)
    if acc and acc.get("key_id") and acc.get("app_key"):
        try:
            auth_str = base64.b64encode(f"{acc['key_id']}:{acc['app_key']}".encode("utf-8")).decode("utf-8")
            ar = requests.get(
                "https://api.backblazeb2.com/b2api/v2/b2_authorize_account",
                headers={"Authorization": f"Basic {auth_str}"},
                timeout=20,
            )
            ar.raise_for_status()
            auth = ar.json()
            api_url = auth["apiUrl"]
            token = auth["authorizationToken"]
            bucket_id = (auth.get("allowed") or {}).get("bucketId") or ""

            if not bucket_id:
                br = requests.post(
                    f"{api_url}/b2api/v2/b2_list_buckets",
                    headers={"Authorization": token, "Content-Type": "application/json"},
                    json={"accountId": auth["accountId"], "bucketName": bucket},
                    timeout=20,
                )
                br.raise_for_status()
                for b in br.json().get("buckets") or []:
                    if b.get("bucketName") == bucket:
                        bucket_id = b.get("bucketId") or ""
                        break

            if bucket_id:
                start_name = None
                start_id = None
                while True:
                    body = {"bucketId": bucket_id, "prefix": key, "maxFileCount": 1000}
                    if start_name:
                        body["startFileName"] = start_name
                    if start_id:
                        body["startFileId"] = start_id

                    lr = requests.post(
                        f"{api_url}/b2api/v2/b2_list_file_versions",
                        headers={"Authorization": token, "Content-Type": "application/json"},
                        json=body,
                        timeout=25,
                    )
                    lr.raise_for_status()
                    data = lr.json()
                    for f in data.get("files") or []:
                        if f.get("fileName") == key and f.get("fileId"):
                            dr = requests.post(
                                f"{api_url}/b2api/v2/b2_delete_file_version",
                                headers={"Authorization": token, "Content-Type": "application/json"},
                                json={"fileName": f["fileName"], "fileId": f["fileId"]},
                                timeout=15,
                            )
                            if dr.status_code not in (200, 400):
                                raise RuntimeError(f"b2_delete_file_version failed ({dr.status_code}): {dr.text}")

                    if not data.get("nextFileName"):
                        break
                    start_name = data["nextFileName"]
                    start_id = data.get("nextFileId")
                return
        except Exception as e:
            print("Native B2 delete fallback to S3:", e)

    # 2. Fallback S3 versioned delete
    deleted = 0
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket, Prefix=key):
            for v in page.get("Versions", []):
                if v.get("Key") == key and v.get("VersionId"):
                    s3.delete_object(Bucket=bucket, Key=key, VersionId=v["VersionId"])
                    deleted += 1
            for m in page.get("DeleteMarkers", []):
                if m.get("Key") == key and m.get("VersionId"):
                    s3.delete_object(Bucket=bucket, Key=key, VersionId=m["VersionId"])
                    deleted += 1
    except Exception as e:
        print("Version delete warning:", e)
    if deleted == 0:
        s3.delete_object(Bucket=bucket, Key=key)


def build_clean_audio_label(lang_code, raw_title, codec, channels, a_idx):
    lang_low = (lang_code or "").strip().lower()
    title_low = (raw_title or "").strip().lower()

    lang_name = LANG_MAP.get(lang_low, "")
    if not lang_name:
        for k, v in LANG_MAP.items():
            if len(k) >= 4 and k in title_low:
                lang_name = v
                break

    if not lang_name:
        lang_name = lang_low.upper() if (lang_low and lang_low != "und") else f"Audio {a_idx + 1}"

    codec_tag = ""
    if "atmos" in title_low:
        codec_tag = "Atmos"
    elif codec == "eac3":
        codec_tag = "DD+"
    elif codec == "ac3":
        codec_tag = "DD"
    elif codec == "dts":
        codec_tag = "DTS"
    elif codec == "truehd":
        codec_tag = "TrueHD"
    elif codec == "aac":
        codec_tag = "AAC"

    ch_tag = "7.1" if channels >= 8 else ("5.1" if channels >= 6 else ("2.0" if channels == 2 else ""))
    tech = " ".join(x for x in (codec_tag, ch_tag) if x).strip()
    return f"{lang_name} - {tech}" if tech else lang_name


def probe_video(path):
    cmd = ["ffprobe", "-v", "error", "-show_format", "-show_streams", "-of", "json", path]
    data = json.loads(subprocess.check_output(cmd).decode("utf-8", "ignore"))
    streams = data.get("streams", [])
    fmt = data.get("format", {})

    try:
        duration = float(fmt.get("duration") or 0.0)
    except Exception:
        duration = 0.0

    width = 0
    height = 0
    v_codec = ""
    pix_fmt = ""
    v_start = 0.0
    audio_tracks = []

    for s in streams:
        ctype = s.get("codec_type")
        if ctype == "video":
            w = int(s.get("width") or 0)
            h = int(s.get("height") or 0)
            if w * h > width * height:
                width, height = w, h
                v_codec = (s.get("codec_name") or "").lower()
                pix_fmt = (s.get("pix_fmt") or "").lower()
                try:
                    v_start = float(s.get("start_time") or 0.0)
                except Exception:
                    v_start = 0.0
            if duration <= 0 and s.get("duration"):
                try:
                    duration = float(s["duration"])
                except Exception:
                    pass
        elif ctype == "audio":
            tags = s.get("tags") or {}
            lang = (tags.get("language") or "und").strip().lower()
            title = (tags.get("title") or "").strip().replace('"', "")
            codec = (s.get("codec_name") or "").lower()
            channels = int(s.get("channels") or 0)
            try:
                a_start = float(s.get("start_time") or 0.0)
            except Exception:
                a_start = 0.0
            a_idx = len(audio_tracks)
            label = build_clean_audio_label(lang, title, codec, channels, a_idx)
            audio_tracks.append({
                "a_idx": a_idx,
                "codec": codec,
                "channels": channels,
                "lang": lang if lang else "und",
                "raw_title": title,
                "label": label,
                "start_time": a_start,
            })

    if width <= 0 or height <= 0:
        raise RuntimeError("No valid video stream found in source file")

    return width, height, audio_tracks, duration, v_codec, pix_fmt, v_start


def calc_target_dimensions(src_w, src_h, max_w, max_h, profile_name=""):
    target_heights = {
        "1080p": 1080,
        "720p": 720,
        "480p": 480,
        "Data_Saver_360p": 360,
    }
    if profile_name in target_heights:
        is_portrait = src_h > src_w
        eff_max_w = max_h if is_portrait else max_w
        if is_portrait:
            out_w = target_heights[profile_name]
            out_h = int(round((src_h * (out_w / float(max(1, src_w)))) / 2.0) * 2)
            out_h = max(2, out_h)
        else:
            out_h = target_heights[profile_name]
            out_w = int(round((src_w * (out_h / float(max(1, src_h)))) / 2.0) * 2)
            out_w = max(2, min(out_w, eff_max_w))
        return out_w, out_h

    if src_h > src_w:
        max_w, max_h = max_h, max_w
    if src_w <= max_w and src_h <= max_h:
        return max(2, (src_w // 2) * 2), max(2, (src_h // 2) * 2)
    ratio = min(max_w / float(src_w), max_h / float(src_h))
    out_w = int(round((src_w * ratio) / 2.0) * 2)
    out_h = int(round((src_h * ratio) / 2.0) * 2)
    return max(2, out_w), max(2, out_h)


def parse_ffmpeg_time(t_str):
    if not t_str or t_str == "N/A":
        return -1.0
    t_str = t_str.strip()
    try:
        if ":" in t_str:
            parts = t_str.split(":")
            if len(parts) == 3:
                return int(parts[0]) * 3600 + int(parts[1]) * 60 + float(parts[2])
            if len(parts) == 2:
                return int(parts[0]) * 60 + float(parts[1])
        return float(t_str)
    except Exception:
        return -1.0


def get_dir_bytes(path):
    total = 0
    for root, _, files in os.walk(path):
        for f in files:
            try:
                total += os.path.getsize(os.path.join(root, f))
            except OSError:
                pass
    return total


def run_ffmpeg_single_pass(cmd, duration, status_msg_id, header, step_label):
    edit_tg(
        status_msg_id,
        header
        + f"{next_spinner()} <b>Step 2/3: {step_label}</b>\n"
        + f"<code>{make_bar(0)}</code> <b>0%</b>",
    )

    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
    last_enc_edit = 0.0
    cur_pct = 0
    tail_logs = []

    for raw_line in proc.stdout:
        line = raw_line.strip()
        if not line:
            continue
        tail_logs.append(line)
        if len(tail_logs) > 30:
            tail_logs.pop(0)
        if line.startswith("out_time="):
            sec = parse_ffmpeg_time(line.split("=", 1)[1].strip())
            if duration > 0 and sec >= 0:
                cur_pct = min(99, int((sec / duration) * 100))
            now = time.time()
            if now - last_enc_edit >= 5:
                edit_tg(
                    status_msg_id,
                    header
                    + f"{next_spinner()} <b>Step 2/3: {step_label}</b>\n"
                    + f"<code>{make_bar(cur_pct)}</code> <b>{cur_pct}%</b>",
                )
                last_enc_edit = now

    ret = proc.wait()
    if ret != 0:
        raise RuntimeError("FFmpeg failed: " + " | ".join(tail_logs[-6:]))

    edit_tg(
        status_msg_id,
        header
        + f"✅ <b>Step 2/3: Converted (Synced HLS)</b>\n"
        + f"<code>{make_bar(100)}</code> <b>100%</b>",
    )


def download_file_via_worker(active_worker_url, app_secret, src_b2_id, file_key, local_mp4, status_msg_id, header):
    if not active_worker_url or not app_secret:
        raise RuntimeError("Missing STREAM_WORKER_URL or APP_SECRET (Cloudflare Worker download required)")

    max_attempts = 5
    total_dl = 0
    last_err = None

    for attempt in range(1, max_attempts + 1):
        try:
            tok_res = requests.get(
                f"{active_worker_url}/get-token",
                params={"file": f"{src_b2_id}/{file_key}"},
                headers={"X-App-Key": app_secret},
                timeout=25,
            )
            if tok_res.status_code != 200:
                raise RuntimeError(f"Worker /get-token failed ({tok_res.status_code}): {tok_res.text[:200]}")

            dl_url = (tok_res.json() or {}).get("url")
            if not dl_url:
                raise RuntimeError("Worker /get-token returned empty URL")

            existing = os.path.getsize(local_mp4) if os.path.exists(local_mp4) else 0
            req_headers = {}
            if existing > 0:
                req_headers["Range"] = f"bytes={existing}-"

            with requests.get(dl_url, headers=req_headers, stream=True, timeout=180) as r:
                if r.status_code == 416 and existing > 0 and (total_dl == 0 or existing >= total_dl):
                    return
                if r.status_code not in (200, 206):
                    raise RuntimeError(f"Cloudflare Worker download failed ({r.status_code}): {r.text[:200]}")

                if r.status_code == 206:
                    cr = r.headers.get("content-range", "")
                    if "/" in cr:
                        try:
                            total_dl = int(cr.split("/")[-1])
                        except Exception:
                            pass
                    mode = "ab"
                    done_dl = existing
                else:
                    total_dl = int(r.headers.get("content-length") or 0)
                    mode = "wb"
                    done_dl = 0

                last_edit = 0.0
                with open(local_mp4, mode) as f:
                    for chunk in r.iter_content(chunk_size=1024 * 1024):
                        if not chunk:
                            continue
                        f.write(chunk)
                        done_dl += len(chunk)
                        now = time.time()
                        if now - last_edit >= 5:
                            if total_dl > 0:
                                pct = min(99, int((done_dl / total_dl) * 100))
                                edit_tg(
                                    status_msg_id,
                                    header
                                    + f"{next_spinner()} <b>Step 1/3: Downloading (Cloudflare)...</b>\n"
                                    + f"<code>{make_bar(pct)}</code> <b>{pct}%</b> ({fmt_mb(done_dl)} / {fmt_mb(total_dl)})",
                                )
                            else:
                                edit_tg(
                                    status_msg_id,
                                    header
                                    + f"{next_spinner()} <b>Step 1/3: Downloading (Cloudflare)...</b> ({fmt_mb(done_dl)})",
                                )
                            last_edit = now

            final_size = os.path.getsize(local_mp4) if os.path.exists(local_mp4) else 0
            if final_size <= 0:
                raise RuntimeError("Cloudflare Worker download produced an empty file")
            if total_dl > 0 and final_size < total_dl:
                raise RuntimeError(f"Incomplete download ({fmt_mb(final_size)} / {fmt_mb(total_dl)})")
            return

        except Exception as e:
            last_err = e
            print(f"Cloudflare download attempt {attempt}/{max_attempts} failed: {e}")
            if attempt < max_attempts:
                time.sleep(3 * attempt)

    raise RuntimeError(f"Cloudflare Worker download failed after {max_attempts} attempts: {last_err}")


def upload_dir_rclone(out_dir, dst_acc, hls_prefix, status_msg_id, header, total_up_bytes):
    env = os.environ.copy()
    env["RCLONE_CONFIG_B2DST_TYPE"] = "b2"
    env["RCLONE_CONFIG_B2DST_ACCOUNT"] = dst_acc["key_id"]
    env["RCLONE_CONFIG_B2DST_KEY"] = dst_acc["app_key"]

    remote_dest = f"b2dst:{dst_acc['bucket_name']}/{hls_prefix}"

    def run_rclone(extra_args, label):
        cmd = [
            "rclone", "copy", out_dir, remote_dest,
            "--transfers", "8",
            "--checkers", "6",
            "--retries", "20",
            "--low-level-retries", "30",
            "--retries-sleep", "3s",
            "--b2-hard-delete",
            "--stats", "5s",
            "--stats-log-level", "NOTICE",
            "--use-json-log",
            *extra_args,
        ]
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env)
        last_edit = 0.0
        tail = []
        for raw in proc.stdout:
            line = raw.strip()
            if not line:
                continue
            tail.append(line)
            if len(tail) > 20:
                tail.pop(0)
            now = time.time()
            if now - last_edit >= 5:
                try:
                    data = json.loads(line)
                    stats = data.get("stats") or {}
                    done_b = int(stats.get("bytes") or 0)
                    pct = min(99, int((done_b / max(1, total_up_bytes)) * 100))
                    edit_tg(
                        status_msg_id,
                        header
                        + f"{next_spinner()} <b>Step 3/3: {label}...</b>\n"
                        + f"<code>{make_bar(pct)}</code> <b>{pct}%</b> "
                        + f"({fmt_mb(done_b)} / {fmt_mb(total_up_bytes)})",
                    )
                    last_edit = now
                except Exception:
                    pass
        if proc.wait() != 0:
            raise RuntimeError(f"rclone failed ({label}): " + " | ".join(tail[-3:]))

    edit_tg(
        status_msg_id,
        header
        + f"{next_spinner()} <b>Step 3/3: Uploading Video/Audio Segments...</b>\n"
        + f"<code>{make_bar(0)}</code> <b>0%</b> (0.0 MB / {fmt_mb(total_up_bytes)})",
    )
    run_rclone(["--exclude", "*.m3u8"], "Uploading Video/Audio Segments")
    run_rclone(["--include", "*.m3u8"], "Uploading Playlists")


def main():
    status_msg_id = int(TG_MSG_ID) if TG_MSG_ID.isdigit() else None
    header = f"🎬 <b>HLS Converter</b>\n📄 <code>{FILE_KEY}</code>\n\n"
    src_acc = None
    dst_acc = None

    try:
        src_acc = get_b2_account(SRC_B2_ID)
        dst_acc = get_b2_account(DST_B2_ID)
        src_s3 = make_s3(src_acc)
        dst_s3 = make_s3(dst_acc)
        active_worker_url = get_active_worker_url()

        mode_badge = "🤖 AUTO" if AUTO_MODE else "🎛️ MANUAL"
        header = (
            f"🎬 <b>HLS Converter ({mode_badge})</b>\n"
            f"📄 <code>{FILE_KEY}</code>\n"
            f"📦 <b>{src_acc['id']}</b> → <b>{dst_acc['id']}</b>\n\n"
        )
        status_msg_id = edit_tg(
            status_msg_id,
            header + f"{next_spinner()} <b>Verifying B2 Storage...</b>\n<code>{make_bar(0)}</code> <b>0%</b>",
        )

        shutil.rmtree("work", ignore_errors=True)
        os.makedirs("work", exist_ok=True)
        local_mp4 = "work/input.mp4"
        out_dir = "work/hls"
        os.makedirs(out_dir, exist_ok=True)

        edit_tg(
            status_msg_id,
            header + f"{next_spinner()} <b>Step 1/3: Downloading (Cloudflare)...</b>\n<code>{make_bar(0)}</code> <b>0%</b>",
        )

        download_file_via_worker(
            active_worker_url, APP_SECRET, src_acc["id"], FILE_KEY, local_mp4, status_msg_id, header
        )

        orig_size = os.path.getsize(local_mp4)
        if orig_size <= 0:
            raise RuntimeError("Downloaded file is empty")

        edit_tg(
            status_msg_id,
            header
            + f"✅ <b>Step 1/3: Downloaded</b> ({fmt_mb(orig_size)})\n"
            + f"<code>{make_bar(100)}</code> <b>100%</b>",
        )

        src_w, src_h, audio_tracks, duration, v_codec, pix_fmt, v_start = probe_video(local_mp4)
        long_side = max(src_w, src_h)
        short_side = min(src_w, src_h)

        selected = [
            p for p in PROFILES
            if (long_side >= p["min_long"] or short_side >= p["min_short"])
            and long_side >= max(p["max_w"], p["max_h"]) * 0.85
        ]
        if not selected:
            selected = [p for p in PROFILES if long_side >= p["min_long"] or short_side >= p["min_short"]]
        if not selected:
            selected = [PROFILES[-1]]

        # Keep original top stream only if H.264 yuv420p and clean start timestamp
        keep_original_top = (
            v_codec == "h264"
            and pix_fmt == "yuv420p"
            and abs(v_start) <= 0.15
        )

        # Build single-pass synced FFmpeg command (shared clock across all video qualities + separate audio)
        video_plans = []
        encode_plans = []
        for idx, p in enumerate(selected):
            pname = p["name"]
            os.makedirs(os.path.join(out_dir, pname), exist_ok=True)
            is_copy = (idx == 0 and keep_original_top)
            if is_copy:
                out_w, out_h = max(2, (src_w // 2) * 2), max(2, (src_h // 2) * 2)
            else:
                out_w, out_h = calc_target_dimensions(src_w, src_h, p["max_w"], p["max_h"], pname)
            plan = {
                "v_out_idx": idx,
                "name": pname,
                "w": out_w,
                "h": out_h,
                "bw": p["bw"],
                "v_bitrate": p["v_bitrate"],
                "is_copy": is_copy,
            }
            video_plans.append(plan)
            if not is_copy:
                encode_plans.append(plan)

        for t in audio_tracks:
            os.makedirs(os.path.join(out_dir, f"audio_{t['a_idx']}"), exist_ok=True)

        cmd = ["ffmpeg", "-y", "-threads", "0", "-i", local_mp4]

        # Build filter_complex for all encoded video variants (single decode pass!)
        if len(encode_plans) == 1:
            ep = encode_plans[0]
            cmd += [
                "-filter_complex",
                f"[0:v:0]scale={ep['w']}:{ep['h']}:flags=fast_bilinear,format=yuv420p[vout0]",
            ]
            ep["pad"] = "[vout0]"
        elif len(encode_plans) > 1:
            n_enc = len(encode_plans)
            split_outs = "".join(f"[vs{i}]" for i in range(n_enc))
            parts = [f"[0:v:0]split={n_enc}{split_outs}"]
            for i, ep in enumerate(encode_plans):
                pad = f"[vout{i}]"
                ep["pad"] = pad
                parts.append(f"[vs{i}]scale={ep['w']}:{ep['h']}:flags=fast_bilinear,format=yuv420p{pad}")
            cmd += ["-filter_complex", ";".join(parts)]

        # Map & configure video variants
        has_audio = len(audio_tracks) > 0
        vsm_entries = []
        for plan in video_plans:
            vi = plan["v_out_idx"]
            if plan["is_copy"]:
                cmd += ["-map", "0:v:0", f"-c:v:{vi}", "copy"]
            else:
                cmd += [
                    "-map", plan["pad"],
                    f"-c:v:{vi}", "libx264",
                    f"-preset:v:{vi}", "ultrafast",
                    f"-profile:v:{vi}", "main",
                    f"-b:v:{vi}", plan["v_bitrate"],
                    f"-maxrate:v:{vi}", plan["v_bitrate"],
                    f"-bufsize:v:{vi}", double_bitrate(plan["v_bitrate"]),
                    f"-g:v:{vi}", "48",
                    f"-keyint_min:v:{vi}", "48",
                    f"-sc_threshold:v:{vi}", "0",
                    f"-force_key_frames:v:{vi}", f"expr:gte(t,n_forced*{HLS_SEG_SECONDS})",
                ]
            if has_audio:
                vsm_entries.append(f"v:{vi},agroup:audio,name:{plan['name']}")
            else:
                vsm_entries.append(f"v:{vi},name:{plan['name']}")

        # Map & configure shared separate audio tracks with exact MKV delay preservation
        for ai, t in enumerate(audio_tracks):
            cmd += ["-map", f"0:a:{t['a_idx']}"]
            delta_ms = int(round((t["start_time"] - v_start) * 1000.0))
            can_copy = (t["codec"] in TS_COPY_AUDIO_CODECS) and (abs(delta_ms) <= 80)

            if can_copy:
                cmd += [f"-c:a:{ai}", "copy"]
            else:
                af_filters = []
                if delta_ms > 80:
                    af_filters.append(f"adelay={delta_ms}:all=1")
                elif delta_ms < -80:
                    trim_sec = abs(delta_ms) / 1000.0
                    af_filters.append(f"atrim=start={trim_sec:.3f},asetpts=PTS-STARTPTS")
                if af_filters:
                    cmd += [f"-filter:a:{ai}", ",".join(af_filters)]

                want_dolby = (t["channels"] >= 6) or (t["codec"] in DOLBY_CODECS)
                if want_dolby:
                    target_ch = 6 if t["channels"] >= 6 else max(2, t["channels"] or 2)
                    target_br = "384k" if target_ch >= 6 else "192k"
                    cmd += [f"-c:a:{ai}", "eac3", f"-ac:a:{ai}", str(target_ch), f"-b:a:{ai}", target_br]
                else:
                    cmd += [f"-c:a:{ai}", "aac", f"-b:a:{ai}", "128k"]

            vsm_entries.append(f"a:{ai},agroup:audio,name:audio_{t['a_idx']}")

        cmd += [
            "-sn", "-dn",
            "-f", "hls",
            "-hls_time", str(HLS_SEG_SECONDS),
            "-hls_playlist_type", "vod",
            "-hls_flags", "independent_segments",
            "-var_stream_map", " ".join(vsm_entries),
            "-hls_segment_filename", os.path.join(out_dir, "%v", "seg_%04d.ts"),
            "-progress", "pipe:1",
            "-nostats",
            "-loglevel", "error",
            os.path.join(out_dir, "%v", "index.m3u8"),
        ]

        q_names_preview = ", ".join(p["name"] for p in video_plans)
        run_ffmpeg_single_pass(
            cmd, duration, status_msg_id, header,
            f"Synced Converting ({q_names_preview})..."
        )

        # Verify all playlists exist & write clean master.m3u8
        master_lines = ["#EXTM3U", "#EXT-X-VERSION:4", "#EXT-X-INDEPENDENT-SEGMENTS"]

        for t in audio_tracks:
            a_dir_name = f"audio_{t['a_idx']}"
            a_pl = os.path.join(out_dir, a_dir_name, "index.m3u8")
            if not os.path.exists(a_pl) or os.path.getsize(a_pl) == 0:
                raise RuntimeError(f"FFmpeg produced no audio playlist for {t['label']}")
            is_default = "YES" if t["a_idx"] == 0 else "NO"
            master_lines.append(
                f'#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID="audio",NAME="{t["label"]}",'
                f'LANGUAGE="{t["lang"]}",DEFAULT={is_default},AUTOSELECT=YES,'
                f'URI="{a_dir_name}/index.m3u8"'
            )

        done_q = []
        for plan in video_plans:
            pname = plan["name"]
            v_pl = os.path.join(out_dir, pname, "index.m3u8")
            if not os.path.exists(v_pl) or os.path.getsize(v_pl) == 0:
                raise RuntimeError(f"FFmpeg produced no video playlist for {pname}")
            audio_attr = ',AUDIO="audio"' if has_audio else ""
            master_lines.append(
                f'#EXT-X-STREAM-INF:BANDWIDTH={plan["bw"]},RESOLUTION={plan["w"]}x{plan["h"]},NAME="{pname}"{audio_attr}'
            )
            master_lines.append(f"{pname}/index.m3u8")
            done_q.append(pname)

        with open(os.path.join(out_dir, "master.m3u8"), "w", encoding="utf-8") as f:
            f.write("\n".join(master_lines) + "\n")

        hls_size = get_dir_bytes(out_dir)
        if hls_size <= 0:
            raise RuntimeError("No HLS files were produced")

        dst_used = get_bucket_bytes(dst_s3, dst_acc["bucket_name"])
        projected = dst_used + hls_size

        if projected > BUCKET_SAFE_BYTES:
            fb_acc, fb_s3, fb_used = find_fallback_b2_account(dst_acc["id"], hls_size)
            if not fb_acc:
                raise RuntimeError(
                    f"Space low in {dst_acc['id']}: projected {projected / (1024 ** 3):.2f} GB / 10 GB. No other B2 has space!"
                )
            old_dst = dst_acc["id"]
            dst_acc, dst_s3 = fb_acc, fb_s3
            projected = fb_used + hls_size
            header = (
                f"🎬 <b>HLS Converter ({mode_badge})</b>\n"
                f"📄 <code>{FILE_KEY}</code>\n"
                f"📦 <b>{src_acc['id']}</b> → <b>{dst_acc['id']}</b> (Auto-Switched from {old_dst})\n\n"
            )
            edit_tg(
                status_msg_id,
                header + f"🔄 <b>{old_dst}</b> space full! Switched upload → <b>{dst_acc['id']}</b>...",
            )

        base_no_ext = os.path.splitext(FILE_KEY)[0]
        hls_prefix = f"hls/{base_no_ext}"

        upload_dir_rclone(out_dir, dst_acc, hls_prefix, status_msg_id, header, hls_size)

        stream_id = f"{dst_acc['id']}/{hls_prefix}/master.m3u8"
        audio_badge = detect_audio_badge(audio_tracks, FILE_KEY)
        db_status = update_media_records_with_hls(
            src_acc["id"], FILE_KEY, stream_id, dst_acc["bucket_name"], hls_size, audio_badge
        )

        old_status = "Permanently Deleted"
        try:
            permanent_delete_b2_file(src_s3, src_acc["bucket_name"], FILE_KEY, src_acc)
        except Exception as e:
            print("Delete old MP4 warning:", e)
            old_status = f"Kept ({e})"

        q_list = ", ".join(done_q)
        final_used = max(0, projected - orig_size) if src_acc["id"] == dst_acc["id"] else projected
        free_gb = max(0.0, 10.0 - (final_used / (1024 ** 3)))

        if audio_tracks:
            audio_note = ", ".join(t["label"] for t in audio_tracks) + " — Shared Synced Audio"
        else:
            audio_note = "No audio"

        msg = (
            f"✅ <b>HLS Ready!</b>\n"
            f"<code>{make_bar(100)}</code> <b>100%</b>\n\n"
            f"🎬 <b>Source:</b> <code>{FILE_KEY}</code> ({fmt_mb(orig_size)} → {fmt_mb(hls_size)})\n"
            f"🎚️ <b>Qualities:</b> {q_list}\n"
            f"🔊 <b>Audio:</b> {audio_note}\n"
            f"📦 <b>Bucket:</b> <b>{dst_acc['id']}</b> (Free: {free_gb:.2f} GB)\n"
            f"🗑️ <b>Old MP4:</b> {old_status}\n"
            f"🗄️ <b>DB Update:</b> {db_status}\n\n"
            f"🆔 <b>HLS Stream Link / ID:</b>\n<code>{stream_id}</code>"
        )
        if free_gb < 1.5:
            msg += f"\n\n⚠️ <b>Low Space Alert:</b> <b>{dst_acc['id']}</b> lo {free_gb:.2f} GB matrame free undi!"

        edit_tg(status_msg_id, msg)

        notify_bot_hls_done({
            "status": "success",
            "auto_mode": AUTO_MODE,
            "chat_id": TG_CHAT_ID,
            "src_b2_id": src_acc["id"],
            "dst_b2_id": dst_acc["id"],
            "file_key": FILE_KEY,
            "stream_id": stream_id,
            "hls_size": hls_size,
        })

    except Exception as e:
        edit_tg(status_msg_id, header + f"❌ <b>HLS Failed</b>\nError: <code>{str(e)}</code>")
        notify_bot_hls_done({
            "status": "failed",
            "auto_mode": AUTO_MODE,
            "chat_id": TG_CHAT_ID,
            "src_b2_id": src_acc["id"] if src_acc else SRC_B2_ID,
            "dst_b2_id": dst_acc["id"] if dst_acc else DST_B2_ID,
            "file_key": FILE_KEY,
            "error": str(e),
        })
        raise
    finally:
        shutil.rmtree("work", ignore_errors=True)


if __name__ == "__main__":
    main()
