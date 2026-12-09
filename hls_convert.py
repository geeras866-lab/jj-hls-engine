import os
import json
import time
import base64
import hashlib
import shutil
import subprocess
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import quote
import requests
import boto3
from boto3.s3.transfer import TransferConfig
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

PROFILES = [
    {"name": "1080p",           "max_w": 1920, "max_h": 1080, "min_long": 1600, "min_short": 960, "v_bitrate": "1600k", "bw": 1750000},
    {"name": "720p",            "max_w": 1280, "max_h": 720,  "min_long": 1100, "min_short": 650, "v_bitrate": "950k",  "bw": 1060000},
    {"name": "480p",            "max_w": 854,  "max_h": 480,  "min_long": 640,  "min_short": 420, "v_bitrate": "450k",  "bw": 520000},
    {"name": "Data_Saver_360p", "max_w": 640,  "max_h": 360,  "min_long": 0,    "min_short": 0,   "v_bitrate": "300k",  "bw": 375000},
]

DOLBY_CODECS = ("ac3", "eac3", "truehd", "dts")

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


def update_media_records_with_hls(old_b2_id, old_file_key, new_stream_id, dst_bucket_name, hls_size):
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
                                p_res = requests.patch(
                                    patch_url,
                                    headers=sb_headers(st["key"]),
                                    json={col: new_stream_id},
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
            max_pool_connections=10,
            retries={"max_attempts": 5, "mode": "standard"},
        ),
    )


def get_bucket_bytes(s3, bucket):
    """Count current objects AND stored old versions: B2 keeps versions by
    default and they still consume the 10 GB quota."""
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
                # Tier 0: 60-92% full (sweet spot), Tier 1: 25-60%, Tier 2: <25%
                tier = 0 if 60 <= fill_pct <= 92 else (1 if fill_pct >= 25 else 2)
                candidates.append((tier, abs(fill_pct - 70), -fill_pct, acc, s3, used))
        except Exception as e:
            print(f"Fallback check skipped for {bid}:", e)

    if not candidates:
        return None, None, 0
    candidates.sort(key=lambda x: (x[0], x[1], x[2]))
    _, _, _, best_acc, best_s3, best_used = candidates[0]
    return best_acc, best_s3, best_used


def permanent_delete_s3_object(s3, bucket, key):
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
            a_idx = len(audio_tracks)
            label = title if title else (lang.upper() if lang != "und" else f"Audio {a_idx + 1}")
            audio_tracks.append({
                "a_idx": a_idx,
                "codec": codec,
                "lang": lang,
                "label": label,
            })

    if width <= 0 or height <= 0:
        raise RuntimeError("No valid video stream found in source file")

    return width, height, audio_tracks, duration, v_codec, pix_fmt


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


def run_ffmpeg_with_progress(cmd, duration, status_msg_id, header, step_label, step_idx, total_steps, done_items):
    done_txt = f"\n✅ {', '.join(done_items)}" if done_items else ""
    base_overall = int(((step_idx - 1) / max(1, total_steps)) * 100)

    edit_tg(
        status_msg_id,
        header
        + f"{next_spinner()} <b>{step_label}</b> ({step_idx}/{total_steps})\n"
        + f"<code>{make_bar(0)}</code> <b>0%</b>\n\n"
        + f"📊 <b>Overall</b>\n"
        + f"<code>{make_bar(base_overall)}</code> <b>{base_overall}%</b>{done_txt}",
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
        if len(tail_logs) > 25:
            tail_logs.pop(0)
        if line.startswith("out_time="):
            sec = parse_ffmpeg_time(line.split("=", 1)[1].strip())
            if duration > 0 and sec >= 0:
                cur_pct = min(99, int((sec / duration) * 100))
            now = time.time()
            if now - last_enc_edit >= 5:
                overall_pct = int((((step_idx - 1) + (cur_pct / 100.0)) / max(1, total_steps)) * 100)
                edit_tg(
                    status_msg_id,
                    header
                    + f"{next_spinner()} <b>{step_label}</b> ({step_idx}/{total_steps})\n"
                    + f"<code>{make_bar(cur_pct)}</code> <b>{cur_pct}%</b>\n\n"
                    + f"📊 <b>Overall</b>\n"
                    + f"<code>{make_bar(overall_pct)}</code> <b>{overall_pct}%</b>{done_txt}",
                )
                last_enc_edit = now

    ret = proc.wait()
    if ret != 0:
        raise RuntimeError(f"FFmpeg failed ({step_label}): " + " | ".join(tail_logs[-5:]))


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

        # ---------------- Step 1: Download ----------------
        edit_tg(
            status_msg_id,
            header + f"{next_spinner()} <b>Step 1/3: Downloading...</b>\n<code>{make_bar(0)}</code> <b>0%</b>",
        )

        downloaded = False
        if active_worker_url and APP_SECRET:
            try:
                tok_res = requests.get(
                    f"{active_worker_url}/get-token",
                    params={"file": f"{src_acc['id']}/{FILE_KEY}"},
                    headers={"X-App-Key": APP_SECRET},
                    timeout=20,
                )
                if tok_res.status_code == 200:
                    dl_url = tok_res.json().get("url")
                    if dl_url:
                        with requests.get(dl_url, stream=True, timeout=180) as r:
                            if r.status_code == 200:
                                total_dl = int(r.headers.get("content-length") or 0)
                                done_dl = 0
                                last_dl_edit = 0.0
                                with open(local_mp4, "wb") as f:
                                    for chunk in r.iter_content(chunk_size=1024 * 1024):
                                        if not chunk:
                                            continue
                                        f.write(chunk)
                                        done_dl += len(chunk)
                                        now = time.time()
                                        if now - last_dl_edit >= 5:
                                            if total_dl > 0:
                                                dl_pct = min(99, int((done_dl / total_dl) * 100))
                                                edit_tg(
                                                    status_msg_id,
                                                    header
                                                    + f"{next_spinner()} <b>Step 1/3: Downloading...</b>\n"
                                                    + f"<code>{make_bar(dl_pct)}</code> <b>{dl_pct}%</b> "
                                                    + f"({fmt_mb(done_dl)} / {fmt_mb(total_dl)})",
                                                )
                                            else:
                                                edit_tg(
                                                    status_msg_id,
                                                    header
                                                    + f"{next_spinner()} <b>Step 1/3: Downloading...</b> ({fmt_mb(done_dl)})",
                                                )
                                            last_dl_edit = now

                                if total_dl > 0 and os.path.getsize(local_mp4) != total_dl:
                                    print("Worker download incomplete, falling back to S3")
                                    downloaded = False
                                else:
                                    downloaded = True
            except Exception as e:
                print("Worker download fallback to S3:", e)

        if not downloaded:
            total_dl = 0
            try:
                head = src_s3.head_object(Bucket=src_acc["bucket_name"], Key=FILE_KEY)
                total_dl = int(head.get("ContentLength") or 0)
            except Exception as e:
                print("head_object warning:", e)

            dl_state = {"done": 0, "last": 0.0}
            dl_lock = threading.Lock()

            def s3_dl_cb(bytes_amount):
                with dl_lock:
                    dl_state["done"] += bytes_amount
                    now = time.time()
                    if now - dl_state["last"] < 5:
                        return
                    dl_state["last"] = now
                    done_b = dl_state["done"]
                if total_dl > 0:
                    dl_pct = min(99, int((done_b / total_dl) * 100))
                    edit_tg(
                        status_msg_id,
                        header
                        + f"{next_spinner()} <b>Step 1/3: Downloading...</b>\n"
                        + f"<code>{make_bar(dl_pct)}</code> <b>{dl_pct}%</b> "
                        + f"({fmt_mb(done_b)} / {fmt_mb(total_dl)})",
                    )
                else:
                    edit_tg(
                        status_msg_id,
                        header + f"{next_spinner()} <b>Step 1/3: Downloading...</b> ({fmt_mb(done_b)})",
                    )

            src_s3.download_file(
                src_acc["bucket_name"],
                FILE_KEY,
                local_mp4,
                Callback=s3_dl_cb,
                Config=TransferConfig(max_concurrency=4, use_threads=True),
            )

            if total_dl > 0 and os.path.getsize(local_mp4) != total_dl:
                raise RuntimeError(
                    f"Download size mismatch: got {os.path.getsize(local_mp4)}, expected {total_dl}"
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

        # ---------------- Step 2: Separate Audio + Video-Only HLS ----------------
        src_w, src_h, audio_tracks, duration, v_codec, pix_fmt = probe_video(local_mp4)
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

        master_lines = ["#EXTM3U", "#EXT-X-VERSION:4", "#EXT-X-INDEPENDENT-SEGMENTS"]
        total_steps = len(audio_tracks) + len(selected)
        step_idx = 0
        done_items = []
        done_q = []

        # 2A: Extract each audio track once (copied, never re-encoded)
        for t in audio_tracks:
            step_idx += 1
            a_idx = t["a_idx"]
            a_dir_name = f"audio_{a_idx}"
            a_dir = os.path.join(out_dir, a_dir_name)
            os.makedirs(a_dir, exist_ok=True)

            cmd = [
                "ffmpeg", "-y", "-i", local_mp4,
                "-map", f"0:a:{a_idx}",
                "-vn", "-sn", "-dn",
                "-c:a", "copy",
                "-hls_time", "10",
                "-hls_playlist_type", "vod",
                "-hls_flags", "independent_segments",
                "-hls_segment_filename", os.path.join(a_dir, "seg_%03d.ts"),
                "-progress", "pipe:1",
                "-nostats",
                "-loglevel", "error",
                os.path.join(a_dir, "index.m3u8"),
            ]

            run_ffmpeg_with_progress(
                cmd, duration, status_msg_id, header,
                f"Copying Audio ({t['label']})", step_idx, total_steps, done_items
            )

            a_playlist = os.path.join(a_dir, "index.m3u8")
            if not os.path.exists(a_playlist) or os.path.getsize(a_playlist) == 0:
                raise RuntimeError(f"FFmpeg produced no audio playlist for {t['label']}")

            is_default = "YES" if a_idx == 0 else "NO"
            master_lines.append(
                f'#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID="audio",NAME="{t["label"]}",'
                f'LANGUAGE="{t["lang"]}",DEFAULT={is_default},AUTOSELECT=YES,'
                f'URI="{a_dir_name}/index.m3u8"'
            )
            done_items.append(f"Audio:{t['label']}")

            done_overall = int((step_idx / max(1, total_steps)) * 100)
            edit_tg(
                status_msg_id,
                header
                + f"✅ <b>Done Audio ({t['label']})</b> ({step_idx}/{total_steps})\n"
                + f"<code>{make_bar(100)}</code> <b>100%</b>\n\n"
                + f"📊 <b>Overall</b>\n"
                + f"<code>{make_bar(done_overall)}</code> <b>{done_overall}%</b>\n"
                + f"✅ {', '.join(done_items)}",
            )

        # 2B: Generate Video-Only variants (-an) so audio is never duplicated
        has_audio = len(audio_tracks) > 0
        for idx, p in enumerate(selected, start=1):
            step_idx += 1
            pname = p["name"]
            out_w, out_h = calc_target_dimensions(src_w, src_h, p["max_w"], p["max_h"], pname)

            keep_original_top = (
                idx == 1
                and v_codec == "h264"  # HEVC -> .ts copy = seek glitch risk; re-encode cheyyadam safe
                and pix_fmt == "yuv420p"
            )
            action_label = "Direct Copying" if keep_original_top else "Encoding"

            p_dir = os.path.join(out_dir, pname)
            os.makedirs(p_dir, exist_ok=True)

            if keep_original_top:
                out_w, out_h = max(2, (src_w // 2) * 2), max(2, (src_h // 2) * 2)
                cmd = [
                    "ffmpeg", "-y", "-i", local_mp4,
                    "-map", "0:v:0",
                    "-an", "-sn", "-dn",
                    "-c:v", "copy",
                ]
            else:
                vf_filter = f"scale={out_w}:{out_h}:flags=fast_bilinear,format=yuv420p"
                cmd = [
                    "ffmpeg", "-y", "-threads", "0", "-i", local_mp4,
                    "-map", "0:v:0",
                    "-an", "-sn", "-dn",
                    "-vf", vf_filter,
                    "-c:v", "libx264", "-preset", "ultrafast", "-profile:v", "main",
                    "-b:v", p["v_bitrate"], "-maxrate", p["v_bitrate"], "-bufsize", p["v_bitrate"],
                    "-g", "48", "-keyint_min", "48", "-sc_threshold", "0",
                ]

            cmd += [
                "-hls_time", "10",
                "-hls_playlist_type", "vod",
                "-hls_flags", "independent_segments",
                "-hls_segment_filename", os.path.join(p_dir, "seg_%03d.ts"),
                "-progress", "pipe:1",
                "-nostats",
                "-loglevel", "error",
                os.path.join(p_dir, "index.m3u8"),
            ]

            run_ffmpeg_with_progress(
                cmd, duration, status_msg_id, header,
                f"{action_label} {pname}", step_idx, total_steps, done_items
            )

            playlist_path = os.path.join(p_dir, "index.m3u8")
            if not os.path.exists(playlist_path) or os.path.getsize(playlist_path) == 0:
                raise RuntimeError(f"FFmpeg produced no playlist for {pname}")

            audio_attr = ',AUDIO="audio"' if has_audio else ""
            master_lines.append(
                f'#EXT-X-STREAM-INF:BANDWIDTH={p["bw"]},RESOLUTION={out_w}x{out_h},NAME="{pname}"{audio_attr}'
            )
            master_lines.append(f"{pname}/index.m3u8")
            done_q.append(pname)
            done_items.append(pname)

            done_overall = int((step_idx / max(1, total_steps)) * 100)
            edit_tg(
                status_msg_id,
                header
                + f"✅ <b>Done {pname}</b> ({step_idx}/{total_steps})\n"
                + f"<code>{make_bar(100)}</code> <b>100%</b>\n\n"
                + f"📊 <b>Overall</b>\n"
                + f"<code>{make_bar(done_overall)}</code> <b>{done_overall}%</b>\n"
                + f"✅ {', '.join(done_items)}",
            )

        with open(os.path.join(out_dir, "master.m3u8"), "w", encoding="utf-8") as f:
            f.write("\n".join(master_lines) + "\n")

        # ---------------- Step 3: Parallel Upload (4 Workers, put_object) ----------------
        hls_size = get_dir_bytes(out_dir)
        dst_used = get_bucket_bytes(dst_s3, dst_acc["bucket_name"])
        same_bucket = src_acc["id"] == dst_acc["id"]
        projected = (dst_used - orig_size + hls_size) if same_bucket else (dst_used + hls_size)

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

        upload_list = []
        total_up_bytes = 0
        for root, _, files in os.walk(out_dir):
            for fname in files:
                full_p = os.path.join(root, fname)
                rel_p = os.path.relpath(full_p, out_dir).replace("\\", "/")
                fsize = os.path.getsize(full_p)
                total_up_bytes += fsize
                upload_list.append((full_p, f"{hls_prefix}/{rel_p}", fname, fsize))

        if not upload_list:
            raise RuntimeError("No HLS files were produced")

        total_files = len(upload_list)

        edit_tg(
            status_msg_id,
            header
            + f"{next_spinner()} <b>Step 3/3: Uploading HLS...</b> (0/{total_files})\n"
            + f"<code>{make_bar(0)}</code> <b>0%</b> (0.0 MB / {fmt_mb(total_up_bytes)})",
        )

        # Upload .ts segments first, .m3u8 playlists last
        ts_files = [u for u in upload_list if not u[2].endswith(".m3u8")]
        m3u8_files = [u for u in upload_list if u[2].endswith(".m3u8")]

        up_lock = threading.Lock()
        up_state = {"done_files": 0, "done_bytes": 0, "last_edit": 0.0}
        thread_local = threading.local()

        def get_thread_s3(force_new=False):
            if force_new or not hasattr(thread_local, "s3"):
                thread_local.s3 = make_s3(dst_acc)
            return thread_local.s3

        def upload_one(item):
            full_p, key, fname, fsize = item
            ctype = "application/vnd.apple.mpegurl" if fname.endswith(".m3u8") else "video/mp2t"
            with open(full_p, "rb") as fh:
                body = fh.read()
            for attempt in range(1, 7):
                try:
                    s3_client = get_thread_s3(force_new=(attempt > 1))
                    s3_client.put_object(
                        Bucket=dst_acc["bucket_name"],
                        Key=key,
                        Body=body,
                        ContentType=ctype,
                    )
                    break
                except Exception as up_err:
                    print(f"Upload retry {attempt}/6 failed for {key}: {up_err}")
                    if attempt == 6:
                        raise
                    time.sleep(min(15, 2 * attempt))

            with up_lock:
                up_state["done_files"] += 1
                up_state["done_bytes"] += fsize
                now = time.time()
                if now - up_state["last_edit"] >= 5 or up_state["done_files"] == total_files:
                    up_state["last_edit"] = now
                    df = up_state["done_files"]
                    db = up_state["done_bytes"]
                    pct = int((db / max(1, total_up_bytes)) * 100)
                    edit_tg(
                        status_msg_id,
                        header
                        + f"{next_spinner()} <b>Step 3/3: Uploading HLS...</b> ({df}/{total_files})\n"
                        + f"<code>{make_bar(pct)}</code> <b>{pct}%</b> "
                        + f"({fmt_mb(db)} / {fmt_mb(total_up_bytes)})",
                    )

        with ThreadPoolExecutor(max_workers=4) as pool:
            futures = [pool.submit(upload_one, item) for item in ts_files]
            for fut in as_completed(futures):
                fut.result()

            m3u8_futures = [pool.submit(upload_one, item) for item in m3u8_files]
            for fut in as_completed(m3u8_futures):
                fut.result()

        # ---------------- DB update first, delete only after ----------------
        stream_id = f"{dst_acc['id']}/{hls_prefix}/master.m3u8"
        db_status = update_media_records_with_hls(
            src_acc["id"], FILE_KEY, stream_id, dst_acc["bucket_name"], hls_size
        )

        old_status = "Permanently Deleted"
        try:
            permanent_delete_s3_object(src_s3, src_acc["bucket_name"], FILE_KEY)
        except Exception as e:
            print("Delete old MP4 warning:", e)
            old_status = f"Kept ({e})"

        q_list = ", ".join(done_q)
        free_gb = max(0.0, 10.0 - (projected / (1024 ** 3)))

        if audio_tracks:
            a_labels = []
            for t in audio_tracks:
                tag = "Dolby" if t["codec"] in DOLBY_CODECS else t["codec"].upper()
                a_labels.append(f"{t['label']} ({tag})")
            audio_note = ", ".join(a_labels) + " — Shared Separate Audio"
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
