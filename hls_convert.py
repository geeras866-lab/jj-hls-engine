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

SRC_B2_ID = os.environ["SRC_B2_ID"].strip().lower()
DST_B2_ID = os.environ["DST_B2_ID"].strip().lower()
FILE_KEY = os.environ["FILE_KEY"].strip().lstrip("/")
TG_CHAT_ID = os.environ["TG_CHAT_ID"].strip()
TG_MSG_ID = os.environ.get("TG_MSG_ID", "").strip()

PROFILES = [
    {"name": "1080p", "height": 1080, "v_bitrate": "1600k", "a_bitrate": "128k", "bw": 1750000},
    {"name": "720p",  "height": 720,  "v_bitrate": "950k",  "a_bitrate": "96k",  "bw": 1060000},
    {"name": "480p",  "height": 480,  "v_bitrate": "450k",  "a_bitrate": "64k",  "bw": 520000},
    {"name": "Data_Saver_240p", "height": 240, "v_bitrate": "160k", "a_bitrate": "48k", "bw": 215000},
]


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
        if r.status_code != 200:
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


def sb_headers():
    return {
        "apikey": SUPABASE_SERVICE_KEY,
        "Authorization": f"Bearer {SUPABASE_SERVICE_KEY}",
    }


def get_active_worker_url():
    try:
        r = requests.get(
            f"{SUPABASE_URL}/rest/v1/cf_accounts?select=stream_url,is_active&order=is_active.desc,created_at.asc&limit=5",
            headers=sb_headers(),
            timeout=15,
        )
        r.raise_for_status()
        rows = r.json() or []
        for row in rows:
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
    data = r.json()
    s3_url = (data.get("s3ApiUrl") or "").strip()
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
        config=Config(signature_version="s3v4"),
    )


def get_bucket_bytes(s3, bucket):
    total = 0
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            total += int(obj.get("Size", 0))
    return total


def probe_video(path):
    cmd = ["ffprobe", "-v", "error", "-show_streams", "-of", "json", path]
    out = subprocess.check_output(cmd).decode("utf-8")
    streams = json.loads(out).get("streams", [])
    height = 0
    has_audio = False
    for s in streams:
        if s.get("codec_type") == "video" and s.get("height"):
            height = max(height, int(s["height"]))
        elif s.get("codec_type") == "audio":
            has_audio = True
    if height == 0:
        raise RuntimeError("Invalid video stream (height=0)")
    return height, has_audio


def get_dir_bytes(path):
    total = 0
    for root, _, files in os.walk(path):
        for f in files:
            total += os.path.getsize(os.path.join(root, f))
    return total


def main():
    src_acc = get_b2_account(SRC_B2_ID)
    dst_acc = get_b2_account(DST_B2_ID)
    src_s3 = make_s3(src_acc)
    dst_s3 = make_s3(dst_acc)
    active_worker_url = get_active_worker_url()

    header = (
        f"🎬 <b>HLS Converter</b>\n"
        f"📄 File: <code>{FILE_KEY}</code>\n"
        f"📦 Source: <b>{src_acc['id']}</b> → Target: <b>{dst_acc['id']}</b>\n\n"
    )
    status_msg_id = int(TG_MSG_ID) if TG_MSG_ID.isdigit() else None
    status_msg_id = edit_tg(status_msg_id, header + "🔍 Verifying B2 S3 storage...")

    # Fail-fast S3 check before spending time on FFmpeg
    dst_used_before = get_bucket_bytes(dst_s3, dst_acc["bucket_name"])
    print(f"S3 verified: {dst_acc['id']} ({dst_acc['endpoint']}) used={dst_used_before/(1024**3):.2f} GB")

    os.makedirs("work", exist_ok=True)
    local_mp4 = "work/input.mp4"
    out_dir = "work/hls"
    os.makedirs(out_dir, exist_ok=True)

    try:
        edit_tg(status_msg_id, header + "⬇️ <b>Step 1/3:</b> Downloading source video...")

        # 1. Download via active Cloudflare Stream Worker if available (saves B2 download cap)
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
                                with open(local_mp4, "wb") as f:
                                    for chunk in r.iter_content(chunk_size=1024 * 1024):
                                        if chunk:
                                            f.write(chunk)
                                downloaded = True
            except Exception as e:
                print("Worker download fallback to S3:", e)

        if not downloaded:
            src_s3.download_file(src_acc["bucket_name"], FILE_KEY, local_mp4)

        orig_size = os.path.getsize(local_mp4)
        src_height, has_audio = probe_video(local_mp4)

        # No upscaling
        selected = [p for p in PROFILES if p["height"] <= src_height + 20]
        if not selected:
            selected = [PROFILES[-1]]

        # 2. Transcode to SDR H.264 + AAC compatible HLS segments
        master_lines = ["#EXTM3U", "#EXT-X-VERSION:3"]
        total_q = len(selected)
        done_q = []

        for idx, p in enumerate(selected, start=1):
            pname = p["name"]
            done_txt = f"\n✅ Done: {', '.join(done_q)}" if done_q else ""
            edit_tg(
                status_msg_id,
                header + f"🎞️ <b>Step 2/3:</b> Encoding <b>{pname}</b> ({idx}/{total_q})...{done_txt}",
            )

            p_dir = os.path.join(out_dir, pname)
            os.makedirs(p_dir, exist_ok=True)

            vf_filter = (
                f"scale=-2:{p['height']}:flags=lanczos,"
                f"format=yuv420p,colorspace=all=bt709:iall=bt709:fast=1"
            )
            cmd = [
                "ffmpeg", "-y", "-i", local_mp4,
                "-sn",
                "-vf", vf_filter,
                "-c:v", "libx264", "-preset", "superfast", "-profile:v", "main",
                "-b:v", p["v_bitrate"], "-maxrate", p["v_bitrate"], "-bufsize", p["v_bitrate"],
                "-g", "48", "-keyint_min", "48", "-sc_threshold", "0",
            ]
            if has_audio:
                cmd += ["-c:a", "aac", "-ac", "2", "-b:a", p["a_bitrate"]]
            else:
                cmd += ["-an"]

            cmd += [
                "-hls_time", "10",
                "-hls_playlist_type", "vod",
                "-hls_segment_filename", os.path.join(p_dir, "seg_%03d.ts"),
                os.path.join(p_dir, "index.m3u8"),
            ]
            subprocess.run(cmd, check=True)

            w = int(round((p["height"] * 16 / 9) / 2) * 2)
            master_lines.append(
                f'#EXT-X-STREAM-INF:BANDWIDTH={p["bw"]},RESOLUTION={w}x{p["height"]},NAME="{pname}"'
            )
            master_lines.append(f"{pname}/index.m3u8")
            done_q.append(pname)

        with open(os.path.join(out_dir, "master.m3u8"), "w", encoding="utf-8") as f:
            f.write("\n".join(master_lines) + "\n")

        # 3. Check 10GB B2 free limit before replacing
        hls_size = get_dir_bytes(out_dir)
        dst_used = get_bucket_bytes(dst_s3, dst_acc["bucket_name"])
        same_bucket = src_acc["id"] == dst_acc["id"]
        projected = (dst_used - orig_size + hls_size) if same_bucket else (dst_used + hls_size)

        if projected > 9.85 * (1024**3):
            raise RuntimeError(
                f"Space low in {dst_acc['id']}: projected {projected/(1024**3):.2f} GB / 10 GB. Choose another B2 account."
            )

        # 4. Delete old MP4 first so near-full buckets don't overflow
        deleted_old = False
        try:
            src_s3.delete_object(Bucket=src_acc["bucket_name"], Key=FILE_KEY)
            deleted_old = True
        except Exception as e:
            print("Delete old MP4 warning:", e)

        # 5. Upload HLS files with live percentage updates
        base_no_ext = os.path.splitext(FILE_KEY)[0]
        hls_prefix = f"hls/{base_no_ext}"

        upload_list = []
        for root, _, files in os.walk(out_dir):
            for fname in files:
                full_p = os.path.join(root, fname)
                rel_p = os.path.relpath(full_p, out_dir).replace("\\", "/")
                upload_list.append((full_p, f"{hls_prefix}/{rel_p}", fname))

        total_files = len(upload_list)
        last_edit = 0.0
        try:
            for i, (full_p, key, fname) in enumerate(upload_list, start=1):
                ctype = "application/vnd.apple.mpegurl" if fname.endswith(".m3u8") else "video/mp2t"
                dst_s3.upload_file(
                    full_p,
                    dst_acc["bucket_name"],
                    key,
                    ExtraArgs={"ContentType": ctype},
                )
                now = time.time()
                if now - last_edit >= 8 or i == total_files:
                    pct = int((i / total_files) * 100)
                    edit_tg(
                        status_msg_id,
                        header + f"☁️ <b>Step 3/3:</b> Uploading HLS... <b>{pct}%</b> ({i}/{total_files} files)",
                    )
                    last_edit = now
        except Exception as up_err:
            if deleted_old and os.path.exists(local_mp4):
                src_s3.upload_file(local_mp4, src_acc["bucket_name"], FILE_KEY)
            raise up_err

        stream_id = f"{dst_acc['id']}/{hls_prefix}/master.m3u8"
        q_list = ", ".join(done_q)
        free_gb = max(0.0, 10.0 - (projected / (1024**3)))

        msg = (
            f"✅ <b>HLS Ready!</b>\n\n"
            f"🎬 <b>Source:</b> <code>{FILE_KEY}</code>\n"
            f"🎚️ <b>Qualities:</b> {q_list}\n"
            f"📦 <b>Bucket:</b> <b>{dst_acc['id']}</b> (Free: {free_gb:.2f} GB)\n"
            f"🗑️ <b>Old MP4:</b> Deleted\n\n"
            f"🆔 <b>Stream File ID:</b>\n<code>{stream_id}</code>"
        )
        if free_gb < 1.5:
            msg += f"\n\n⚠️ <b>Low Space Alert:</b> <b>{dst_acc['id']}</b> lo {free_gb:.2f} GB matrame free undi!"

        edit_tg(status_msg_id, msg)

    except Exception as e:
        edit_tg(status_msg_id, header + f"❌ <b>HLS Failed</b>\nError: <code>{str(e)}</code>")
        raise
    finally:
        shutil.rmtree("work", ignore_errors=True)


if __name__ == "__main__":
    main()
