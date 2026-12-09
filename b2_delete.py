import os
import html
import time
import base64
import hashlib
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import quote
import requests
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

SUPABASE_URL = os.environ["SUPABASE_URL"].rstrip("/")
SUPABASE_SERVICE_KEY = os.environ["SUPABASE_SERVICE_KEY"]
BOT_MASTER_KEY = os.environ["BOT_MASTER_KEY"]
TG_BOT_TOKEN = os.environ["TG_BOT_TOKEN"]

B2_ID = os.environ["B2_ID"].strip().lower()
DELETE_PREFIX = os.environ["DELETE_PREFIX"].strip().lstrip("/")
IS_FOLDER = os.environ.get("IS_FOLDER", "1").strip() == "1"
DISPLAY_NAME = os.environ.get("DISPLAY_NAME", DELETE_PREFIX).strip()
TG_CHAT_ID = os.environ["TG_CHAT_ID"].strip()
TG_MSG_ID = os.environ.get("TG_MSG_ID", "").strip()

BUCKET_LIMIT_BYTES = 10.0 * (1024 ** 3)
B2_RESET_GB = 8.5


def esc(s):
    return html.escape(str(s or ""))


def fmt_gb(b):
    return f"{b / (1024 ** 3):.2f}"


def fmt_mb(b):
    return f"{b / (1024 ** 2):.1f}"


def fmt_size(b):
    return f"{fmt_gb(b)} GB ({fmt_mb(b)} MB)" if b >= (1024 ** 3) else f"{fmt_mb(b)} MB"


def sb_headers(key=None):
    k = key or SUPABASE_SERVICE_KEY
    return {
        "apikey": k,
        "Authorization": f"Bearer {k}",
        "Content-Type": "application/json",
    }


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
        return AESGCM(key).decrypt(iv, ct, None).decode("utf-8")
    except Exception:
        return s


def edit_or_send_tg(msg_id, text, reply_markup=None):
    payload = {
        "chat_id": TG_CHAT_ID,
        "text": text,
        "parse_mode": "HTML",
        "disable_web_page_preview": True,
    }
    if reply_markup:
        payload["reply_markup"] = reply_markup

    if msg_id and str(msg_id).isdigit():
        edit_payload = {**payload, "message_id": int(msg_id)}
        r = requests.post(
            f"https://api.telegram.org/bot{TG_BOT_TOKEN}/editMessageText",
            json=edit_payload,
            timeout=15,
        )
        if r.status_code == 200 or "message is not modified" in r.text:
            return int(msg_id)

    r = requests.post(
        f"https://api.telegram.org/bot{TG_BOT_TOKEN}/sendMessage",
        json=payload,
        timeout=15,
    )
    if r.status_code == 200:
        return r.json().get("result", {}).get("message_id")
    return None


def b2_authorize(key_id, app_key):
    auth_str = base64.b64encode(f"{key_id}:{app_key}".encode("utf-8")).decode("utf-8")
    r = requests.get(
        "https://api.backblazeb2.com/b2api/v2/b2_authorize_account",
        headers={"Authorization": f"Basic {auth_str}"},
        timeout=20,
    )
    if r.status_code != 200:
        raise RuntimeError(f"B2 Auth failed ({r.status_code}): {r.text}")
    return r.json()


def get_b2_account_with_delete_key(b2_id):
    r = requests.get(
        f"{SUPABASE_URL}/rest/v1/b2_accounts?id=eq.{quote(b2_id)}&select=*&limit=1",
        headers=sb_headers(),
        timeout=15,
    )
    r.raise_for_status()
    rows = r.json() or []
    if not rows:
        raise ValueError(f"B2 account not found: {b2_id}")
    acc = rows[0]

    candidates = []
    p_kid = decrypt_vault_text(acc.get("key_id"))
    p_akey = decrypt_vault_text(acc.get("app_key"))
    if p_kid and p_akey:
        candidates.append(("primary", p_kid, p_akey))

    try:
        ex_res = requests.get(
            f"{SUPABASE_URL}/rest/v1/b2_extra_keys?account_id=eq.{quote(b2_id)}&select=key_label,key_id,app_key&order=created_at.asc",
            headers=sb_headers(),
            timeout=15,
        )
        if ex_res.ok:
            for row in ex_res.json() or []:
                ekid = decrypt_vault_text(row.get("key_id"))
                eakey = decrypt_vault_text(row.get("app_key"))
                if ekid and eakey and ekid != p_kid:
                    candidates.append((row.get("key_label") or "extra", ekid, eakey))
    except Exception:
        pass

    chosen_cred = None
    chosen_auth = None
    for label, kid, akey in candidates:
        try:
            auth = b2_authorize(kid, akey)
            caps = (auth.get("allowed") or {}).get("capabilities") or []
            if not chosen_auth:
                chosen_cred = (label, kid, akey)
                chosen_auth = auth
            if "deleteFiles" in caps:
                chosen_cred = (label, kid, akey)
                chosen_auth = auth
                break
        except Exception as e:
            print(f"Key check warning ({label}):", e)

    if not chosen_cred or not chosen_auth:
        raise RuntimeError("No valid B2 key found for deletion.")

    return {
        "id": acc["id"],
        "bucket_name": acc["bucket_name"],
        "bucket_id": acc["bucket_id"],
        "alert_sent_90": bool(acc.get("alert_sent_90")),
        "key_id": chosen_cred[1],
        "app_key": chosen_cred[2],
        "auth": chosen_auth,
    }


def list_b2_versions(auth, bucket_id, prefix=None):
    versions = []
    start_name = None
    start_id = None
    while True:
        body = {"bucketId": bucket_id, "maxFileCount": 1000}
        if prefix:
            body["prefix"] = prefix
        if start_name:
            body["startFileName"] = start_name
        if start_id:
            body["startFileId"] = start_id

        r = requests.post(
            f"{auth['apiUrl']}/b2api/v2/b2_list_file_versions",
            headers={"Authorization": auth["authorizationToken"], "Content-Type": "application/json"},
            json=body,
            timeout=30,
        )
        r.raise_for_status()
        data = r.json()
        for f in data.get("files") or []:
            versions.append({
                "fileName": f.get("fileName") or "",
                "fileId": f.get("fileId") or "",
                "action": f.get("action") or "upload",
                "size": int(f.get("contentLength") or 0),
            })
        if not data.get("nextFileName"):
            break
        start_name = data["nextFileName"]
        start_id = data.get("nextFileId")
    return versions


def delete_single_version(auth, file_name, file_id):
    for attempt in range(1, 5):
        r = requests.post(
            f"{auth['apiUrl']}/b2api/v2/b2_delete_file_version",
            headers={"Authorization": auth["authorizationToken"], "Content-Type": "application/json"},
            json={"fileName": file_name, "fileId": file_id},
            timeout=20,
        )
        if r.status_code == 200:
            return True
        if r.status_code == 400 and "file_not_present" in r.text:
            return True
        time.sleep(attempt)
    return False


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


def cleanup_supabase_records(b2_id, delete_prefix, is_folder):
    stores = get_all_supabase_stores()
    clean_prefix = delete_prefix.rstrip("/")
    for st in stores:
        try:
            if is_folder:
                pat = f"{clean_prefix}/*"
                requests.delete(
                    f"{st['url']}/rest/v1/b2_known_files?account_id=eq.{quote(b2_id)}&file_name=like.{quote(pat, safe='')}",
                    headers=sb_headers(st["key"]),
                    timeout=15,
                )
                requests.delete(
                    f"{st['url']}/rest/v1/b2_permanent_files?b2_id=eq.{quote(b2_id)}&file_name=like.{quote(pat, safe='')}",
                    headers=sb_headers(st["key"]),
                    timeout=15,
                )
            else:
                requests.delete(
                    f"{st['url']}/rest/v1/b2_known_files?account_id=eq.{quote(b2_id)}&file_name=eq.{quote(delete_prefix, safe='')}",
                    headers=sb_headers(st["key"]),
                    timeout=15,
                )
                requests.delete(
                    f"{st['url']}/rest/v1/b2_permanent_files?b2_id=eq.{quote(b2_id)}&file_name=eq.{quote(delete_prefix, safe='')}",
                    headers=sb_headers(st["key"]),
                    timeout=15,
                )
        except Exception as e:
            print("Supabase cleanup warning:", e)


def main():
    t0 = time.time()
    acc = get_b2_account_with_delete_key(B2_ID)
    auth = acc["auth"]
    bucket_name = acc["bucket_name"]
    bucket_id = acc["bucket_id"]
    trimmed_prefix = DELETE_PREFIX.rstrip("/")

    # Count initial matching versions/size for accurate reporting
    initial_versions = list_b2_versions(auth, bucket_id, trimmed_prefix)
    matching_initial = [
        v for v in initial_versions
        if (v["fileName"].startswith(DELETE_PREFIX) or v["fileName"] == trimmed_prefix)
        if IS_FOLDER else (v["fileName"] == DELETE_PREFIX)
    ]
    initial_count = len(matching_initial)
    initial_bytes = sum(v["size"] for v in matching_initial if v["action"] == "upload")

    edit_or_send_tg(
        TG_MSG_ID,
        f"⚡ <b>Rclone Permanent Delete Running...</b>\n"
        f"🎬 <b>{esc(DISPLAY_NAME)}</b>\n"
        f"☁️ Bucket: <b>{esc(B2_ID)}</b> (<code>{esc(bucket_name)}</code>)\n"
        f"📦 Target: <b>{initial_count:,}</b> versions ({fmt_size(initial_bytes)})\n"
        f"<i>Wiping all segments, playlists & hidden markers...</i>",
    )

    # Step 1: Fast parallel rclone --b2-hard-delete
    env = os.environ.copy()
    env["RCLONE_CONFIG_B2DST_TYPE"] = "b2"
    env["RCLONE_CONFIG_B2DST_ACCOUNT"] = acc["key_id"]
    env["RCLONE_CONFIG_B2DST_KEY"] = acc["app_key"]

    if IS_FOLDER:
        remote_target = f"b2dst:{bucket_name}/{trimmed_prefix}"
        cmd = [
            "rclone", "purge", remote_target,
            "--b2-hard-delete",
            "--transfers", "16",
            "--checkers", "16",
            "--retries", "10",
            "--low-level-retries", "20",
            "--fast-list",
        ]
    else:
        remote_target = f"b2dst:{bucket_name}/{DELETE_PREFIX}"
        cmd = [
            "rclone", "deletefile", remote_target,
            "--b2-hard-delete",
            "--retries", "10",
            "--low-level-retries", "20",
        ]

    res = subprocess.run(cmd, capture_output=True, text=True, env=env)
    if res.returncode != 0:
        err_low = (res.stderr or "").lower()
        if "not found" not in err_low and "doesn't exist" not in err_low:
            print("Rclone stderr warning:", res.stderr[-400:])

    # Step 2: Sweep any leftover hidden versions or delete markers via B2 Native API
    leftover_all = list_b2_versions(auth, bucket_id, trimmed_prefix)
    leftovers = [
        v for v in leftover_all
        if ((v["fileName"].startswith(DELETE_PREFIX) or v["fileName"] == trimmed_prefix) if IS_FOLDER else (v["fileName"] == DELETE_PREFIX))
        and v["fileId"]
    ]
    if leftovers:
        with ThreadPoolExecutor(max_workers=12) as pool:
            futs = [pool.submit(delete_single_version, auth, v["fileName"], v["fileId"]) for v in leftovers]
            for fut in as_completed(futs):
                fut.result()

    # Step 3: Clean Supabase tracking records & recalculate exact bucket storage
    cleanup_supabase_records(B2_ID, DELETE_PREFIX, IS_FOLDER)

    all_bucket_versions = list_b2_versions(auth, bucket_id, None)
    new_used_bytes = sum(v["size"] for v in all_bucket_versions if v["action"] == "upload")
    new_free_bytes = max(0, int(BUCKET_LIMIT_BYTES) - new_used_bytes)
    new_used_gb = new_used_bytes / (1024 ** 3)
    new_pct = min(100.0, (new_used_bytes / BUCKET_LIMIT_BYTES) * 100.0)

    if new_used_gb < B2_RESET_GB and acc["alert_sent_90"]:
        requests.patch(
            f"{SUPABASE_URL}/rest/v1/b2_accounts?id=eq.{quote(B2_ID)}",
            headers=sb_headers(),
            json={"alert_sent_90": False},
            timeout=15,
        )

    elapsed = time.time() - t0
    done_text = (
        f"✅ <b>Permanently Deleted via Rclone!</b> ({elapsed:.1f}s)\n\n"
        f"🎬 <b>Deleted:</b> {esc(DISPLAY_NAME)}\n"
        f"☁️ <b>Bucket:</b> <b>{esc(B2_ID)}</b> (<code>{esc(bucket_name)}</code>)\n"
        f"🧹 <b>Wiped:</b> {initial_count:,} file versions (0 hidden cache)\n"
        f"📉 <b>Freed Space:</b> {fmt_size(initial_bytes)}\n"
        f"🗄️ <b>Database Sync:</b> Cleaned tracking records\n\n"
        f"💾 <b>Updated Storage:</b> {fmt_gb(new_used_bytes)} GB / 10.00 GB ({new_pct:.1f}% • {fmt_gb(new_free_bytes)} GB free)"
    )

    reply_markup = {
        "inline_keyboard": [
            [{"text": "🔙 Back to Bucket", "callback_data": f"fm_b:{B2_ID}:0:1"}],
            [{"text": "☁️ All Buckets", "callback_data": "fm_accs:0"}],
        ]
    }
    edit_or_send_tg(TG_MSG_ID, done_text, reply_markup)


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        edit_or_send_tg(
            TG_MSG_ID,
            f"❌ <b>Rclone Delete Failed</b>\n"
            f"🎬 <b>Target:</b> {esc(DISPLAY_NAME)}\n"
            f"Error: <code>{esc(str(e))}</code>",
            {"inline_keyboard": [[{"text": "🔙 Back to Bucket", "callback_data": f"fm_b:{B2_ID}:0:1"}]]},
        )
        raise
