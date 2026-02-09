# Created 1/28/2026 by Gavin Campbell
# Watchdog for detecting Key.xml corruption methods for the IOP2 (read-only monitor)

import os
import time
import json
import hashlib
import datetime
from xml.etree import ElementTree as ET

import paramiko


#Takes raw bytes and computes the sha256 cryptographic hash and returns hex string
def sha256_hex(data: bytes):
    return hashlib.sha256(data).hexdigest()

#Parse Raw Bytes
def try_parse_xml(data: bytes):
    try:
        ET.fromstring(data)
        return True, None
    except Exception as e:
        return False, f"{type(e).__name__}: {str(e)[:200]}"

#Record the data and time 
def utc_now_iso():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()

#Takes python dict and alters it to a one liner, and appends to json log. 
def jsonl_append(path: str, obj: dict):
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(obj, sort_keys=True) + "\n")

#Create folder in documents to store log file with today's date/.
def ensure_daily_log_dir(): 
    """
    Creates a per-day logging directory and returns:
      (base_dir, jsonl_log_path, snapshot_dir)
    """
    base_dir = r"C:\Users\TR010153\OneDrive - SubCom, LLC\Documents\WatchdogLogs"

    today = datetime.date.today().isoformat()  # YYYY-MM-DD
    day_dir = os.path.join(base_dir, today)
    snapshot_dir = os.path.join(day_dir, "snapshots")

    os.makedirs(snapshot_dir, exist_ok=True)

    log_path = os.path.join(day_dir, f"watchdog_{today}.jsonl")
    return log_path, snapshot_dir


def read_remote_bytes(sftp: paramiko.SFTPClient, remote_path: str):
    with sftp.open(remote_path, "rb") as f:
        return f.read()


def watchdog_via_ssh(
    ip_address: str,
    username: str = "root",
    password: str = "wdmlte",
    remote_key_path: str = "/mnt/mmc/key.xml",
    ssh_port: int = 22,
    interval_s: float = 2.0,
    settle_required: int = 3,
    snapshot_on_change: bool = True,
):
    log_path, snap_dir = ensure_daily_log_dir()

    print(f"Connecting to {ip_address}:{ssh_port} ...")

    #ssh into shelf
    ssh = paramiko.SSHClient()
    #Accept unknown host keys
    ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    ssh.connect(
        hostname=ip_address,
        port=ssh_port,
        username=username,
        password=password,
        look_for_keys=False,
        allow_agent=False,
        timeout=10,
        banner_timeout=10,
        auth_timeout=10,
    )
    #Open SFTP channel
    sftp = ssh.open_sftp()

    print(f"Monitoring: {remote_key_path}")
    print(f"Logging to: {log_path}")

    last_hash = None
    stable_count = 0

    try:
        #Start polling
        while True:
            #Timestamp
            ts = utc_now_iso()
            #Create event dictionary for this poll
            event = {
                "ts_utc": ts,
                "ip": ip_address,
                "remote_path": remote_key_path,
                "interval_s": interval_s,
                "settle_required": settle_required,
            }

            try:
                #Ask & store metadata for the file
                st = sftp.stat(remote_key_path)
                event["remote_size"] = st.st_size
                event["remote_mtime_epoch"] = st.st_mtime
                #check if any byte changed
                data = read_remote_bytes(sftp, remote_key_path)
                h = sha256_hex(data)
                event["sha256"] = h
                #Determine if xml is ok 
                xml_ok, xml_err = try_parse_xml(data)
                event["xml_ok"] = xml_ok
                if not xml_ok:
                    event["xml_error"] = xml_err
                #determine if there was a change
                if last_hash is None:
                    event["event"] = "baseline"
                    stable_count = 1

                    # Snapshot the baseline too (NEW)
                    if snapshot_on_change:
                        safe_ts = ts.replace(":", "").replace("-", "")
                        snap_name = f"key.xml.baseline.{safe_ts}.{h[:12]}.xml"
                        snap_path = os.path.join(snap_dir, snap_name)
                        with open(snap_path, "wb") as f:
                            f.write(data)
                        event["snapshot"] = snap_path
                elif h != last_hash:
                    event["event"] = "changed"
                    stable_count = 1
                    #If file changed, gives snapshot of what changed 
                    if snapshot_on_change:
                        safe_ts = ts.replace(":", "").replace("-", "")
                        snap_name = f"key.xml.{safe_ts}.{h[:12]}.xml"
                        snap_path = os.path.join(snap_dir, snap_name)
                        with open(snap_path, "wb") as f:
                            f.write(data)
                        event["snapshot"] = snap_path
                else:
                    event["event"] = "unchanged"
                    stable_count += 1
                
                last_hash = h
                event["stable_count"] = stable_count
                event["settled"] = (stable_count >= settle_required)

            except FileNotFoundError:
                event["event"] = "missing"
            except Exception as e:
                event["event"] = "error"
                event["error"] = f"{type(e).__name__}: {str(e)[:300]}"

            jsonl_append(log_path, event)

            # Console heartbeat
            print(
                f'{event["ts_utc"]} {event.get("event"):>9} '
                f'settled={event.get("settled")} '
                f'xml_ok={event.get("xml_ok")} '
                f'size={event.get("remote_size")} '
                f'hash={(event.get("sha256") or "")[:12]}'
            )

            time.sleep(interval_s)

    finally:
        #Close everything
        try:
            sftp.close()
        except Exception:
            pass
        try:
            ssh.close()
        except Exception:
            pass


# ---------- Example invocation ----------

if __name__ == "__main__":
    watchdog_via_ssh(
        ip_address="190.0.20.7",
        username="root",
        password="wdmlte",
        remote_key_path="/mnt/mmc/key.xml",
        interval_s=2.0,
        settle_required=3,
        snapshot_on_change=True,
    )