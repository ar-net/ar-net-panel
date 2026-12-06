#!/usr/bin/env python3
"""Enqueue signed self_update for MAPY/STRAZ to the newest semantic ArNetAgent ZIP."""
import base64
import hashlib
import json
import os
import re
import secrets
import subprocess
from datetime import datetime, timezone

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed
from packaging.version import Version

ROOT = os.environ.get("ARNET_ROOT", "/opt/arnet")
os.chdir(ROOT)


def sql(q: str) -> str:
    return subprocess.check_output(
        ["docker", "compose", "exec", "-T", "db", "psql", "-U", "arnet_owner", "-d", "arnet", "-At", "-c", q],
        text=True,
    ).strip()


def parse_ts(s: str) -> datetime:
    s = str(s).replace(" ", "T")
    if s.endswith("+00"):
        s += "00"
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z"):
        try:
            return datetime.strptime(s, fmt).astimezone(timezone.utc).replace(microsecond=0)
        except ValueError:
            continue
    raise ValueError(s)


def ts_utc(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


pkgs = [f for f in os.listdir("downloads") if re.match(r"ArNetAgent-\d+\.\d+\.\d+-win-x64\.zip$", f)]
pkgs.sort(key=lambda f: Version(f.split("-")[1]))
pkg = pkgs[-1]
ver = pkg.split("-")[1]
path = os.path.join("downloads", pkg)
data = open(path, "rb").read()
sha = hashlib.sha256(data).hexdigest()
sig_raw = open(path + ".sig", "rb").read().strip()
try:
    pkg_sig_b64 = "".join(sig_raw.decode("ascii").split())
    base64.b64decode(pkg_sig_b64)
except Exception:
    pkg_sig_b64 = base64.b64encode(sig_raw).decode("ascii")

payload_obj = {
    "target_version": ver,
    "package_name": pkg,
    "sha256": sha,
    "package_signature": pkg_sig_b64,
    "size": len(data),
    "download_path": "/agent/v1/package/download",
    "force": True,
}
raw = json.dumps(payload_obj, separators=(",", ":"), ensure_ascii=False)
print("TARGET", ver, "package", pkg, "size", len(data))

priv = serialization.load_pem_private_key(open("secrets/command_sign.key", "rb").read(), password=None)

agents = sql(
    "SELECT id::text||'|'||hostname FROM agents WHERE hostname IN ('MAPY','STRAZ') ORDER BY hostname;"
).splitlines()
for line in agents:
    agent_id, host = line.split("|", 1)
    sql(
        "UPDATE commands SET status='cancelled', finished_at=now() "
        f"WHERE agent_id='{agent_id}'::uuid AND type='self_update' AND status IN ('queued','delivered');"
    )
    nonce = base64.urlsafe_b64encode(secrets.token_bytes(18)).decode().rstrip("=")
    row_json = sql(
        "WITH ins AS ("
        " INSERT INTO commands (agent_id, type, payload, nonce, expires_at) VALUES ("
        f" '{agent_id}'::uuid,'self_update',$json${raw}$json$::jsonb,'{nonce}', now()+interval '2 hours')"
        " RETURNING id, not_before, expires_at, payload"
        ") SELECT row_to_json(ins) FROM ins;"
    )
    row = json.loads(row_json)
    cmd_id = row["id"]
    nb, exp = parse_ts(row["not_before"]), parse_ts(row["expires_at"])
    sql(
        f"UPDATE commands SET not_before=timestamptz '{nb.isoformat()}', "
        f"expires_at=timestamptz '{exp.isoformat()}' WHERE id='{cmd_id}'::uuid;"
    )
    spaced = sql(f"SELECT payload::text FROM commands WHERE id='{cmd_id}'::uuid;")
    compact = json.dumps(json.loads(spaced), separators=(",", ":"), ensure_ascii=False).encode()
    ph = hashlib.sha256(compact).hexdigest()
    canon = "|".join([cmd_id, "self_update", agent_id.lower(), ts_utc(nb), ts_utc(exp), nonce, ph])
    digest = hashlib.sha256(canon.encode()).digest()
    sig = priv.sign(digest, ec.ECDSA(Prehashed(hashes.SHA256())))
    sql(f"UPDATE commands SET signature=decode('{sig.hex()}','hex') WHERE id='{cmd_id}'::uuid;")
    print("ENQUEUED", host, cmd_id)
    print("  canon", canon)
    priv.public_key().verify(sig, digest, ec.ECDSA(Prehashed(hashes.SHA256())))
    print("  SELF_VERIFY_OK")

print("DONE")
