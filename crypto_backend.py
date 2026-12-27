#!/usr/bin/env python3
import os, subprocess, sys

def detect_backend(backend_arg=None, store_arg=None):
    if backend_arg in ("age", "gpg"):
        backend = backend_arg
    elif store_arg and os.path.exists(os.path.join(store_arg, ".age-recipients")):
        backend = "age"
    elif store_arg and os.path.exists(os.path.join(store_arg, ".gpg-id")):
        backend = "gpg"
    elif os.path.isdir(os.path.expanduser("~/.passage/store")):
        backend = "age"
    else:
        backend = "gpg"

    if store_arg:
        store_dir = os.path.expanduser(store_arg)
    elif backend == "age":
        store_dir = os.environ.get("PASSAGE_DIR", os.path.expanduser("~/.passage/store"))
    else:
        store_dir = os.environ.get("PASSWORD_STORE_DIR", os.path.expanduser("~/.password-store"))

    return backend, store_dir

def get_recipients_file(backend, store_dir):
    fname = ".age-recipients" if backend == "age" else ".gpg-id"
    fpath = os.path.join(store_dir, fname)
    if not os.path.exists(fpath):
        sys.exit(f"[ERROR] No existe {fpath}. Configura tus claves publicas (una por linea).")
    return fpath

def get_age_identity():
    id_file = os.environ.get("PASSAGE_IDENTITIES_FILE", os.path.expanduser("~/.passage/identities"))
    if not os.path.exists(id_file):
        sys.exit(f"[ERROR] No existe el archivo de clave privada age: {id_file}")
    return id_file

def encrypt_bytes(backend, store_dir, out_path, payload: bytes):
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    rec_file = get_recipients_file(backend, store_dir)
    if backend == "age":
        cmd = ["age", "-R", rec_file, "-o", out_path]
    else:
        with open(rec_file, "r", encoding="utf-8") as f:
            keys = [l.strip() for l in f if l.strip() and not l.startswith("#")]
        cmd = ["gpg", "--batch", "--yes", "--quiet", "-e"]
        for k in keys:
            cmd.extend(["-r", k])
        cmd.extend(["-o", out_path])
    subprocess.run(cmd, input=payload, check=True)

def decrypt_bytes(backend, in_path) -> bytes:
    if backend == "age":
        cmd = ["age", "-d", "-i", get_age_identity(), in_path]
    else:
        cmd = ["gpg", "--batch", "--quiet", "-d", in_path]
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)
    return proc.stdout
