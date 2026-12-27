#!/usr/bin/env python3
import argparse, concurrent.futures, getpass, os, subprocess, sys
from pykeepass import PyKeePass
from crypto_backend import detect_backend, get_recipients_file, encrypt_bytes

def sanitize(name: str) -> str:
    return (name or "Untitled").strip().replace("/", "-")

def main() -> None:
    p = argparse.ArgumentParser(description="Migra .kdbx cifrado a passage (age) o pass (gpg) en paralelo.")
    p.add_argument("kdbx_file", help="Ruta a tu archivo .kdbx")
    p.add_argument("-b", "--backend", choices=["age", "gpg"], default=None, help="Motor: age (passage) o gpg (pass)")
    p.add_argument("-s", "--store", default=None, help="Ruta personalizada del almacen")
    p.add_argument("-k", "--keyfile", default=None, help="Archivo llave opcional (.keyx / .key)")
    p.add_argument("-r", "--root", default="", help="Subcarpeta destino (opcional)")
    p.add_argument("-o", "--only", default="", help="Filtrar entradas o grupos que contengan TEXTO")
    p.add_argument("-l", "--dry-run", action="store_true", help="Previsualizar rutas sin cifrar")
    p.add_argument("--include-trash", action="store_true", help="Incluir la papelera")
    p.add_argument("--no-git", action="store_true", help="No hacer commit automatico en git")
    args = p.parse_args()

    backend, store_dir = detect_backend(args.backend, args.store)
    ext = ".age" if backend == "age" else ".gpg"
    get_recipients_file(backend, store_dir)

    master_pwd = getpass.getpass(f"Contraseña maestra de {args.kdbx_file}: ")
    kp = PyKeePass(args.kdbx_file, password=master_pwd, keyfile=args.keyfile)
    del master_pwd

    entries = {}
    prefix = args.root.strip("/")
    only_q = args.only.lower()

    for entry in kp.entries:
        group_names = [sanitize(g.name) for g in entry.group.path] if entry.group else []
        if not args.include_trash and any(g.lower() in ("recycle bin", "papelera", "trash") for g in group_names):
            continue
        if group_names and group_names[0].lower() in ("root", "database", "keepass"):
            group_names = group_names[1:]
        title = sanitize(entry.title)
        full_path = "/".join(([prefix] if prefix else []) + group_names + [title])
        if only_q and only_q not in full_path.lower():
            continue

        lines = [entry.password or ""]
        if entry.username: lines.append(f"UserName: {entry.username}")
        if entry.url: lines.append(f"URL: {entry.url}")
        otp = entry.otp or entry.get_custom_property("TimeOtp-Secret-Base32")
        if otp: lines.append(otp if otp.startswith("otpauth://") else f"otpauth://totp/{title}?secret={otp.replace(' ', '')}")
        if entry.notes: lines.append(f"Notes: {entry.notes}")

        body = "\n".join(lines) + "\n"
        entries[full_path] = (entries[full_path] + f"---------\n{body}") if full_path in entries else body

    total = len(entries)
    print(f"[>>>>] Motor: {backend.upper()} ({store_dir}) | {total} entradas extraidas.")
    if not total: return
    if args.dry_run:
        for path in sorted(entries): print(f"  [SIMULACION] {path}{ext}")
        return

    with concurrent.futures.ThreadPoolExecutor(max_workers=os.cpu_count() or 4) as pool:
        futs = [pool.submit(encrypt_bytes, backend, store_dir, os.path.join(store_dir, f"{path}{ext}"), data.encode("utf-8")) for path, data in entries.items()]
        for idx, fut in enumerate(concurrent.futures.as_completed(futs), 1):
            fut.result()
            sys.stdout.write(f"\r  Cifrando ({backend}) en paralelo: {idx}/{total} ({idx*100//total}%)")
            sys.stdout.flush()

    print(f"\n[ OK ] Importacion completada con {backend.upper()}!")
    if not args.no_git and os.path.isdir(os.path.join(store_dir, ".git")):
        cli = "passage" if backend == "age" else "pass"
        subprocess.run([cli, "git", "add", "."], check=False)
        subprocess.run([cli, "git", "commit", "-m", f"Import {total} entries from KeePass"], check=False)

if __name__ == "__main__": main()
