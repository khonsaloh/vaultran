#!/usr/bin/env python3
import argparse, concurrent.futures, getpass, os, shutil, sys, tempfile
from pykeepass import create_database
from crypto_backend import detect_backend, decrypt_bytes

def get_ram_workdir():
    base = "/dev/shm" if os.path.isdir("/dev/shm") and os.access("/dev/shm", os.W_OK) else None
    return tempfile.mkdtemp(prefix="pass2kdbx_ram_", dir=base)

def parse_content(raw_text: str) -> dict:
    lines = raw_text.splitlines()
    password = lines[0] if lines else ""
    username = url = otp = ""
    notes = []
    for line in lines[1:]:
        low = line.lower()
        if low.startswith(("username:", "user:", "login:")) and not username: username = line.split(":", 1)[1].strip()
        elif low.startswith("url:") and not url: url = line.split(":", 1)[1].strip()
        elif line.startswith("otpauth://") and not otp: otp = line.strip()
        elif low.startswith("notes:"):
            n = line.split(":", 1)[1].strip()
            if n: notes.append(n)
        elif line.strip() == "---------": notes.append("\n--- Entrada fusionada ---")
        else: notes.append(line)
    return {"password": password, "username": username, "url": url, "otp": otp, "notes": "\n".join(notes).strip()}

def get_or_create_group(kp, parts):
    cur = kp.root_group
    for p in parts:
        found = next((g for g in cur.subgroups if g.name == p), None)
        cur = found if found is not None else kp.add_group(cur, p)
    return cur

def main() -> None:
    p = argparse.ArgumentParser(description="Exporta passage (age) o pass (gpg) a .kdbx cifrado en paralelo. Simula por defecto.")
    p.add_argument("out_kdbx", help="Ruta del archivo .kdbx de salida")
    p.add_argument("-b", "--backend", choices=["age", "gpg"], default=None, help="Motor: age (passage) o gpg (pass)")
    p.add_argument("-s", "--store", default=None, help="Ruta personalizada del almacen")
    p.add_argument("-k", "--keyfile", default=None, help="Archivo llave opcional (.keyx / .key)")
    p.add_argument("-o", "--only", default="", help="Filtrar entradas que contengan TEXTO")
    p.add_argument("--apply", action="store_true", help="Crear archivo .kdbx real (sin este flag solo simula)")
    args = p.parse_args()

    backend, store_dir = detect_backend(args.backend, args.store)
    ext = ".age" if backend == "age" else ".gpg"
    if not os.path.isdir(store_dir): sys.exit(f"[ERROR] No existe {store_dir}")

    only_q = args.only.lower()
    targets = []
    for root, dirs, files in os.walk(store_dir):
        dirs[:] = [d for d in dirs if not d.startswith(".")]
        for fn in files:
            if fn.endswith(ext) and not fn.startswith("_indice_ofuscador_metadatos"):
                fp = os.path.join(root, fn)
                rp = os.path.relpath(fp, store_dir)[:-len(ext)]
                if only_q and only_q not in rp.lower(): continue
                targets.append((fp, rp))

    targets.sort(key=lambda x: x[1])
    total = len(targets)
    print(f"[>>>>] Motor: {backend.upper()} ({store_dir}) | {total} entradas detectadas.")
    if not total: return
    if not args.apply:
        for _, rp in targets: print(f"  [SIMULACION] {rp}")
        print(f"\n[DRY-RUN] {total} entradas listas. Añade --apply para construir {args.out_kdbx} en RAM.")
        return

    pwd1 = getpass.getpass(f"Nueva contraseña maestra para {args.out_kdbx}: ")
    pwd2 = getpass.getpass("Repite la contraseña maestra: ")
    if pwd1 != pwd2 or not pwd1: sys.exit("[ERROR] Las contraseñas no coinciden o estan vacias.")

    decrypted = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=os.cpu_count() or 4) as pool:
        futs = {pool.submit(decrypt_bytes, backend, fp): rp for fp, rp in targets}
        for idx, fut in enumerate(concurrent.futures.as_completed(futs), 1):
            rp = futs[fut]
            decrypted[rp] = fut.result().decode("utf-8", errors="replace")
            sys.stdout.write(f"\r  Descifrando ({backend}) en RAM: {idx}/{total} ({idx*100//total}%)")
            sys.stdout.flush()

    work = get_ram_workdir()
    try:
        stage_kdbx = os.path.join(work, "output.kdbx")
        print("\n[>>>>] Construyendo .kdbx cifrado en RAM...")
        kp = create_database(stage_kdbx, password=pwd1, keyfile=args.keyfile)
        del pwd1, pwd2
        for rp in sorted(decrypted):
            parts = rp.split(os.sep)
            grp = get_or_create_group(kp, parts[:-1])
            f = parse_content(decrypted[rp])
            ent = kp.add_entry(grp, parts[-1], f["username"], f["password"], url=f["url"], notes=f["notes"])
            if f["otp"]: ent.otp = f["otp"]
        kp.save()
        decrypted.clear()
        out_dir = os.path.dirname(os.path.abspath(args.out_kdbx))
        os.makedirs(out_dir, exist_ok=True)
        shutil.move(stage_kdbx, args.out_kdbx)
    finally:
        shutil.rmtree(work, ignore_errors=True)

    print(f"[ OK ] Exportacion atomica completada en {args.out_kdbx} ({total} entradas).")

if __name__ == "__main__": main()
