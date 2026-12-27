#!/usr/bin/env python3
import argparse, json, os, secrets, subprocess, sys
from crypto_backend import detect_backend, encrypt_bytes, decrypt_bytes

def main() -> None:
    p = argparse.ArgumentParser(description="Ofusca y restaura metadatos en passage (age) o pass (gpg).")
    p.add_argument("-b", "--backend", choices=["age", "gpg"], default=None, help="Motor: age (passage) o gpg (pass)")
    p.add_argument("-s", "--store", default=None, help="Ruta personalizada del almacen")
    sub = p.add_subparsers(dest="cmd", required=True)
    p_h = sub.add_parser("hide", help="Aleatorizar nombres y aplanar carpetas")
    p_h.add_argument("-l", "--dry-run", action="store_true")
    p_r = sub.add_parser("reveal", help="Restaurar nombres originales desde _indice_ofuscador_metadatos")
    p_r.add_argument("-l", "--dry-run", action="store_true")
    p_f = sub.add_parser("find", help="Buscar rutas reales sin desofuscar")
    p_f.add_argument("query", nargs="?", default="")
    p_sh = sub.add_parser("show", help="Mostrar contraseña por nombre real sin desofuscar")
    p_sh.add_argument("query")
    args = p.parse_args()

    backend, store_dir = detect_backend(args.backend, args.store)
    ext = ".age" if backend == "age" else ".gpg"
    idx_name = f"_indice_ofuscador_metadatos{ext}"
    idx_path = os.path.join(store_dir, idx_name)

    if args.cmd == "hide":
        if os.path.exists(idx_path): sys.exit(f"[AVISO] Ya existe {idx_name}.")
        targets = []
        for root, dirs, files in os.walk(store_dir):
            dirs[:] = [d for d in dirs if not d.startswith(".")]
            for fn in files:
                if fn.endswith(ext) and fn != idx_name:
                    fp = os.path.join(root, fn)
                    targets.append((fp, os.path.relpath(fp, store_dir)))
        mapping, used = {}, set()
        for fp, rp in sorted(targets, key=lambda x: x[1]):
            obf = f"{secrets.token_hex(16)}{ext}"
            while obf in used: obf = f"{secrets.token_hex(16)}{ext}"
            used.add(obf)
            mapping[obf] = rp
            if args.dry_run: print(f"  [SIMULACION] {rp} -> {obf}")
            else: os.rename(fp, os.path.join(store_dir, obf))
        if not args.dry_run and mapping:
            encrypt_bytes(backend, store_dir, idx_path, json.dumps(mapping, ensure_ascii=False, indent=2).encode("utf-8"))
            for root, dirs, _ in os.walk(store_dir, topdown=False):
                if root != store_dir and not os.path.basename(root).startswith(".") and not os.listdir(root): os.rmdir(root)
            print(f"[ OK ] {len(mapping)} entradas ofuscadas ({backend.upper()}) en {idx_name}.")

    elif args.cmd == "reveal":
        if not os.path.exists(idx_path): sys.exit(f"[ERROR] No existe {idx_name}.")
        mapping = json.loads(decrypt_bytes(backend, idx_path).decode("utf-8"))
        for obf, rp in sorted(mapping.items(), key=lambda x: x[1]):
            src, dst = os.path.join(store_dir, obf), os.path.join(store_dir, rp)
            if args.dry_run: print(f"  [SIMULACION] {obf} -> {rp}")
            elif os.path.exists(src):
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                os.rename(src, dst)
        if not args.dry_run:
            os.remove(idx_path)
            print(f"[ OK ] {len(mapping)} entradas restauradas y {idx_name} eliminado.")

    elif args.cmd in ("find", "show"):
        if not os.path.exists(idx_path): sys.exit(f"[ERROR] No existe {idx_name}.")
        mapping = json.loads(decrypt_bytes(backend, idx_path).decode("utf-8"))
        q = args.query.lower()
        matches = [(obf, rp[:-len(ext)]) for obf, rp in sorted(mapping.items(), key=lambda x: x[1]) if q in rp.lower()]
        if args.cmd == "find":
            for obf, clean in matches: print(f"  {clean:<45} -> {obf[:-len(ext)]}")
            print(f"\nTotal: {len(matches)}")
        else:
            if not matches: sys.exit(f"[INFO] Sin coincidencias: {args.query}")
            cli = "passage" if backend == "age" else "pass"
            subprocess.run([cli, "show", matches[0][0][:-len(ext)]], check=False)

if __name__ == "__main__": main()
