#!/usr/bin/env python3
import argparse, json, os, secrets, shutil, subprocess, sys, tempfile
from crypto_backend import detect_backend, encrypt_bytes, decrypt_bytes

def get_ram_workdir():
    base = "/dev/shm" if os.path.isdir("/dev/shm") and os.access("/dev/shm", os.W_OK) else None
    return tempfile.mkdtemp(prefix="cloak_ram_", dir=base)

def main() -> None:
    p = argparse.ArgumentParser(description="Ofusca y restaura metadatos en passage (age) o pass (gpg). Simula por defecto.")
    p.add_argument("-b", "--backend", choices=["age", "gpg"], default=None, help="Motor: age (passage) o gpg (pass)")
    p.add_argument("-s", "--store", default=None, help="Ruta personalizada del almacen")
    sub = p.add_subparsers(dest="cmd", required=True)

    p_h = sub.add_parser("hide", help="Aleatorizar nombres y aplanar carpetas (simulacion por defecto)")
    p_h.add_argument("--apply", action="store_true", help="Aplicar cambios reales en el almacen")

    p_r = sub.add_parser("reveal", help="Restaurar nombres originales (simulacion por defecto)")
    p_r.add_argument("--apply", action="store_true", help="Aplicar restauracion real en el almacen")

    p_f = sub.add_parser("find", help="Buscar rutas reales en RAM sin desofuscar el disco")
    p_f.add_argument("query", nargs="?", default="")

    p_sh = sub.add_parser("show", help="Mostrar contraseña por nombre real sin desofuscar")
    p_sh.add_argument("query")
    args = p.parse_args()

    backend, store_dir = detect_backend(args.backend, args.store)
    ext = ".age" if backend == "age" else ".gpg"
    idx_name = f"_indice_ofuscador_metadatos{ext}"
    idx_path = os.path.join(store_dir, idx_name)

    if args.cmd == "hide":
        if os.path.exists(idx_path):
            sys.exit(f"[AVISO] Ya existe {idx_name}. Ejecuta reveal antes.")
        targets = []
        for root, dirs, files in os.walk(store_dir):
            dirs[:] = [d for d in dirs if not d.startswith(".")]
            for fn in files:
                if fn.endswith(ext) and fn != idx_name:
                    fp = os.path.join(root, fn)
                    targets.append((fp, os.path.relpath(fp, store_dir)))
        if not targets:
            sys.exit("[INFO] No hay entradas para ofuscar.")

        mapping, used = {}, set()
        plan = []
        for fp, rp in sorted(targets, key=lambda x: x[1]):
            obf = f"{secrets.token_hex(16)}{ext}"
            while obf in used:
                obf = f"{secrets.token_hex(16)}{ext}"
            used.add(obf)
            mapping[obf] = rp
            plan.append((fp, rp, obf))

        if not args.apply:
            for _, rp, obf in plan:
                print(f"  [SIMULACION] {rp} -> {obf}")
            print(f"\n[DRY-RUN] {len(plan)} entradas listas. Añade --apply para ejecutar en RAM y aplicar.")
            return

        work = get_ram_workdir()
        try:
            stage = os.path.join(work, "stage")
            os.makedirs(stage)
            for fp, _, obf in plan:
                shutil.copy2(fp, os.path.join(stage, obf))
            stage_idx = os.path.join(stage, idx_name)
            encrypt_bytes(backend, store_dir, stage_idx, json.dumps(mapping, ensure_ascii=False, indent=2).encode("utf-8"))
            # Verificar integridad descifrando el indice en RAM antes de tocar el almacen real
            check = json.loads(decrypt_bytes(backend, stage_idx).decode("utf-8"))
            assert len(check) == len(plan), "Fallo verificando indice cifrado"

            for fp, _, _ in plan:
                os.remove(fp)
            for root, dirs, _ in os.walk(store_dir, topdown=False):
                if root != store_dir and not os.path.basename(root).startswith(".") and not os.listdir(root):
                    os.rmdir(root)
            for fn in os.listdir(stage):
                shutil.move(os.path.join(stage, fn), os.path.join(store_dir, fn))
            print(f"[ OK ] {len(plan)} entradas ofuscadas y verificadas en RAM ({backend.upper()}).")
        finally:
            shutil.rmtree(work, ignore_errors=True)

    elif args.cmd == "reveal":
        if not os.path.exists(idx_path):
            sys.exit(f"[ERROR] No existe {idx_name}.")
        mapping = json.loads(decrypt_bytes(backend, idx_path).decode("utf-8"))
        if not args.apply:
            for obf, rp in sorted(mapping.items(), key=lambda x: x[1]):
                print(f"  [SIMULACION] {obf} -> {rp}")
            print(f"\n[DRY-RUN] {len(mapping)} entradas listas para restaurar. Añade --apply para ejecutar.")
            return

        work = get_ram_workdir()
        try:
            stage = os.path.join(work, "stage")
            os.makedirs(stage)
            for obf, rp in mapping.items():
                src = os.path.join(store_dir, obf)
                if not os.path.exists(src):
                    sys.exit(f"[ERROR] Falta archivo {obf}, operacion abortada sin tocar el almacen.")
                dst = os.path.join(stage, rp)
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                shutil.copy2(src, dst)

            for obf in mapping:
                os.remove(os.path.join(store_dir, obf))
            os.remove(idx_path)
            for root, dirs, files in os.walk(stage):
                rel = os.path.relpath(root, stage)
                target_dir = store_dir if rel == "." else os.path.join(store_dir, rel)
                os.makedirs(target_dir, exist_ok=True)
                for fn in files:
                    shutil.move(os.path.join(root, fn), os.path.join(target_dir, fn))
            print(f"[ OK ] {len(mapping)} entradas restauradas de forma atomica y {idx_name} eliminado.")
        finally:
            shutil.rmtree(work, ignore_errors=True)

    elif args.cmd in ("find", "show"):
        if not os.path.exists(idx_path):
            sys.exit(f"[ERROR] No existe {idx_name}.")
        mapping = json.loads(decrypt_bytes(backend, idx_path).decode("utf-8"))
        q = args.query.lower()
        matches = [(obf, rp[:-len(ext)]) for obf, rp in sorted(mapping.items(), key=lambda x: x[1]) if q in rp.lower()]
        if args.cmd == "find":
            for obf, clean in matches:
                print(f"  {clean:<45} -> {obf[:-len(ext)]}")
            print(f"\nTotal: {len(matches)}")
        else:
            if not matches:
                sys.exit(f"[INFO] Sin coincidencias: {args.query}")
            cli = "passage" if backend == "age" else "pass"
            subprocess.run([cli, "show", matches[0][0][:-len(ext)]], check=False)

if __name__ == "__main__":
    main()
