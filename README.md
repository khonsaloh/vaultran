# kdbx2pass

Suite bidireccional ligera, segura y multihilo para migrar contraseñas y codigos 2FA (TOTP) directamente entre **KeePass (`.kdbx`)** y **`passage` (`age`) / `pass` (`OpenPGP/GPG`)**, con soporte multiclave y ofuscacion de metadatos.

## Flujo criptografico bidireccional en memoria (cero texto plano en disco)

```text
                    +---------------------------------------+
                    |      Archivo KeePass (.kdbx)          |
                    |   (Cifrado AES-256 / Argon2 + Keyfile) |
                    +-------------------+-------------------+
                                        ^
                     import [kdbx2pass] | export [pass2kdbx]
                                        v
                    +---------------------------------------+
                    |    Memoria RAM (stdin / stdout pipe)  |
                    |      Multihilo (ThreadPoolExecutor)   |
                    +---------+-------------------+---------+
                              ^                   ^
             Motor: age       |                   |      Motor: GPG
         (.age-recipients)    |                   |      (.gpg-id)
                              v                   v
             +------------------------+   +------------------------+
             |  passage (~/.passage)  |   | pass (~/.password-store)|
             |     Archivos .age      |   |     Archivos .gpg      |
             +-----------+------------+   +------------+-----------+
                         ^                             ^
                         +--------------+--------------+
                                        |
                             [pass_cloak.py hide/reveal]
                                        v
                    +---------------------------------------+
                    |   Almacen ofuscado listo para Git     |
                    |  8f14e45f...age + _indice_ofuscador   |
                    +---------------------------------------+
```

## Arquitectura modular
- **`crypto_backend.py`**: Capa criptografica unificada con autodeteccion de motor (`age` / `passage` o `gpg` / `pass`) y cifrado simultaneo para multiples destinatarios (`.age-recipients` o `.gpg-id`).
- **`kdbx2pass.py`**: Lee directamente un `.kdbx` cifrado en memoria (`pykeepass`) y cifra cada entrada `.age` o `.gpg` en paralelo usando todos los nucleos de la CPU.
- **`pass2kdbx.py`**: Descifra en paralelo las entradas de `~/.passage/store` o `~/.password-store` en memoria y construye un archivo `.kdbx` cifrado con grupos y TOTP.
- **`pass_cloak.py`**: Ofusca los nombres de carpetas y archivos a hashes aleatorios de 128 bits, guardando el mapa real cifrado en `_indice_ofuscador_metadatos.age` o `_indice_ofuscador_metadatos.gpg` (ver [CLOAK.md](./CLOAK.md)).
- **`run_clean.sh`**: Lanzador unico en `/tmp` que instala `pykeepass` en un entorno virtual efimero y lo borra automaticamente al terminar (`trap`).

## Caracteristicas principales
- **Cero exposicion en disco**: No requiere exportar archivos `.xml` ni `.csv` en texto plano.
- **Doble motor (`age` y `OpenPGP/GPG`)**: Autodetecta `~/.passage/store` (`.age-recipients`) o `~/.password-store` (`.gpg-id`), o permite forzarlo con `-b age` / `-b gpg`.
- **Soporte multiclave real**: Cifra cada entrada para multiples claves publicas a la vez (PC, movil Termux, llaves SSH `ed25519` o subkeys GPG).
- **Cifrado y descifrado multihilo**: Aprovecha `ThreadPoolExecutor` con todos los hilos disponibles.
- **Metadatos y 2FA completos**: Preserva `Password`, `UserName`, `URL`, `Notes` y URIs `otpauth://totp/...`.

## Requisitos
- `python3` (con soporte `venv`)
- `age` + `passage` (recomendado) y/o `gpg` + `pass`

## Uso rapido
```bash
chmod +x crypto_backend.py kdbx2pass.py pass2kdbx.py pass_cloak.py run_clean.sh

# 1. KeePass (.kdbx) -> passage (age) o pass (gpg)
./run_clean.sh import mi_base.kdbx            # Simular rutas (dry-run por defecto)
./run_clean.sh import mi_base.kdbx --apply       # Ejecutar importacion real
./run_clean.sh import mi_base.kdbx -b age --apply
./run_clean.sh import mi_base.kdbx -o "Correo" --apply
./run_clean.sh import mi_base.kdbx -k llave.keyx --apply

# 2. passage (age) o pass (gpg) -> KeePass (.kdbx)
./run_clean.sh export backup.kdbx             # Simular entradas (dry-run por defecto)
./run_clean.sh export backup.kdbx --apply        # Crear .kdbx real
./run_clean.sh export backup.kdbx -b gpg --apply
```

## Opciones disponibles
- `-b`, `--backend {age,gpg}`: fuerza el motor criptografico (por defecto autodetectado).
- `-s`, `--store RUTA`: ruta personalizada del almacen (`~/.passage/store` o `~/.password-store`).
- `--apply`: aplica los cambios reales en disco (por defecto todos los comandos ejecutan una simulacion segura `dry-run` sin modificar nada).
- `-o`, `--only TEXTO`: filtra entradas o grupos que contengan `TEXTO`.
- `-k`, `--keyfile RUTA`: usa un archivo llave adicional (`.keyx` / `.key`).
- `-r`, `--root CARPETA`: subcarpeta destino dentro del almacen (`import`).
- `--include-trash`: incluye la papelera de KeePass (`import`).
- `--no-git`: evita hacer `git commit` automatico (`import`).
