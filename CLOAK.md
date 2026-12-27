# pass_cloak.py — Ofuscador de metadatos para `passage` (`age`) y `pass` (`GPG`)

Aunque `passage` y `pass` cifran el contenido de cada archivo, la estructura de carpetas y los nombres de archivo (`Bancos/BBVA.age`, `Correo/Gmail.gpg`) permanecen visibles en texto plano en el sistema de archivos y en cualquier repositorio Git remoto.

**`pass_cloak.py`** resuelve esta fuga de privacidad aplanando todo el arbol de directorios y renombrando cada entrada a un identificador hexadecimal aleatorio de 128 bits (`secrets.token_hex(16)`), mientras guarda el mapa de correspondencia real cifrado dentro de **`_indice_ofuscador_metadatos.age`** (o **`_indice_ofuscador_metadatos.gpg`**) para todos los destinatarios configurados en `.age-recipients` o `.gpg-id`.

## Como funciona
1. **Aplanado y aleatorizacion (`hide`)**: Mueve todas las entradas `.age`/`.gpg` a la raiz del almacen con nombres aleatorios y elimina las carpetas vacias.
2. **Indice maestro cifrado**: Guarda un diccionario JSON `{ "hash.age": "Ruta/Original.age" }` cifrado en memoria hacia `_indice_ofuscador_metadatos.age` (o `.gpg`) usando tus claves publicas.
3. **Consulta sin desofuscar (`find` / `show`)**: Descifra el indice unicamente en memoria RAM para localizar el hash correspondiente y mostrar la contraseña con `passage show` o `pass show` sin volver a escribir nombres reales en disco.
4. **Restauracion completa (`reveal`)**: Reconstruye todas las carpetas y nombres originales y elimina el archivo indice.

## Uso rapido
```bash
chmod +x pass_cloak.py

# 1. Simular antes de renombrar nada (autodetecta age o gpg)
./pass_cloak.py hide

# 2. Ofuscar todo el almacen (ideal antes de hacer passage git push / pass git push)
./pass_cloak.py hide --apply

# 3. Buscar y consultar entradas sin desofuscar el disco
./pass_cloak.py find banco
./pass_cloak.py show gmail

# 4. Restaurar carpetas y nombres originales
./pass_cloak.py reveal --apply

# Forzar motor concreto si tienes ambos almacenes:
./pass_cloak.py -b age hide --apply
./pass_cloak.py -b gpg show gmail
```
