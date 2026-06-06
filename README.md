Decrypt **The Complete New Yorker** "Secure-DjVu" (`SDJVFORM`) files into standard DjVu (and PDF).


## `tny_decrypt.py`

A standalone, pure-Python decryptor. No third-party packages, no viewer DLL needed (the Blowfish
constants are embedded). 

Requires [`uv`](https://docs.astral.sh/uv/); `--bundle`/`--pdf` need `djvulibre` (`djvm`, `ddjvu`) on `PATH`.

```bash
# decrypt one issue into ./<name>_dec/ as per-page standard .djvu files
uv run tny_decrypt.py 1925_02_21.djvu

# also bundle into a single multipage .djvu and export a PDF
uv run tny_decrypt.py 1925_02_21.djvu --bundle --pdf -o out/
```

Options: `-o/--outdir` (default `<input>_dec/`), `--bundle`, `--pdf`, `--no-verify`.
On start it checks the recovered key against each file's on-disc key-seal (BLFS oracle) and aborts
if it doesn't match.


