# Compatibility Recipe Hub

A **recipe** is a small JSON file describing how to rehabilitate one *known* legacy
application build: its PE SHA-256 fingerprint, the `wincompat32.dll` toggles it needs,
and optional INI coordinate clamping. Recipes are metadata only.

That restriction is deliberate. This directory is meant to be shared publicly, so a
recipe may never contain:

- an absolute path (`C:\...`, `\\server\share`, `/usr/...`);
- a path segment of `..`;
- an embedded binary, base64 blob or `MZ`/`TVqQ` payload;
- a string longer than 4096 characters.

`gentool list-recipes`, `gentool match-recipe` and `gentool apply-recipe` all reject a
recipe that breaks these rules, so a hosted recipe cannot smuggle code or steer a tool
outside the directory the user selected.

## Layout

```
profiles/
├── README.md      # this file
├── schema.json    # JSON Schema (draft-07) for recipe files
└── <id>.json      # one recipe per file
```

## Format

```json
{
  "schema": 1,
  "id": "mfc42-offscreen-9x",
  "name": "MFC 4.2 app with off-screen sentinel coordinates",
  "description": "Windows the app parks at 10000/10043 after a monitor change.",
  "vendor": "Example Vendor",
  "product": "LegacyApp",
  "version": "9.0",
  "targets": [
    { "file": "app.exe", "sha256": "<64 lowercase hex characters>", "machine": "x86" }
  ],
  "remediation": {
    "shim": { "FixEnableWindow": true, "FixOffscreenCoords": true, "SpoofWin7": false },
    "ini": { "pattern": "*.ini", "clamp_x": 40, "clamp_y": 80 }
  },
  "references": ["https://example.com/compat-notes"],
  "license": "MIT"
}
```

`targets[].sha256` is the only mandatory fingerprint. Get it with:

```powershell
python -c "import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],'rb').read()).hexdigest())" C:\LegacyApp\app.exe
```

A recipe with no matching hash is refused by `apply-recipe` unless `--force` is passed,
so a recipe for one vendor build is never applied to another.

## Usage

```powershell
# Validate every recipe in the hub and list them
python src\gentool_cli.py list-recipes profiles

# Which recipes fit this executable?
python src\gentool_cli.py match-recipe C:\LegacyApp\app.exe --hub profiles

# Apply one: writes wincompat.ini next to the EXE and clamps INI coordinates
python src\gentool_cli.py apply-recipe profiles\mfc42-offscreen-9x.json C:\LegacyApp --dry-run
python src\gentool_cli.py apply-recipe profiles\mfc42-offscreen-9x.json C:\LegacyApp
```

`apply-recipe` writes `wincompat.ini`, which `wincompat32.dll` reads at
`DLL_PROCESS_ATTACH` (see [RUNTIME_SHIM.md](../docs/RUNTIME_SHIM.md)). Launching the app
through `WinCompatLaunch32.exe` - or the shim shortcut from
`create-shim-shortcut` - picks the file up automatically.

## Contributing a recipe

1. Copy the template in [examples/sample_recipe.json](../examples/sample_recipe.json).
2. Replace the placeholder hash with the real SHA-256 of your build.
3. Keep `id` unique and stable; bump it rather than silently changing behaviour.
4. Run `python src\gentool_cli.py list-recipes profiles` and make sure the file reports
   `ok`.
5. Do not attach the application, its installer or any extracted files.
