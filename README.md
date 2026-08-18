# mobsentinel

Framework/agente para **Claude Code** que asiste a un investigador de seguridad en
el pentest de aplicaciones **móviles** (Android-first, diseño con paridad iOS),
siguiendo **OWASP Mobile Top 10 (2024)** y **OWASP MASVS/MASTG**.

El "producto" no es una app compilada: es un conjunto de **agentes, skills, scripts
y metodología** que dirigen a Claude Code a través de un pentest mobile reproducible,
con tracking de checklist, base de conocimiento (SQLite) y verificación humana
obligatoria antes de reportar cualquier hallazgo.

> ⚠️ **Uso autorizado únicamente.** Esta herramienta es para testing de seguridad
> **con autorización explícita** (pentest contratado, CTF, investigación, defensa).
> Usarla contra sistemas o apps sin permiso es ilegal. Vos sos responsable de operar
> dentro de tu alcance legal. Ver [`SECURITY.md`](SECURITY.md).

## Modelo multi-engagement

Un solo framework, muchos targets aislados. Cada engagement vive bajo
`targets/<name>/` y se selecciona **siempre** de forma explícita con `--engagement`.
No se duplica la carpeta del framework por target.

```
mobsentinel/                   ← el framework (versionado)
├── .claude/                   ← agents + skills (MASVS/MASTG)
├── scripts/                   ← tooling (lib/target.sh resuelve el engagement)
├── docs/  templates/  frida-scripts/
├── CLAUDE.md                  ← metodología, apunta a targets/<engagement>/
└── targets/                   ← data por-engagement (GITIGNORED)
    └── <name>/  scope/ target/ results/ reports/ data/ poc/ frida-scripts/
```

Toda la data del engagement (APK, scope con credenciales, resultados, DBs, reportes)
vive bajo `targets/<name>/`, que está **gitignored**: nunca se commitea al repo.

## Requisitos

- **Claude Code**.
- Herramientas externas en el `PATH` (según las fases que uses):
  apktool, jadx, dex2jar, apkleaks, frida/frida-tools, objection, MobSF (Docker),
  drozer, nuclei, adb, sqlite3, jq. Utilidades: `bash` ≥ 4.4, GNU `realpath`.
- Opcional: Burp Suite (+ mcp-proxy), HexStrike AI.

## Instalación

```bash
git clone <este-repo> mobsentinel
cd mobsentinel
cp env.example .env        # completá tus valores (.env está gitignored)
```

### Variables de entorno
Claude Code **no** carga `.env` automáticamente: exportá las variables antes de
iniciar la sesión (ver [`env.example`](env.example)):

```bash
set -a; source .env; set +a
```

### MCP: frida-mcp (dependencia externa)
`frida-mcp` NO se incluye en este repo. Instalalo por separado
([cbxss/frida-mcp](https://github.com/cbxss/frida-mcp)):

```bash
git clone https://github.com/cbxss/frida-mcp.git
cd frida-mcp
uv pip install -e .            # instala el binario `frida-mcp` en el PATH
cd agent && npm install && npm run build   # build del agente Node
```

Este repo trae `.mcp.json` versionado que declara `frida-mcp` (resuelto desde el
PATH, o vía la variable `FRIDA_MCP_BIN`). Flujo recomendado:

1. Instalá el binario externo (arriba) y exportá tus variables.
2. Abrí Claude Code **en este repositorio**.
3. Cuando Claude te lo pida, **aprobá el MCP de proyecto** (`.mcp.json`).
4. Usá `claude mcp add` **solo** como alternativa si NO vas a usar el `.mcp.json`
   versionado — mezclar ambos duplica scopes y confunde la config.

### MCPs opcionales (Burp / HexStrike / mobile-mcp)
Están en [`.mcp.optional.json.example`](.mcp.optional.json.example), que **no** se
autodescubre. Para usarlos: copiá las entradas que necesites a tu `.mcp.json` (o a
`.mcp.local.json`, gitignored), o arrancá con `claude --mcp-config .mcp.optional.json.example`.
Requieren `MCP_PROXY_JAR` (Burp) / el server de HexStrike corriendo.

## Uso (quickstart)

```bash
# 1) Crear un engagement nuevo
./scripts/init-target.sh --engagement acme

# 2) Poné el APK/IPA y completá el scope
cp ~/acme.apk targets/acme/target/
$EDITOR targets/acme/scope/target-info.md      # completá los [COMPLETAR]

# 3) Abrí la sesión de Claude con el engagement activo
./scripts/claude-engagement.sh --engagement acme
```

Dentro de la sesión, el agente sigue la metodología de 5 fases de `CLAUDE.md`.
Todos los scripts se invocan con `--engagement <name>`, por ejemplo:

```bash
./scripts/recon-fusion.sh --engagement acme
./scripts/knowledge-db.sh --engagement acme query --rejected
./scripts/checklist-tracker.sh --engagement acme report
```

## Metodología (resumen)

`Recon → Static → Dynamic → Network → Findings`, con:
- **Checklist tracker** (`docs/checklists/master-checklist.md` + `phase-mapping.json`).
- **Knowledge DB** (SQLite) con gates de promoción `HYPOTHESIS → REPRODUCED → CONFIRMED`.
- **Verificación humana obligatoria**: ningún finding llega a `reports/findings.md`
  sin confirmación explícita.

## Pruebas offline

Las pruebas versionadas no requieren dispositivo, Burp, MobSF ni otros servicios:

```bash
./tests/run.sh
```

La suite cubre 17 casos del contrato multi-engagement y 33 checks de scaffolding,
aislamiento, persistencia segura con `--force` y bases SQLite por engagement. Para
los gates estáticos:

```bash
find . -path './.git' -prune -o -type f -name '*.sh' -print0 | xargs -0 -n1 bash -n
find . -path './.git' -prune -o -type f -name '*.sh' -print0 | xargs -0 shellcheck
gitleaks dir . --config .gitleaks.toml
```

## Seguridad y datos de clientes

- **Nunca** commitees data de clientes. Todo lo sensible vive bajo `targets/`
  (gitignored), y `.gitignore` bloquea además `*.apk *.ipa *.db *.burp *.pdf *.pem *.key`…
- Los nombres de engagement se validan y las rutas se confinan dentro de `targets/`
  (anti-path-traversal, anti-symlink) en `scripts/lib/target.sh`.
- Reporte de vulnerabilidades del framework: [`SECURITY.md`](SECURITY.md).

## Licencia

[Apache License 2.0](LICENSE). Ver [`NOTICE`](NOTICE) para atribuciones.
