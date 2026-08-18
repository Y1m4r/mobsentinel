#!/usr/bin/env python3
"""
mobsf-scan.py — Sube un APK a MobSF, lanza el scan, espera resultado,
extrae solo findings High/Medium, y genera un resumen compacto para el agente.

Uso:
  python3 mobsf-scan.py <ruta_al_apk> --output-dir <targets/<engagement>/results/02-static>
  # o exportando OUTPUT_DIR en el entorno en lugar de --output-dir

Requisitos:
  - MobSF corriendo en Docker (puerto 8000)
  - MOBSF_API_KEY exportada como variable de entorno
    (o se usa la default de MobSF cuando auth está deshabilitado)
  - OUTPUT_DIR (env) o --output-dir: directorio de salida del engagement.
    NO hay default absoluto — debe apuntar a results/02-static del engagement.

El output se guarda en <output-dir>/mobsf-summary.md (compacto)
y el JSON completo en <output-dir>/mobsf-full-report.json
"""

import sys
import os
import json
import time
import hashlib
import requests

# --- Configuración ---
MOBSF_URL = os.environ.get("MOBSF_URL", "http://127.0.0.1:8000")
MOBSF_API_KEY = os.environ.get("MOBSF_API_KEY", "")
OUTPUT_DIR = os.environ.get("OUTPUT_DIR")  # requerido (env o --output-dir); sin default absoluto
MAX_WAIT_SECONDS = 600  # 10 minutos máximo de espera
POLL_INTERVAL = 10      # Cada 10 segundos

HEADERS = {"Authorization": MOBSF_API_KEY}


def wait_for_mobsf():
    """Espera a que MobSF esté listo."""
    print("[*] Esperando a que MobSF esté disponible...")
    for i in range(60):
        try:
            r = requests.get(f"{MOBSF_URL}/api/v1/scans", headers=HEADERS, timeout=5)
            if r.status_code in (200, 401):
                print(f"[✓] MobSF disponible en {MOBSF_URL}")
                return True
        except requests.ConnectionError:
            pass
        time.sleep(5)
    print("[!] MobSF no respondió después de 5 minutos")
    return False


def upload_apk(apk_path):
    """Sube el APK a MobSF y retorna el hash."""
    print(f"[*] Subiendo {apk_path}...")
    with open(apk_path, "rb") as f:
        files = {"file": (os.path.basename(apk_path), f, "application/octet-stream")}
        r = requests.post(f"{MOBSF_URL}/api/v1/upload", files=files, headers=HEADERS)

    if r.status_code != 200:
        print(f"[!] Error al subir: {r.status_code} — {r.text}")
        sys.exit(1)

    data = r.json()
    file_hash = data.get("hash", "")
    scan_type = data.get("scan_type", "apk")
    file_name = data.get("file_name", "")
    print(f"[✓] Subido: {file_name} | hash: {file_hash} | tipo: {scan_type}")
    return file_hash, scan_type, file_name


def start_scan(file_hash, scan_type, file_name):
    """Inicia el escaneo estático."""
    print(f"[*] Iniciando scan para {file_hash}...")
    data = {"hash": file_hash, "scan_type": scan_type, "file_name": file_name}
    r = requests.post(f"{MOBSF_URL}/api/v1/scan", data=data, headers=HEADERS)

    if r.status_code != 200:
        print(f"[!] Error al iniciar scan: {r.status_code} — {r.text}")
        sys.exit(1)

    print("[✓] Scan iniciado. Esperando resultado...")


def wait_for_report(file_hash):
    """Espera a que el reporte esté disponible."""
    elapsed = 0
    while elapsed < MAX_WAIT_SECONDS:
        try:
            r = requests.post(
                f"{MOBSF_URL}/api/v1/report_json",
                data={"hash": file_hash},
                headers=HEADERS,
                timeout=30,
            )
            if r.status_code == 200:
                data = r.json()
                if "report" not in str(data).lower() or "not found" not in str(data).lower():
                    return data
        except Exception:
            pass

        time.sleep(POLL_INTERVAL)
        elapsed += POLL_INTERVAL
        print(f"  ... esperando ({elapsed}s / {MAX_WAIT_SECONDS}s)")

    print("[!] Timeout esperando el reporte")
    sys.exit(1)


def parse_findings(report):
    """Extrae solo findings High y Medium del reporte JSON de MobSF."""
    findings = []

    # --- Manifest Analysis ---
    manifest = report.get("manifest_analysis", [])
    if isinstance(manifest, list):
        for item in manifest:
            sev = item.get("severity", "").lower()
            if sev in ("high", "warning", "medium"):
                findings.append({
                    "category": "Manifest",
                    "severity": "High" if sev in ("high", "warning") else "Medium",
                    "title": item.get("title", "N/A"),
                    "description": item.get("description", "")[:200],
                })

    # --- Code Analysis ---
    code_analysis = report.get("code_analysis", {})
    if isinstance(code_analysis, dict):
        for rule_id, details in code_analysis.items():
            sev = details.get("metadata", {}).get("severity", "").lower()
            if sev in ("high", "medium", "warning"):
                findings.append({
                    "category": "Code",
                    "severity": "High" if sev in ("high", "warning") else "Medium",
                    "title": details.get("metadata", {}).get("description", rule_id)[:150],
                    "description": f"CWE: {details.get('metadata', {}).get('cwe', 'N/A')} | "
                                   f"MASVS: {details.get('metadata', {}).get('masvs', 'N/A')}",
                    "files": list(details.get("files", {}).keys())[:3],
                })

    # --- Binary Analysis ---
    binary = report.get("binary_analysis", [])
    if isinstance(binary, list):
        for item in binary:
            sev = item.get("severity", "").lower()
            if sev in ("high", "medium", "warning"):
                findings.append({
                    "category": "Binary",
                    "severity": "High" if sev in ("high", "warning") else "Medium",
                    "title": item.get("description", "N/A")[:150],
                    "description": item.get("cvss", ""),
                })

    # --- Network Security ---
    network = report.get("network_security", [])
    if isinstance(network, list):
        for item in network:
            sev = item.get("severity", "").lower()
            if sev in ("high", "medium", "warning"):
                findings.append({
                    "category": "Network",
                    "severity": "High" if sev in ("high", "warning") else "Medium",
                    "title": item.get("description", "N/A")[:150],
                    "description": item.get("scope", ""),
                })

    return findings


def generate_summary(report, findings, output_dir):
    """Genera el resumen compacto en markdown para el agente."""
    os.makedirs(output_dir, exist_ok=True)

    # Guardar JSON completo (para referencia, el agente NO lo lee)
    full_path = os.path.join(output_dir, "mobsf-full-report.json")
    with open(full_path, "w") as f:
        json.dump(report, f, indent=2)
    print(f"[✓] Reporte JSON completo: {full_path}")

    # Info básica
    app_name = report.get("app_name", "N/A")
    package = report.get("package_name", "N/A")
    version = report.get("version_name", "N/A")
    sdk_min = report.get("min_sdk", "N/A")
    sdk_target = report.get("target_sdk", "N/A")
    security_score = report.get("security_score", "N/A")

    # Permisos peligrosos
    permissions = report.get("permissions", {})
    dangerous_perms = []
    if isinstance(permissions, dict):
        for perm, info in permissions.items():
            if isinstance(info, dict) and info.get("status") == "dangerous":
                dangerous_perms.append(perm.split(".")[-1])

    # Generar markdown compacto
    lines = [
        f"# MobSF Static Analysis Summary",
        f"",
        f"## App Info",
        f"- **App**: {app_name} ({package})",
        f"- **Version**: {version}",
        f"- **SDK**: min={sdk_min}, target={sdk_target}",
        f"- **Security Score**: {security_score}/100",
        f"",
    ]

    if dangerous_perms:
        lines.append(f"## Dangerous Permissions ({len(dangerous_perms)})")
        for p in dangerous_perms[:10]:
            lines.append(f"- {p}")
        lines.append("")

    high_count = sum(1 for f in findings if f["severity"] == "High")
    med_count = sum(1 for f in findings if f["severity"] == "Medium")

    lines.append(f"## Findings: {high_count} High, {med_count} Medium")
    lines.append("")

    for i, f in enumerate(findings, 1):
        lines.append(f"### [{f['severity']}] {f['category']}: {f['title']}")
        lines.append(f"{f['description']}")
        if f.get("files"):
            lines.append(f"Files: {', '.join(f['files'])}")
        lines.append("")

    if not findings:
        lines.append("No se encontraron findings High/Medium en el scan estático.")
        lines.append("Revisa el reporte completo en mobsf-full-report.json si necesitas más detalle.")

    summary_path = os.path.join(output_dir, "mobsf-summary.md")
    with open(summary_path, "w") as f:
        f.write("\n".join(lines))

    print(f"[✓] Resumen para agente: {summary_path}")
    print(f"    {high_count} High, {med_count} Medium findings")
    return summary_path


def main():
    global OUTPUT_DIR
    args = sys.argv[1:]
    apk_path = None
    i = 0
    while i < len(args):
        a = args[i]
        if a in ("--output-dir", "-o"):
            if i + 1 >= len(args):
                print("[!] --output-dir requiere un valor"); sys.exit(2)
            OUTPUT_DIR = args[i + 1]; i += 2; continue
        if a in ("-h", "--help"):
            print(f"Uso: {sys.argv[0]} <ruta_al_apk> [--output-dir DIR]"); sys.exit(0)
        if apk_path is None:
            apk_path = a; i += 1; continue
        print(f"[!] Argumento inesperado: {a}"); sys.exit(2)

    if apk_path is None:
        print(f"Uso: {sys.argv[0]} <ruta_al_apk> [--output-dir DIR]"); sys.exit(2)
    if not os.path.exists(apk_path):
        print(f"[!] Archivo no encontrado: {apk_path}")
        sys.exit(1)
    if not OUTPUT_DIR:
        print("[!] OUTPUT_DIR no definido. Pasá --output-dir <targets/<engagement>/results/02-static>")
        print("    o exportá OUTPUT_DIR. No hay default absoluto por seguridad multi-engagement.")
        sys.exit(2)

    if not MOBSF_API_KEY:
        print("[!] MOBSF_API_KEY no configurada.")
        print("    Si MobSF corre con auth deshabilitado (-e MOBSF_DISABLE_AUTHENTICATION=1),")
        print("    obtén la key de http://localhost:8000/api_docs")
        sys.exit(1)

    if not wait_for_mobsf():
        sys.exit(1)

    file_hash, scan_type, file_name = upload_apk(apk_path)
    start_scan(file_hash, scan_type, file_name)

    print("[*] Esperando que el reporte esté listo...")
    report = wait_for_report(file_hash)

    findings = parse_findings(report)
    generate_summary(report, findings, OUTPUT_DIR)

    # Notificación
    print(f"\n[✓] MobSF scan completado.")
    notif_log = os.path.normpath(os.path.join(OUTPUT_DIR, os.pardir, "notifications.log"))
    high_n = len([f for f in findings if f["severity"] == "High"])
    med_n = len([f for f in findings if f["severity"] == "Medium"])
    try:
        with open(notif_log, "a") as nf:
            nf.write(
                f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] mobsf-scan: COMPLETADO — "
                f"{high_n} High, {med_n} Medium\n"
            )
    except OSError:
        pass

    # notify-send si disponible
    os.system(
        'command -v notify-send > /dev/null && '
        'notify-send "Mobile Pentest" "MobSF scan completado" 2>/dev/null'
    )


if __name__ == "__main__":
    main()
