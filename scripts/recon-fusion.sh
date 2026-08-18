#!/bin/bash
# recon-fusion.sh — Consolidate mobile recon/static/dynamic/network outputs

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=lib/target.sh
source "${SCRIPT_DIR}/lib/target.sh"

VALIDATE=false

log_info() { echo "INFO:  $1" >&2; }
log_warn() { echo "WARN:  $1" >&2; }
log_error() { echo "ERROR: $1" >&2; }
log_ok() { echo "OK:    $1" >&2; }

usage() {
    cat >&2 <<'EOF'
Usage: ./scripts/recon-fusion.sh --engagement <name> [--validate]

Consolidates outputs from results/01-04 into:
  - results/target-intelligence.json
  - results/attack-surface-priority.json
EOF
    exit 1
}

target_context_parse "$@"
set -- "${TARGET_ARGS[@]}"
target_context_resolve require_existing require_flag

while [[ $# -gt 0 ]]; do
    case "$1" in
        --validate) VALIDATE=true; shift ;;
        -h|--help) usage ;;
        -*|*) log_error "Unknown arg: $1"; exit 1 ;;
    esac
done

INTEL_FILE="${TARGET_ROOT}/results/target-intelligence.json"
PRIORITY_FILE="${TARGET_ROOT}/results/attack-surface-priority.json"
TARGET_INFO="${TARGET_ROOT}/scope/target-info.md"

if [ "$VALIDATE" = true ]; then
    ERRORS=0
    [ -f "$INTEL_FILE" ] || { log_error "target-intelligence.json missing"; ERRORS=$((ERRORS + 1)); }
    [ -f "$PRIORITY_FILE" ] || { log_error "attack-surface-priority.json missing"; ERRORS=$((ERRORS + 1)); }
    if [ -f "$INTEL_FILE" ] && ! jq empty "$INTEL_FILE" >/dev/null 2>&1; then
        log_error "target-intelligence.json is not valid JSON"
        ERRORS=$((ERRORS + 1))
    fi
    if [ -f "$PRIORITY_FILE" ] && ! jq empty "$PRIORITY_FILE" >/dev/null 2>&1; then
        log_error "attack-surface-priority.json is not valid JSON"
        ERRORS=$((ERRORS + 1))
    fi
    if [ -f "$INTEL_FILE" ]; then
        HOSTS=$(jq '.hosts | length' "$INTEL_FILE" 2>/dev/null || echo 0)
        ENDPOINTS=$(jq '[.hosts[].endpoints // [] | length] | add // 0' "$INTEL_FILE" 2>/dev/null || echo 0)
        [ "$HOSTS" -ge 1 ] || { log_error "target-intelligence.json has 0 hosts"; ERRORS=$((ERRORS + 1)); }
        [ "$ENDPOINTS" -ge 1 ] || { log_error "target-intelligence.json has 0 endpoints"; ERRORS=$((ERRORS + 1)); }
    fi
    if [ -f "$PRIORITY_FILE" ]; then
        TOP_TARGETS=$(jq '.top_targets | length' "$PRIORITY_FILE" 2>/dev/null || echo 0)
        [ "$TOP_TARGETS" -ge 1 ] || { log_error "attack-surface-priority.json has 0 top_targets"; ERRORS=$((ERRORS + 1)); }
    fi
    if [ "$ERRORS" -gt 0 ]; then
        log_error "Validation FAILED with ${ERRORS} error(s)"
        exit 1
    fi
    log_ok "Fusion outputs are valid"
    exit 0
fi

[ -f "$TARGET_INFO" ] || { log_error "scope/target-info.md missing"; exit 1; }

python3 - "$TARGET_ROOT" "$TARGET_INFO" "$INTEL_FILE" "$PRIORITY_FILE" <<'PYEOF'
import json, re, sys
from pathlib import Path
from urllib.parse import urlparse
from collections import defaultdict, Counter
from datetime import datetime, timezone

root = Path(sys.argv[1])
target_info = Path(sys.argv[2])
intel_file = Path(sys.argv[3])
priority_file = Path(sys.argv[4])

url_re = re.compile(r'https?://[A-Za-z0-9._:/?#=&%-]+')
scheme_re = re.compile(r'\b[a-zA-Z][a-zA-Z0-9+.-]*://[A-Za-z0-9._/?#=&%-]+')

def read(path):
    try:
        return path.read_text(errors='ignore')
    except FileNotFoundError:
        return ""

def extract_urls(text):
    return url_re.findall(text)

def normalize_path(path):
    if not path:
        return "/"
    path = re.sub(r'/\d+', '/{id}', path)
    path = re.sub(r'/[0-9a-fA-F-]{8,}', '/{id}', path)
    return path or "/"

def feature_guess(value):
    v = value.lower()
    if any(k in v for k in ("login", "signin", "token", "oauth", "auth", "session")):
        return "auth"
    if any(k in v for k in ("pay", "billing", "checkout", "coupon", "invoice", "card", "subscription")):
        return "payment"
    if any(k in v for k in ("upload", "multipart", "avatar", "image", "file")):
        return "file_upload"
    if any(k in v for k in ("graphql",)):
        return "graphql"
    if any(k in v for k in ("ws://", "wss://", "websocket")):
        return "websocket"
    if any(k in v for k in ("openai", "anthropic", "llm")) or re.search(r'(^|[^a-z])ai([^a-z]|$)|/ai/|ai-|assistant|chatbot', v):
        return "ai_bot"
    return ""

texts = {}
for rel in [
    "results/01-recon/package-info.txt",
    "results/01-recon/permissions.txt",
    "results/01-recon/apkleaks-output.txt",
    "results/01-recon/app-architecture.md",
    "results/02-static/secrets-grep.txt",
    "results/02-static/http-urls.txt",
    "results/02-static/mobsf-summary.md",
    "results/02-static/apktool-output/AndroidManifest.xml",
    "results/03-dynamic/data-storage-findings.md",
    "results/03-dynamic/auth-findings.md",
    "results/03-dynamic/logcat.txt",
    "results/04-network/traffic-findings.md",
    "results/04-network/api-endpoints.txt",
    "results/04-network/ssl-assessment.md",
]:
    texts[rel] = read(root / rel)

target_text = read(target_info)
platform = re.search(r'\*\*Plataforma\*\*:\s*(.+)', target_text)
platform = platform.group(1).strip() if platform else "[COMPLETAR]"
base_api = re.search(r'\*\*URL base del API\*\*:\s*(.+)', target_text)
base_api = base_api.group(1).strip() if base_api else ""
pkg = re.search(r'\*\*Package name\*\*:\s*(.+)', target_text)
pkg = pkg.group(1).strip() if pkg else "[COMPLETAR]"
app_name = re.search(r'\*\*Nombre de la app\*\*:\s*(.+)', target_text)
app_name = app_name.group(1).strip() if app_name else "[COMPLETAR]"

frameworks = set()
arch_text = texts["results/01-recon/app-architecture.md"].lower()
for key, label in [
    ("flutter", "Flutter"),
    ("react native", "React Native"),
    ("webview", "WebView"),
    ("hybrid", "Hybrid"),
    ("native", "Native"),
]:
    if key in arch_text:
        frameworks.add(label)

permissions = []
for line in texts["results/01-recon/permissions.txt"].splitlines():
    m = re.search(r'([A-Z_]+|android\.permission\.[A-Z_]+|NS[A-Za-z]+UsageDescription)', line)
    if m:
        permissions.append(m.group(1))

all_urls = set()
deep_links = set()
for text in list(texts.values()) + [target_text]:
    all_urls.update(extract_urls(text))
    deep_links.update([u for u in scheme_re.findall(text) if not u.startswith(("http://", "https://"))])

if base_api and base_api.startswith("http"):
    all_urls.add(base_api)

hosts = defaultdict(lambda: {
    "host": "",
    "endpoints": [],
    "technologies": [],
    "sources": [],
    "features": [],
    "notes": []
})

endpoint_seen = set()
for u in sorted(all_urls):
    p = urlparse(u)
    if not p.scheme or not p.netloc:
        continue
    host_key = f"{p.scheme}://{p.netloc}"
    path = normalize_path(p.path or "/")
    feat = feature_guess(u)
    hosts[host_key]["host"] = host_key
    if path:
        fp = (host_key, path)
        if fp not in endpoint_seen:
            hosts[host_key]["endpoints"].append({
                "path": path,
                "raw_url": u,
                "method": "GET",
                "status": None,
                "feature": feat or None
            })
            endpoint_seen.add(fp)
    if feat:
        hosts[host_key]["features"].append(feat)

api_endpoints_text = texts["results/04-network/api-endpoints.txt"]
for line in api_endpoints_text.splitlines():
    line = line.strip()
    if not line:
        continue
    host = None
    path = None
    if line.startswith("http"):
        p = urlparse(line)
        host = f"{p.scheme}://{p.netloc}"
        path = normalize_path(p.path or "/")
    elif base_api.startswith("http"):
        p = urlparse(base_api)
        host = f"{p.scheme}://{p.netloc}"
        path = normalize_path(line)
    if host and path:
        fp = (host, path)
        if fp not in endpoint_seen:
            hosts[host]["host"] = host
            hosts[host]["endpoints"].append({
                "path": path,
                "raw_url": line,
                "method": "GET",
                "status": None,
                "feature": feature_guess(line) or None
            })
            endpoint_seen.add(fp)

if not hosts and base_api.startswith("http"):
    p = urlparse(base_api)
    host_key = f"{p.scheme}://{p.netloc}"
    hosts[host_key]["host"] = host_key
    hosts[host_key]["endpoints"].append({
        "path": normalize_path(p.path or "/"),
        "raw_url": base_api,
        "method": "GET",
        "status": None,
        "feature": feature_guess(base_api) or None
    })

components = set()
manifest = texts["results/02-static/apktool-output/AndroidManifest.xml"]
for m in re.finditer(r'<(activity|service|receiver|provider)[^>]+android:name="([^"]+)"', manifest):
    components.add(m.group(2))

storage = set()
for blob in (texts["results/03-dynamic/data-storage-findings.md"], texts["results/03-dynamic/logcat.txt"]):
    b = blob.lower()
    if "sharedpref" in b:
        storage.add("SharedPreferences")
    if "sqlite" in b or ".db" in b:
        storage.add("SQLite")
    if "keychain" in b:
        storage.add("Keychain")
    if "keystore" in b:
        storage.add("Keystore")
    if "nsuserdefaults" in b:
        storage.add("NSUserDefaults")
    if "cache" in b:
        storage.add("Cache")

features = Counter()
for host, data in hosts.items():
    for feat in data["features"]:
        features[feat] += 1
    for ep in data["endpoints"]:
        feat = ep.get("feature")
        if feat:
            features[feat] += 1

flows = []
def add_flow(name, reason, score):
    flows.append({"name": name, "reason": reason, "score": score})

joined = " ".join(sorted(all_urls)).lower() + " " + " ".join(components).lower()
if any(k in joined for k in ("login", "auth", "token", "session", "oauth")):
    add_flow("login", "Auth endpoints/components detected", 90)
if any(k in joined for k in ("register", "signup", "onboard")):
    add_flow("registration", "Registration/onboarding detected", 75)
if any(k in joined for k in ("profile", "account", "user")):
    add_flow("profile", "Profile/account surfaces detected", 70)
if any(k in joined for k in ("pay", "billing", "checkout", "subscription", "invoice", "coupon")):
    add_flow("checkout", "Payment/billing endpoints detected", 95)
if deep_links:
    add_flow("deeplink", "Deep links / custom schemes detected", 80)
if any(k in joined for k in ("upload", "download", "sync", "export", "import")):
    add_flow("sync", "Data sync/upload/download detected", 72)
if not flows:
    add_flow("core-app", "No explicit flow keywords detected; fallback flow", 50)

top_targets = []
for host, data in hosts.items():
    score = len(data["endpoints"]) * 10
    score += 15 if any(ep.get("feature") == "auth" for ep in data["endpoints"]) else 0
    score += 20 if any(ep.get("feature") == "payment" for ep in data["endpoints"]) else 0
    top_targets.append({
        "target": host,
        "score": score or 10,
        "endpoint_count": len(data["endpoints"])
    })
top_targets.sort(key=lambda x: (-x["score"], -x["endpoint_count"], x["target"]))

hypothesis_seeds = []
if storage:
    hypothesis_seeds.append("Validate insecure local storage and secret persistence")
if components:
    hypothesis_seeds.append("Probe exported components, deep links and IPC entry points")
if any(f["name"] == "login" for f in flows):
    hypothesis_seeds.append("Test auth/session/token handling on mobile + backend")
if any(f["name"] == "checkout" for f in flows):
    hypothesis_seeds.append("Probe payment/business-logic abuse through mobile flows")
if features["websocket"]:
    hypothesis_seeds.append("Review WebSocket auth and message validation")
if features["ai_bot"]:
    hypothesis_seeds.append("Assess AI/chatbot prompt and data exposure surfaces")

intel = {
    "fusion_timestamp": datetime.now(timezone.utc).isoformat(),
    "scope_type": "mobile-single-target",
    "app": {
        "name": app_name,
        "id": pkg,
        "platform": platform,
        "frameworks": sorted(frameworks)
    },
    "permissions": sorted(set(permissions)),
    "deep_links": sorted(deep_links),
    "components": sorted(components),
    "storage_targets": sorted(storage),
    "hosts": dict(hosts),
    "sources": [k for k,v in texts.items() if v.strip()],
}

priority = {
    "generated_at": datetime.now(timezone.utc).isoformat(),
    "top_targets": top_targets[:5],
    "top_flows": sorted(flows, key=lambda x: (-x["score"], x["name"]))[:5],
    "top_components": sorted(list(components))[:10],
    "top_storage_targets": sorted(list(storage))[:10],
    "hypothesis_seeds": hypothesis_seeds[:8],
    "feature_flags": {
        "payment_detected": any(f["name"] == "checkout" for f in flows),
        "ai_bot_detected": features["ai_bot"] > 0,
        "graphql_detected": features["graphql"] > 0,
        "websocket_detected": features["websocket"] > 0,
        "file_upload_detected": features["file_upload"] > 0 or "upload" in joined,
        "android_target": "android" in platform.lower() or "ambas" in platform.lower(),
        "ios_target": "ios" in platform.lower() or "ambas" in platform.lower(),
        "hybrid_detected": any(x in frameworks for x in ("WebView", "Hybrid", "React Native", "Flutter"))
    }
}

intel_file.write_text(json.dumps(intel, indent=2, ensure_ascii=False))
priority_file.write_text(json.dumps(priority, indent=2, ensure_ascii=False))
print(json.dumps({
    "hosts": len(intel["hosts"]),
    "endpoints": sum(len(v.get("endpoints", [])) for v in intel["hosts"].values()),
    "flows": len(priority["top_flows"]),
    "components": len(intel["components"])
}))
PYEOF

log_ok "Generated target-intelligence.json and attack-surface-priority.json"
