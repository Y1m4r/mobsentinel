# MCP Availability and Fallbacks

## Confirmed MCPs

### `burp`
- Status: confirmed in `.mcp.json`
- Backing command: Burp MCP proxy via `mcp-proxy.jar`
- Confirmed use cases in this repo:
  - read proxy history
  - filter proxy history by regex
  - reproduce HTTP requests
  - create Repeater tabs / send to Intruder when available through the MCP proxy
- Agent usage:
  - sync traffic into `targets/<engagement>/data/burp-requests.db` with `scripts/burp-sync.sh`
  - classify and score via `scripts/burp-triage.sh`
  - query by hypothesis/flow via `scripts/burp-query.sh`

### `frida-runtime`
- Status: confirmed in `.mcp.json`
- Backing command: `frida-mcp` (en PATH, o vía `FRIDA_MCP_BIN`; dependencia externa — ver README)
- Android-first capabilities confirmed from local `frida-mcp` package:
  - `connect`, `disconnect`, `is_connected`, `list_sessions`
  - app lifecycle helpers (`spawn_and_attach`, `launch_app`, `stop_app`)
  - Android Java search/hooking (`android_search_classes`, `android_hook_method`, `android_ssl_pinning_disable`)
  - memory operations
  - file download/read helpers
  - custom scripts (`run_script`, `run_java`)
- iOS status:
  - session management and generic scripting are part of the same runtime model
  - iOS-specific repo workflows are documented, but tool-specific iOS helpers are not yet treated as confirmed in this agent

## Not Confirmed as MCP in this repo

### `device-ui`
- Status: not declared in `.mcp.json`
- Reason: no confirmed `device-ui` MCP binary/server was found in this environment
- This agent does **not** invent a fake MCP entry for UI automation

## Fallback Procedures

### If `burp` MCP is unavailable
- Use Burp Suite manually with the device proxy configured to the host
- Export/copy relevant history and feed it to:
  - `scripts/burp-sync.sh --engagement <engagement> --input burp-history.json`
- If MCP history export is not available:
  - reproduce with `curl` or other repeaters through the proxy
  - store raw HTTP evidence in `targets/<engagement>/reports/evidence/`
- Final HTTP findings may use:
  - verified `Request ID` from `targets/<engagement>/data/burp-requests.db`, or
  - raw request/response evidence files

### If `frida-runtime` MCP is unavailable

#### Android fallback
- Use bash tools directly:
  - `adb`
  - `frida`
  - `frida-ps`
  - `objection`
  - `fridump`
- Equivalent workflow:
  - spawn/attach app manually with Frida/Objection
  - bypass root / SSL / anti-debug manually
  - pull files and logs with `adb`
  - store outputs under `targets/<engagement>/results/03-dynamic/`
  - sync any structured runtime evidence into `targets/<engagement>/data/runtime-artifacts.db` via `scripts/runtime-sync.sh`

#### iOS fallback
- Use host tooling outside MCP as available:
  - Frida attach/run-script
  - `ideviceinstaller`, `iproxy`, `frida-ps`
  - jailbreak-aware filesystem pulls
- Collect evidence for:
  - bundle id
  - entitlements
  - keychain access
  - NSUserDefaults
  - universal links / URL schemes
  - jailbreak / anti-debug checks
- Store raw evidence and sync structured items into `runtime-artifacts.db`

### If no `device-ui` MCP exists
- Use manual/UI-assisted exploration
- Android:
  - `adb shell input tap`
  - `adb shell input text`
  - `adb shell input swipe`
  - `adb exec-out screencap -p`
  - `adb shell uiautomator dump`
- iOS:
  - document manual steps
  - capture screenshots/logs with platform tools available in the engagement
- Feed resulting observations into:
  - `targets/<engagement>/results/03-dynamic/*`
  - `scripts/runtime-sync.sh`

## Agent Policy
- MCPs are preferred when confirmed and healthy.
- Missing MCPs do not block discovery by themselves.
- Findings still require the same evidence standards with verified request/trace/artifact backing or raw evidence fallback.
