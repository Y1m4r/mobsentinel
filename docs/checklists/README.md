# Checklists — Mobile Pentest Agent

Sistema de tracking de cobertura para el agente de pentesting mobile. Cada item tiene un ID estable que los agentes usan para registrar hallazgos y que Phase 10 usa para gap analysis.

---

## Archivos

| Archivo | Propósito |
|---------|-----------|
| `master-checklist.md` | Source of truth de todos los vectores de ataque. 112 items en 18 categorías. Incluye instrucciones de test, referencias OWASP y nivel de evidencia requerido. |
| `phase-mapping.json` | Mapeo de cada ID a las fases donde se testea. Usado por los agentes para cargar solo los items relevantes a su fase. |

---

## Schema de IDs

| Prefijo | Categoría | Rango | Items |
|---------|-----------|-------|-------|
| `MR` | Mobile Recon | MR-01 — MR-05 | 5 |
| `SC` | Supply Chain / Third-Party | SC-01 — SC-04 | 4 |
| `PLAT` | Platform / Packaging / Manifest | PLAT-01 — PLAT-07 | 7 |
| `AUTH` | Authentication | AUTH-01 — AUTH-07 | 7 |
| `SESS` | Sessions | SESS-01 — SESS-05 | 5 |
| `AUTHZ` | Authorization | AUTHZ-01 — AUTHZ-04 | 4 |
| `NET` | Network | NET-01 — NET-06 | 6 |
| `API` | API Security | API-01 — API-09 | 9 |
| `STOR` | Storage | STOR-01 — STOR-11 | 11 |
| `CRYPTO` | Cryptography | CRYPTO-01 — CRYPTO-05 | 5 |
| `COMP` | Components / IPC / Intents / URL Schemes | COMP-01 — COMP-08 | 8 |
| `WEBV` | WebView / Hybrid Bridges | WEBV-01 — WEBV-05 | 5 |
| `RES` | Resilience / Anti-tamper / Root-JB Detection | RES-01 — RES-09 | 9 |
| `PRIV` | Privacy | PRIV-01 — PRIV-05 | 5 |
| `LOGIC` | Business Logic | LOGIC-01 — LOGIC-06 | 6 |
| `AI` | AI/LLM (CONDITIONAL) | AI-01 — AI-04 | 4 |
| `AND` | Android-Specific | AND-01 — AND-06 | 6 |
| `IOS` | iOS-Specific (CONDITIONAL) | IOS-01 — IOS-06 | 6 |
| | **Total** | | **112** |

---

## Tiers

Cada item tiene un tier que determina la criticidad del test y los requisitos de cobertura en Phase 10.

| Tier | Descripción | Cobertura requerida |
|------|-------------|---------------------|
| `CRITICAL` | Vectores de alto impacto. RCE, auth bypass, data exposure masiva, privilege escalation. No puede quedar sin testar. | 100% en Phase 10 |
| `IMPORTANT` | Vectores frecuentes con impacto medio-alto. Incluye la mayoría de los items del Excel corporativo. | >=90% en Phase 10 |
| `RECOMMENDED` | Mejoras de seguridad y privacidad. Nice-to-have con impacto menor o muy específico. | >=70% en Phase 10 |

---

## Cómo los agentes consumen el checklist

### 1. Cargar items de la fase

Al inicio de cada fase, el agente lee `phase-mapping.json` y carga solo los IDs correspondientes:

```python
with open("docs/checklists/phase-mapping.json") as f:
    mapping = json.load(f)

phase_items = mapping["phase-2-static"]  # lista de IDs para la fase actual
```

Los agentes **nunca** cargan `master-checklist.md` completo. Solo consultan los items de su fase para no inflar el contexto.

### 2. Marcar items via CLI

El script `./scripts/checklist-tracker.sh` es la única interfaz para registrar resultados:

```bash
# Marcar item como testeado con resultado PASS
./scripts/checklist-tracker.sh mark PROJECT_ID ITEM_ID PASS "Descripción del resultado"

# Marcar item como finding (FAIL)
./scripts/checklist-tracker.sh mark PROJECT_ID ITEM_ID FAIL "SQL injection en /api/users endpoint"

# Marcar item como no aplicable
./scripts/checklist-tracker.sh mark PROJECT_ID ITEM_ID N/A "App no tiene WebSockets"

# Marcar item como pendiente de retest
./scripts/checklist-tracker.sh mark PROJECT_ID ITEM_ID RETEST "Fix deployer, retest pendiente"

# Ver estado actual del proyecto
./scripts/checklist-tracker.sh status PROJECT_ID

# Gap analysis (Phase 10)
./scripts/checklist-tracker.sh gap PROJECT_ID

# Exportar cobertura en JSON
./scripts/checklist-tracker.sh export PROJECT_ID coverage.json
```

### 3. Gap analysis en Phase 10

Phase 10 ejecuta gap analysis sobre TODOS los items. El mapping para esta fase es `"ALL"`:

```json
"phase-10-verify": "ALL"
```

El agente de Phase 10 obtiene todos los IDs del master-checklist, verifica cuáles fueron marcados, y genera el reporte de cobertura con:
- Items sin marcar (gap)
- Items marcados como FAIL (findings pendientes de confirmar)
- Cobertura por tier y categoría
- Cobertura total vs umbrales

---

## Reglas de hook enforcement

El hook pre-report verifica cobertura mínima antes de permitir generar el informe final:

| Cobertura CRITICAL | Resultado | Acción |
|-------------------|-----------|--------|
| >= 80% | PASS | El reporte puede generarse |
| 60% — 79% | WARN | El reporte se genera con advertencia de cobertura insuficiente |
| < 60% | ERROR | El reporte **no** puede generarse. Phase 10 debe completarse primero |

| Cobertura total | Resultado |
|-----------------|-----------|
| Phase 10 completada | 100% de items testeados requerido antes de archivar |
| Items CRITICAL sin marcar | Bloquea el archive |

---

## Items condicionales

Tres categorías son condicionales y solo se testean si la tecnología aplica:

### AI-* — AI/LLM features
Se testean únicamente si la app tiene: chatbot, asistente de AI, funciones de análisis de texto con LLM, generación de contenido con AI.

Detección en Phase 1: el agente busca SDKs de AI en MR-02 (OpenAI SDK, Anthropic SDK, LangChain, etc.) y endpoints que consuman APIs de LLM.

Si no aplica: marcar todos los AI-* como `N/A` con nota "App sin features de AI/LLM detectadas".

### IOS-* — iOS target
Se testean únicamente si el scope incluye la aplicación iOS. En engagements solo-Android: marcar todos los IOS-* como `N/A`.

### AND-* — Android target
La gran mayoría de engagements incluyen Android. Si el scope es solo-iOS: marcar AND-* como `N/A`.

---

## Cross-reference con findings

Cada finding generado por los agentes **debe referenciar** el ID del checklist que lo origina:

```markdown
## Finding: SQL Injection en Content Provider

**Checklist ref**: AND-03, COMP-04
**Tier**: CRITICAL
**OWASP Mobile**: M4 — Insufficient Input/Output Validation
```

Esta referencia cruzada permite:
- Verificar cobertura real vs teórica
- Agrupar findings por categoría OWASP
- Generar métricas de tipos de vulnerabilidades encontradas

---

## Comportamiento de retest

Cuando se deployea un fix y el cliente pide retest:

1. El agente busca todos los items marcados como `FAIL` o `RETEST`
2. Ejecuta solo esos tests (no re-testea items `PASS`)
3. Actualiza el estado con `./scripts/checklist-tracker.sh mark PROJECT_ID ITEM_ID PASS "Confirmado fix en v2.1.0"`
4. Phase 10 verifica que no queden items en estado `FAIL`

```bash
# Ver items pendientes de retest
./scripts/checklist-tracker.sh status PROJECT_ID --filter FAIL,RETEST
```

---

## Diferencias con el checklist web

El checklist mobile tiene características específicas que lo diferencian del agente web:

### Evidencia requerida

El checklist web acepta capturas de Burp y código fuente como evidencia principal. El checklist mobile requiere adicionalmente:

| Tipo de evidencia | Mobile-específica |
|-------------------|-------------------|
| Artefactos de runtime | Traces de Frida/objection, output de hooks, memory dumps |
| Storage dumps | Contenido extraído de SharedPreferences, SQLite, Keychain via adb/objection |
| Logs de sistema | Output de `adb logcat` filtrado con datos sensibles |
| Decompilación | Fragmentos de código de jadx con ruta exacta (ej: `com/target/app/auth/AuthManager.java:142`) |
| APK/IPA artifacts | AndroidManifest.xml, Info.plist, network_security_config.xml, binary analysis output |
| Drozer output | Para Content Providers y componentes Android |
| Bypass scripts | Scripts Frida utilizados para bypasses (biometría, root detection, SSL pinning) |

### Fases adicionales

El flujo mobile tiene fases que no existen en web:
- **Phase 2 (Static)**: Análisis de código decompilado con jadx antes de ejecutar la app
- **Phase 3 (Dynamic)**: Runtime con Frida/objection — específico de mobile
- **Phases 5 y 6**: Gates de consolidación sin testing — igual que web

### Herramientas primarias

| Herramienta | Rol |
|------------|-----|
| `jadx` / `apktool` | Decompilación y análisis estático Android |
| `Frida` | Hooking e instrumentación dinámica (iOS y Android) |
| `objection` | Framework de exploración mobile con Frida |
| `MobSF` | Análisis estático y dinámico automatizado |
| `drozer` | Testing de componentes Android (IPC, Content Providers) |
| `adb` | Control del dispositivo Android |
| `Burp Suite` | Interceptación de tráfico HTTP/HTTPS |
| `testssl.sh` | Análisis de configuración TLS de endpoints |
| `sqlmap` | Testing de SQL injection en APIs |
| `nuclei` | Templates de vulnerabilidades conocidas |

---

## Mapeo con Excel corporativo

Los items del Excel corporativo de pentest mobile están todos cubiertos en este checklist. La tabla de equivalencias:

| Item Excel | ID Checklist |
|-----------|-------------|
| Exposición de servidores, servicios de terceros y urls | SC-01 |
| Uso de software, plugins o componentes con vulnerabilidades conocidas | SC-03 |
| Divulgación de api_keys / secretos / credenciales / información sensible en el codigo | PLAT-01 |
| Homologación de configuraciones genéricas | PLAT-02 |
| Compilacion del paquete | PLAT-03 |
| Implementacion de permisos inseguros en la aplicacion | PLAT-04 |
| Malas prácticas a nivel de desarrollo seguro | PLAT-05 |
| Carencia controles de autenticación | AUTH-01 |
| Enumeración de usuarios | AUTH-02 |
| Recuperación de contraseña insegura | AUTH-03 |
| Recuperación de usuarios insegura | AUTH-04 |
| Bypass a verificacion por biometrica o dactilar | AUTH-05 |
| Ataques a tokens y valores de seguridad | SESS-01 |
| Carencia controles de autorización | AUTHZ-01 |
| Captura del tráfico HTTP (SSL Pinning) | NET-01 |
| Incorrecta implementación de certificados de seguridad | NET-02 |
| Incorrecta implementación de cabeceras de seguridad | NET-03 |
| Configuración insegura WebSocket | NET-04 |
| Sanitización insegura de valores en consultas a bases de datos o similar | API-01 |
| Manejo inseguro de errores | API-02 |
| Ejecución de codigo en el servidor | API-03 |
| Falta de validaciones a INPUTS del usuarios | API-04 |
| Procesamiento de caracteres y valores maliciosos (SQL, XSS, RCE, etc.) | API-05 |
| Manejo incorrecto de errores / exposición de información técnica | API-06 |
| Almacenamiento de datos inseguro | STOR-01 |
| Exposición insegura de información en logs de sistema | STOR-02 |
| Exposicion de información en variables no seguras (console.log) | STOR-03 |
| Exposicion de informacion y sentencias de bases de datos | STOR-04 |
| Exposicion de bases de datos sin cifrar | STOR-05 |
| Analisis de la criptografia implementada | CRYPTO-01 |
| Implementacion insegura de actividades y servicios | COMP-01 |
| Ejecución de actividades sensibles | COMP-02 |
| Reversing al empaquetado de la aplicación | RES-01 |
| Ejecución en ambiente virtualizado con configuraciones root - Jailbreak | RES-02 |
| Ejecución en ambiente fisico con configuraciones root - Jailbreak | RES-03 |
| Bypass a verificacion de root -jailbreak | RES-04 |
| Bypass a verificacion de ambiente virtualizado | RES-05 |
| Abuso de funcionalidades | LOGIC-01 |
| Afectación a lógica de negocio | LOGIC-02 |
