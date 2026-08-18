# Security Policy

## Reportar una vulnerabilidad del framework

Este documento cubre vulnerabilidades **en el propio framework**
`mobsentinel` (los scripts, la resolución de engagements, los hooks,
las skills), **no** hallazgos sobre apps de terceros que analices con él.

Si encontrás un problema de seguridad en el framework (p.ej. un escape de
`targets/` en el resolver, ejecución de comandos no intencionada, fuga de datos
del engagement fuera de su carpeta):

1. **No** abras un issue público con los detalles.
2. Reportalo de forma privada al mantenedor (ver el repositorio para el contacto)
   con: descripción, pasos para reproducir, impacto y, si podés, una prueba de
   concepto mínima.
3. Vas a recibir un acuse de recibo y coordinamos la divulgación responsable.

## Alcance de seguridad del diseño

- Los nombres de engagement se validan (`[a-z0-9][a-z0-9._-]*`, sin `..` ni `/`)
  y las rutas se canonicalizan y confinan dentro de `targets/`; los symlinks que
  escapan se rechazan (`scripts/lib/target.sh`).
- La data por-engagement (APKs, resultados, DBs, reportes, credenciales) vive bajo
  `targets/<name>/`, que está **gitignored**. Nunca debe commitearse.

## Uso autorizado únicamente

Este framework es para **testing de seguridad AUTORIZADO** (pentest con permiso
explícito del propietario, CTF, investigación y fines defensivos). Usarlo contra
sistemas o aplicaciones sin autorización expresa es ilegal y queda fuera del
propósito del proyecto. Vos sos responsable de operar dentro de tu alcance legal.
