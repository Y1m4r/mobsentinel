# Target Info — {{ENGAGEMENT}}

> Plantilla de alcance. Completá los campos marcados `[COMPLETAR]`.
> Este archivo es la fuente de verdad del target y lo consumen los scripts
> (`recon-fusion.sh` parsea los campos en **negrita** de abajo). NO commitear:
> vive bajo `targets/<engagement>/` que está gitignored.

## Identidad de la app
- **Nombre de la app**: [COMPLETAR]
- **Package name**: [COMPLETAR]        <!-- Android: com.ejemplo.app | iOS: bundle id -->
- **Versión**: [COMPLETAR]
- **Plataforma**: [COMPLETAR]           <!-- Android | iOS | Ambas -->
- **URL base del API**: [COMPLETAR]     <!-- p.ej. https://api.ejemplo.com -->

## Autorización (OBLIGATORIO)
- **Cliente / propietario**: [COMPLETAR]
- **Alcance autorizado**: [COMPLETAR]   <!-- qué se puede y qué NO -->
- **Ventana de testeo**: [COMPLETAR]
- **Contacto de emergencia**: [COMPLETAR]
- **Referencia de autorización**: [COMPLETAR]   <!-- contrato / ticket / correo -->

## Credenciales de prueba
> Provistas por el cliente. Rotarlas al cierre del engagement.
- **Usuario**: [COMPLETAR]
- **Rol**: [COMPLETAR]

## Entorno
- **Dispositivo / emulador**: [COMPLETAR]
- **Root / jailbreak**: [COMPLETAR]
- **Proxy (Burp)**: host:8080 (configurar en el dispositivo)

## Protecciones conocidas
- Root/JB detection: [COMPLETAR]
- SSL pinning: [COMPLETAR]
- Anti-debug / anti-tamper: [COMPLETAR]
- Otras: [COMPLETAR]

## Notas
- [COMPLETAR]
