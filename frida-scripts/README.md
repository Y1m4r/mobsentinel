# frida-scripts/ (genéricos y reusables)

Acá van **solo scripts de Frida genéricos y reusables** entre engagements
(p.ej. bypasses de librerías conocidas: RootBeer, JailMonkey, SSL pinning de
OkHttp). No pongas acá nada atado a una app concreta.

Los hooks **específicos de un target** (nombres de clases/paquetes del cliente,
bypasses de protecciones propietarias, interceptores de un SDK puntual) viven
por-engagement en:

    targets/<engagement>/frida-scripts/

Esa carpeta está gitignored, así que la lógica específica del cliente nunca
se commitea al framework.

> Referencias útiles de snippets están en `.claude/skills/references/frida_snippets.md`
> y en `.claude/skills/scripts/*.js`.
