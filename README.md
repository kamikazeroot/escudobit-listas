# Servidor de listas de EscudoBit

Junta cada 6 horas las listas públicas de webs maliciosas y la lista blanca de webs oficiales, y las publica gratis en GitHub Pages. Todas las apps de EscudoBit las descargan una vez al día.

## Qué publica

| Archivo | Contenido |
|---|---|
| `v1/blacklist.txt` | Lista negra: dominios de phishing y de virus (unos 18.000) |
| `v1/whitelist.txt` | Lista blanca: webs oficiales, palabras de marca y marcas que se imitan |
| `v1/homografos.txt` | Imitaciones con letras de otros alfabetos (cirílico, griego, armenio) de las webs de la lista blanca, y terminaciones como `.рф`. Solo la usa el filtro del servidor (AdGuard): la app ya las detecta sola |

## Fuentes

- [malware-filter · phishing](https://gitlab.com/malware-filter/phishing-filter): OpenPhish, PhishTank y PhishStats reunidos.
- [malware-filter · URLhaus](https://gitlab.com/malware-filter/urlhaus-filter): webs que reparten virus, de URLhaus (abuse.ch).
- [OpenPhish](https://openphish.com/): lista comunitaria de phishing de las últimas horas.
- `propias/blacklist-propia.txt`: dominios añadidos a mano (denuncias revisadas, campañas españolas).

## Cómo ponerlo en marcha (una sola vez, unos 10 minutos)

1. Crea una cuenta gratuita en GitHub y un repositorio **público** llamado, por ejemplo, `escudobit-listas`.
2. Sube el contenido de esta carpeta (`servidor-listas`) a ese repositorio.
3. En el repositorio: **Settings → Pages → Source: GitHub Actions**.
4. En **Actions**, ejecuta "Actualizar listas" una vez a mano ("Run workflow").
5. Las listas quedarán en `https://TU-USUARIO.github.io/escudobit-listas/v1/blacklist.txt`.
6. En la app, en `app/build.gradle.kts`, pon esa dirección en `LISTS_SERVER_URL`:
   ```kotlin
   buildConfigField("String", "LISTS_SERVER_URL", "\"https://TU-USUARIO.github.io/escudobit-listas\"")
   ```

Mientras `LISTS_SERVER_URL` esté vacío, la app descarga directamente las fuentes públicas: funciona igual, pero la lista blanca solo se actualiza al publicar una versión nueva de la app.

## Añadir o quitar webs

- **Webs oficiales nuevas** (un banco, un organismo): añade una línea en `whitelist.txt`, sección `[official]`, con el formato `dominio|Nombre`.
- **Webs peligrosas detectadas por vosotros**: añade el dominio en `propias/blacklist-propia.txt`.

En las siguientes 6 horas estará publicado, y en menos de 24 horas lo tendrán todas las apps.

## Coste

0 €: GitHub Actions y GitHub Pages son gratuitos para repositorios públicos.
