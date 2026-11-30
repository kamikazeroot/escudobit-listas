"""Servidor de listas de EscudoBit.

Junta las fuentes públicas de webs maliciosas, añade las propias (denuncias revisadas y
dominios españoles detectados) y publica dos archivos que descargan todas las apps:

    public/v1/blacklist.txt   lista negra (un dominio por línea)
    public/v1/whitelist.txt   lista blanca (webs oficiales, marcas)

Lo ejecuta GitHub Actions cada 6 horas (ver .github/workflows/actualizar-listas.yml).
También se puede ejecutar a mano:  python build_lists.py
"""
import shutil
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = HERE / "public" / "v1"

SOURCES = [
    # Phishing: OpenPhish, PhishTank y PhishStats reunidos (malware-filter, CC0)
    "https://malware-filter.gitlab.io/malware-filter/phishing-filter-domains.txt",
    # Webs que reparten virus, de URLhaus (malware-filter, CC0)
    "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-domains-online.txt",
    # Phishing de las últimas horas (OpenPhish, lista comunitaria)
    "https://openphish.com/feed.txt",
    # Phishing y estafas activos, comprobados a menudo (PhishDestroy, licencia MIT)
    "https://raw.githubusercontent.com/phishdestroy/destroylist/main/dns/active_domains.txt",
]

# Plataformas donde cualquiera publica: nunca se bloquean enteras (igual que en la app).
NEVER_BLOCK = {
    "blogspot.com", "weebly.com", "firebaseapp.com", "web.app", "netlify.app", "vercel.app",
    "github.io", "pages.dev", "workers.dev", "google.com", "sites.google.com", "docs.google.com",
    "wixsite.com", "000webhostapp.com", "godaddysites.com", "square.site", "webflow.io", "glitch.me",
    "r2.dev", "ipfs.io", "dropbox.com", "forms.gle", "linktr.ee", "amazonaws.com",
    "azurewebsites.net", "herokuapp.com", "wordpress.com", "canva.site", "notion.site",
    "translate.goog", "microsoft.com", "live.com", "sharepoint.com", "1drv.ms", "bit.ly", "t.co",
}


def host_of(line: str) -> str | None:
    line = line.strip()
    if not line or line[0] in "#!":
        return None
    token = line.split()[-1]
    host = token.split("://", 1)[-1].split("/", 1)[0].split("?", 1)[0].split(":", 1)[0].split("@")[-1].lower()
    if host.startswith("www."):
        host = host[4:]
    return host if "." in host and len(host) <= 253 and host not in NEVER_BLOCK else None


# ---------- Imitaciones con letras de otros alfabetos (solo para el filtro del servidor) ----------
# La app ya las detecta sola (en los enlaces y en el escudo por VPN). Esta lista es para cuando filtra
# el servidor (DNS privado y VPN de wifi pública): ahí no se puede descifrar el «xn--» en cada consulta,
# así que se preparan de antemano las imitaciones de las webs que protegemos.

# Letras que se ven iguales que las nuestras. Las de la primera posición son cirílicas: con ellas se
# puede escribir la palabra entera en cirílico (lo que permiten la mayoría de los registros).
PARECIDAS = {
    "a": "а", "c": "сϲ", "d": "ԁ", "e": "е", "h": "һ", "i": "іι", "j": "ј", "k": "кκ", "l": "ӏ",
    "o": "оοօ", "p": "рρ", "q": "ԛ", "s": "ѕ", "w": "ԝ", "x": "хχ", "y": "у",
    "g": "ց", "n": "ո", "u": "սυ", "v": "ν",
}
CIRILICAS = set("асԁеһіјкӏорԛѕԝху")

# Terminaciones donde se pueden registrar nombres en cirílico o griego (en .es no se puede).
TERMINACIONES = ["com", "net", "org", "info", "biz", "online", "site", "top", "xyz", "shop", "store",
                 "live", "club", "icu", "pro", "app", "eu"]

# Terminaciones escritas en cirílico, griego o armenio (.рф, .срб, .ελ…): se bloquean enteras,
# igual que hace la app con cualquier dirección en esos alfabetos.
TERMINACIONES_OTRO_ALFABETO = [
    "рф", "рус", "срб", "бг", "мкд", "укр", "қаз", "мон", "бел", "ею", "москва", "дети", "онлайн",
    "сайт", "орг", "ком", "католик", "ελ", "ευ", "հայ",
]


def _a_idna(etiqueta: str) -> str | None:
    try:
        return etiqueta.encode("idna").decode("ascii")
    except UnicodeError:
        return None


def variantes(palabra: str) -> set[str]:
    """Imitaciones de una palabra: cambiando una letra, y toda en cirílico si se puede."""
    salida: set[str] = set()
    for i, letra in enumerate(palabra):
        for otra in PARECIDAS.get(letra, ""):
            salida.add(palabra[:i] + otra + palabra[i + 1:])
    if all(not c.isalpha() or c in PARECIDAS for c in palabra):
        entera = "".join(PARECIDAS[c][0] if c.isalpha() else c for c in palabra)
        if any(c in CIRILICAS for c in entera):
            salida.add(entera)
    return salida


def homografos(palabras: set[str]) -> set[str]:
    dominios: set[str] = set()
    for palabra in palabras:
        if len(palabra) < 3 or not palabra.replace("-", "").isalnum() or not palabra.isascii():
            continue
        for v in variantes(palabra):
            etiqueta = _a_idna(v)
            if etiqueta and etiqueta.startswith("xn--"):
                dominios.update(f"{etiqueta}.{t}" for t in TERMINACIONES)
    for t in TERMINACIONES_OTRO_ALFABETO:
        etiqueta = _a_idna(t)
        if etiqueta:
            dominios.add(etiqueta)
    return dominios


def palabras_protegidas() -> set[str]:
    """Nombres de las webs oficiales y populares, y las palabras de marca de la lista blanca."""
    palabras: set[str] = set()
    seccion = ""
    for linea in (HERE / "whitelist.txt").read_text(encoding="utf-8").splitlines():
        linea = linea.strip()
        if linea.startswith("[") and linea.endswith("]"):
            seccion = linea.strip("[]").lower()
            continue
        if "|" not in linea or linea.startswith("#"):
            continue
        clave = linea.split("|", 1)[0].strip().lower()
        if seccion in ("official", "popular"):
            partes = [p for p in clave.split(".") if p not in ("gob", "com", "org", "net", "es")]
            if partes:
                palabras.add(partes[-1])
        elif seccion in ("brands", "lookalike"):
            palabras.add(clave)
    return palabras


def main() -> None:
    domains: set[str] = set()
    for url in SOURCES:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "EscudoBit-listas"})
            with urllib.request.urlopen(req, timeout=60) as resp:
                text = resp.read().decode("utf-8", "replace")
            found = {h for h in map(host_of, text.splitlines()) if h}
            print(f"{len(found):>7} dominios  {url}")
            domains |= found
        except Exception as exc:  # una fuente caída no debe parar las demás
            print(f"   FALLO  {url}: {exc}")

    # Listas propias, revisadas a mano (denuncias de usuarios, campañas españolas).
    extra = HERE / "propias" / "blacklist-propia.txt"
    if extra.exists():
        own = {h for h in map(host_of, extra.read_text(encoding="utf-8").splitlines()) if h}
        print(f"{len(own):>7} dominios  propias")
        domains |= own

    # Nunca se bloquea una web oficial o popular de la lista blanca, aunque una lista la incluya por error.
    protegidas = set()
    seccion = ""
    for linea in (HERE / "whitelist.txt").read_text(encoding="utf-8").splitlines():
        linea = linea.strip()
        if linea.startswith("[") and linea.endswith("]"):
            seccion = linea.strip("[]").lower()
        elif "|" in linea and seccion in ("official", "popular"):
            protegidas.add(linea.split("|", 1)[0].strip().lower())
    quitadas = {d for d in domains if d in protegidas or any(d.endswith("." + p) for p in protegidas)}
    if quitadas:
        print(f"{len(quitadas):>7} dominios oficiales quitados de la lista negra")
        domains -= quitadas

    if len(domains) < 1000:
        raise SystemExit("Muy pocos dominios: no se publica para no dejar a las apps sin protección.")

    OUT.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    (OUT / "blacklist.txt").write_text(
        f"# EscudoBit · Lista negra · {stamp} · {len(domains)} dominios\n" + "\n".join(sorted(domains)) + "\n",
        encoding="utf-8",
    )
    shutil.copyfile(HERE / "whitelist.txt", OUT / "whitelist.txt")
    print(f"{len(domains):>7} dominios publicados en {OUT}")

    # Imitaciones con otros alfabetos: archivo aparte, porque lo usa solo el servidor (la app ya las detecta).
    imitaciones = homografos(palabras_protegidas())
    (OUT / "homografos.txt").write_text(
        f"! TuEscudo · Imitaciones con letras de otros alfabetos · {stamp} · {len(imitaciones)} dominios\n"
        "! Webs que copian el nombre de un banco, Correos, la DGT o una web popular con letras cirílicas,\n"
        "! griegas o armenias que se ven iguales, y las terminaciones escritas en esos alfabetos.\n"
        + "\n".join(f"||{d}^" for d in sorted(imitaciones)) + "\n",
        encoding="utf-8",
    )
    print(f"{len(imitaciones):>7} imitaciones con otros alfabetos")


if __name__ == "__main__":
    main()
