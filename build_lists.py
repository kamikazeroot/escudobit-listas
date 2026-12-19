"""Servidor de listas de EscudoBit.

Junta las fuentes públicas de webs maliciosas, añade las propias (denuncias revisadas y
dominios españoles detectados) y publica dos archivos que descargan todas las apps:

    public/v1/blacklist.txt   lista negra (un dominio por línea)
    public/v1/whitelist.txt   lista blanca (webs oficiales, marcas)
    public/v1/brechas.json    empresas españolas con brechas recientes (la app las compara con su libreta)

Lo ejecuta GitHub Actions cada 6 horas (ver .github/workflows/actualizar-listas.yml).
También se puede ejecutar a mano:  python build_lists.py
"""
import csv
import io
import re
import time
import urllib.parse
import urllib.request
import zipfile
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


# ---------- Webs oficiales automáticas (Wikidata + Tranco) ----------
# Wikidata guarda la «web oficial» de empresas, bancos, ayuntamientos, organismos… de España.
# Solo se aceptan las que además están en el millón de webs más visitadas del mundo (Tranco): así,
# si alguien cambiara en Wikidata la web de un banco por una de estafa recién creada, no entraría.
# Se rehace una vez por semana; si falla, se sigue usando la última buena (carpeta cache/).

CACHE_OFICIALES = HERE / "cache" / "oficiales-auto.txt"
DIAS_CACHE = 7
UA = {"User-Agent": "TuEscudo-listas/1.0 (https://tuescudo.es)"}

# Tipo de entidad en Wikidata → cómo se nombra ("{}" es el nombre de la entidad).
CLASES = {
    "Q4830453": "{}",   # empresa
    "Q6881511": "{}",   # empresa (enterprise)
    "Q783794": "{}",    # compañía
    "Q891723": "{}",    # empresa cotizada
    "Q22687": "{}",     # banco
    "Q157963": "{}",    # caja de ahorros
    "Q1145276": "{}",   # aseguradora
    "Q2401749": "{}",   # operadora de telecomunicaciones
    "Q1326624": "{}",   # eléctrica
    "Q46970": "{}",     # aerolínea
    "Q507619": "{}",    # cadena de tiendas
    "Q18043413": "{}",  # cadena de supermercados
    "Q327333": "{}",    # organismo público
    "Q2074737": "el Ayuntamiento de {}",  # municipio de España
    "Q3918": "{}",      # universidad
    "Q16917": "{}",     # hospital
    "Q11032": "{}",     # periódico
}

# Webs donde cualquiera tiene su página: la de una empresa ahí no hace oficial a toda la plataforma.
PLATAFORMAS = NEVER_BLOCK | {
    "facebook.com", "instagram.com", "twitter.com", "x.com", "youtube.com", "linkedin.com", "tiktok.com",
    "wix.com", "jimdo.com", "jimdofree.com", "webnode.es", "webnode.com", "site123.me", "tumblr.com",
    "google.es", "goo.gl", "wikipedia.org", "wikimedia.org", "archive.org", "mystrikingly.com",
    "business.site", "eventbrite.es", "eventbrite.com", "medium.com", "substack.com", "tripadvisor.es",
}

# Terminaciones de dos partes (empresa.com.es → la web es «empresa.com.es»).
DOBLES = {"com.es", "org.es", "nom.es", "gob.es", "edu.es", "co.uk", "org.uk", "com.ar", "com.mx", "com.br"}


def registrable(host: str) -> str:
    partes = host.split(".")
    n = 3 if ".".join(partes[-2:]) in DOBLES else 2
    return ".".join(partes[-n:])


def _descargar(url: str, timeout: int = 120, cabeceras: dict | None = None) -> bytes:
    req = urllib.request.Request(url, headers={**UA, **(cabeceras or {})})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def tranco() -> set[str]:
    datos = _descargar("https://tranco-list.eu/top-1m.csv.zip", timeout=180)
    with zipfile.ZipFile(io.BytesIO(datos)) as z:
        texto = z.read(z.namelist()[0]).decode("utf-8", "replace")
    return {linea.split(",", 1)[1].strip().lower() for linea in texto.splitlines() if "," in linea}


def wikidata(clase: str) -> list[tuple[str, str]]:
    consulta = (
        f"SELECT ?web ?itemLabel WHERE {{ ?item wdt:P31 wd:{clase} ; wdt:P17 wd:Q29 ; wdt:P856 ?web . "
        'SERVICE wikibase:label { bd:serviceParam wikibase:language "es,ca,gl,eu,en". } }'
    )
    url = "https://query.wikidata.org/sparql?" + urllib.parse.urlencode({"query": consulta})
    for intento in range(3):  # Wikidata a veces da un error pasajero (502)
        try:
            datos = _descargar(url, cabeceras={"Accept": "text/csv"})
            break
        except Exception:
            if intento == 2:
                raise
            time.sleep(20 * (intento + 1))
    filas = csv.reader(io.StringIO(datos.decode("utf-8")))
    next(filas, None)
    return [(f[0], f[1]) for f in filas if len(f) >= 2]


# Administraciones que alojan las webs de sus organismos y ayuntamientos («risco.dip-badajoz.es»).
PADRES_PUBLICOS = {
    "gob.es", "gencat.cat", "gva.es", "juntadeandalucia.es", "xunta.gal", "xunta.es", "euskadi.eus",
    "jccm.es", "castillalamancha.es", "jcyl.es", "aragon.es", "navarra.es", "madrid.org", "carm.es",
    "juntaex.es", "asturias.es", "cantabria.es", "larioja.org", "gobiernodecanarias.org", "caib.es",
    "dip-badajoz.es", "ayuntamientosdevalladolid.es", "burgos.es", "diba.cat", "dival.es",
}


def generar_oficiales() -> dict[str, str]:
    populares = tranco()
    if len(populares) < 500_000:
        raise RuntimeError(f"Tranco incompleto: {len(populares)}")
    candidatas: dict[str, str] = {}
    for clase, formato in CLASES.items():
        try:
            filas = wikidata(clase)
        except Exception as exc:  # una consulta lenta no tira las demás
            print(f"   FALLO  Wikidata {clase}: {exc}")
            continue
        for web, nombre in filas:
            host = (urllib.parse.urlsplit(web).hostname or "").lower().removeprefix("www.").rstrip(".")
            nombre = " ".join(nombre.replace("|", " ").split())[:60]
            if not host or "." not in host or not host.isascii() or not nombre:
                continue
            if re.fullmatch(r"Q\d+", nombre):  # sin nombre en ningún idioma
                continue
            base = registrable(host)
            if base in PLATAFORMAS or host in PLATAFORMAS or base not in populares:
                continue
            nombre = formato.format(nombre)
            # Varias entidades con la misma web (la empresa y sus filiales): el nombre más corto es la marca.
            if host not in candidatas or len(nombre) < len(candidatas[host]):
                candidatas[host] = nombre
        print(f"{len(candidatas):>7} webs candidatas tras Wikidata {clase} ({len(filas)} entidades)")
        time.sleep(2)  # sin agobiar a Wikidata

    # Una web que cuelga de otra («pueblo.alojamiento-gratis.com») solo vale si la principal es oficial o
    # de una Administración: las de alojamientos gratuitos se abandonan y las puede coger cualquiera.
    principales = {h for h in candidatas if h == registrable(h)}
    oficiales = {
        h: n for h, n in candidatas.items()
        if h == registrable(h) or registrable(h) in principales or registrable(h) in PADRES_PUBLICOS
    }
    print(f"{len(candidatas) - len(oficiales):>7} descartadas por colgar de un alojamiento ajeno")
    if len(oficiales) < 300:
        raise RuntimeError(f"Muy pocas webs oficiales: {len(oficiales)}")
    return oficiales


def oficiales_automaticas() -> dict[str, str]:
    """Las webs oficiales de la última semana; si toca rehacerlas y falla, las de la vez anterior."""
    def leer() -> tuple[float, dict[str, str]]:
        if not CACHE_OFICIALES.exists():
            return 0.0, {}
        lineas = CACHE_OFICIALES.read_text(encoding="utf-8").splitlines()
        fecha = next((float(l.split(":", 1)[1]) for l in lineas if l.startswith("# generado:")), 0.0)
        return fecha, dict(l.split("|", 1) for l in lineas if "|" in l and not l.startswith("#"))

    fecha, anteriores = leer()
    if (time.time() - fecha) / 86400 < DIAS_CACHE:
        return anteriores
    try:
        nuevas = generar_oficiales()
    except Exception as exc:
        print(f"   FALLO  webs oficiales automáticas: {exc} (se usan las anteriores)")
        return anteriores
    CACHE_OFICIALES.parent.mkdir(parents=True, exist_ok=True)
    CACHE_OFICIALES.write_text(
        f"# Webs oficiales automáticas (Wikidata + Tranco)\n# generado:{time.time():.0f}\n"
        + "\n".join(f"{k}|{v}" for k, v in sorted(nuevas.items())) + "\n",
        encoding="utf-8",
    )
    return nuevas

# ---------- Brechas recientes de empresas ----------

BRECHAS_DIAS = 180
CACHE_RANSOMWARE = HERE / "cache" / "ransomware-es.json"


def _brechas_propias() -> list[dict]:
    """Las revisadas a mano en propias/brechas.txt."""
    fichero = HERE / "propias" / "brechas.txt"
    salida = []
    if not fichero.exists():
        return salida
    for linea in fichero.read_text(encoding="utf-8").splitlines():
        linea = linea.strip()
        if not linea or linea.startswith("#"):
            continue
        partes = (linea.split("|") + [""] * 7)[:7]
        fecha, nombre, dominios, datos, clave, fuente, resumen = (p.strip() for p in partes)
        doms = [d.strip().lower() for d in dominios.split(",") if d.strip()]
        if not fecha or not nombre or not doms:
            continue
        salida.append({
            "id": f"m-{doms[0]}-{fecha}",
            "name": nombre,
            "domains": doms,
            "date": fecha,
            "data": [d.strip() for d in datos.split(",") if d.strip()],
            "password": clave.lower() == "si",
            "source": fuente,
            "summary": resumen,
            "kind": "manual",
        })
    return salida


def _brechas_ransomware() -> list[dict]:
    """Víctimas españolas publicadas por grupos de ransomware (ransomware.live, uso no comercial citando la fuente)."""
    import json
    try:
        texto = None
        for intento in range(2):  # a veces tarda demasiado; solo admite una consulta por minuto
            try:
                texto = _descargar("https://api.ransomware.live/v2/countryvictims/ES", timeout=120).decode("utf-8", "replace")
                break
            except Exception as exc:
                if intento == 1:
                    raise
                print(f"   ransomware.live no responde ({exc}): se prueba otra vez en 65 s")
                time.sleep(65)
        victimas = json.loads(texto)
        if not isinstance(victimas, list) or not victimas:
            raise ValueError("respuesta vacía")
        CACHE_RANSOMWARE.parent.mkdir(parents=True, exist_ok=True)
        CACHE_RANSOMWARE.write_text(texto, encoding="utf-8")
    except Exception as exc:  # caída o límite de consultas: se usa la última copia
        print(f"   FALLO  ransomware.live: {exc}")
        if not CACHE_RANSOMWARE.exists():
            return []
        victimas = json.loads(CACHE_RANSOMWARE.read_text(encoding="utf-8"))
    salida = []
    for v in victimas:
        web = (v.get("website") or "").strip().lower()
        web = re.sub(r"^https?://", "", web).split("/")[0].removeprefix("www.").strip(".")
        if not web or web == "none" or "." not in web or " " in web:
            continue
        fecha = (v.get("discovered") or v.get("published") or "")[:10]
        if not re.match(r"\d{4}-\d{2}-\d{2}$", fecha):
            continue
        nombre = (v.get("post_title") or web).strip()
        if nombre.lower().startswith("unknown"):
            continue
        salida.append({
            "id": f"r-{registrable(web)}-{fecha}",
            "name": nombre[:60],
            "domains": [registrable(web)],
            "date": fecha,
            "data": [],
            "password": False,
            "source": "https://www.ransomware.live/",
            "summary": "",
            "kind": "ransomware",
        })
    return salida


def generar_brechas() -> None:
    import json
    from datetime import timedelta
    limite = (datetime.now(timezone.utc) - timedelta(days=BRECHAS_DIAS)).strftime("%Y-%m-%d")
    propias = [b for b in _brechas_propias() if b["date"] >= limite]
    vistos = {d for b in propias for d in b["domains"]}
    automaticas = [b for b in _brechas_ransomware()
                   if b["date"] >= limite and not any(d in vistos for d in b["domains"])]
    # Si la misma web sale varias veces, se queda la más reciente.
    unicas: dict[str, dict] = {}
    for b in sorted(automaticas, key=lambda b: b["date"]):
        unicas[b["domains"][0]] = b
    todas = sorted(propias + list(unicas.values()), key=lambda b: b["date"], reverse=True)
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "brechas.json").write_text(json.dumps({
        "updated": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%MZ"),
        "sources": ["Revisión manual (medios y avisos oficiales)", "ransomware.live"],
        "breaches": todas,
    }, ensure_ascii=False, indent=0), encoding="utf-8")
    print(f"{len(todas):>7} brechas recientes ({len(propias)} revisadas a mano)")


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
    print(f"{len(domains):>7} dominios publicados en {OUT}")

    # Lista blanca: la de a mano y, detrás, las webs oficiales automáticas que no estén ya ni en la
    # lista negra (si una web oficial está ahí, puede haber sido atacada: no se pone en verde).
    manual = (HERE / "whitelist.txt").read_text(encoding="utf-8")
    auto = {
        k: v for k, v in oficiales_automaticas().items()
        if k not in protegidas and not any(k.endswith("." + p) for p in protegidas)
        and k not in domains and registrable(k) not in domains
    }
    (OUT / "whitelist.txt").write_text(
        manual.rstrip("\n") + f"\n\n[official]\n# Automáticas (Wikidata + Tranco) · {stamp} · {len(auto)} webs\n"
        + "\n".join(f"{k}|{v}" for k, v in sorted(auto.items())) + "\n",
        encoding="utf-8",
    )
    print(f"{len(auto):>7} webs oficiales automáticas en la lista blanca")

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

    # Brechas de empresas: si falla, no se para lo demás.
    try:
        generar_brechas()
    except Exception as exc:
        print(f"   FALLO  brechas: {exc}")


if __name__ == "__main__":
    main()
