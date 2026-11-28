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


if __name__ == "__main__":
    main()
