# Vigila desde fuera el DNS privado de TuEscudo, como lo usa un móvil. Si algo falla termina con error
# y GitHub manda un correo. Hace 3 intentos separados para no avisar por un corte de unos segundos.
import datetime as dt, os, random, socket, ssl, struct, sys, time

# SERVIDOR (opcional) sirve para ensayar el aviso con una dirección que no existe.
SERVIDORES = [os.environ["SERVIDOR"]] if os.environ.get("SERVIDOR") else ["seguro.tuescudo.es", "dns.tuescudo.es"]
DIAS_CERTIFICADO = 14
ESPERAS = [30, 60]  # segundos entre intentos
CTX = ssl.create_default_context()


def leer(s, n):
    datos = b""
    while len(datos) < n:
        trozo = s.recv(n - len(datos))
        if not trozo:
            raise ConnectionError("el servidor cortó la conexión")
        datos += trozo
    return datos


def comprobar(host):
    with socket.create_connection((host, 853), timeout=8) as s, CTX.wrap_socket(s, server_hostname=host) as t:
        caduca = ssl.cert_time_to_seconds(t.getpeercert()["notAfter"])
        ident = random.randint(0, 65535)
        nombre = b"".join(bytes([len(p)]) + p for p in b"google.com".split(b"."))
        q = struct.pack(">HHHHHH", ident, 0x0100, 1, 0, 0, 0) + nombre + b"\0" + struct.pack(">HH", 1, 1)
        inicio = time.time()
        t.sendall(struct.pack(">H", len(q)) + q)
        r = leer(t, struct.unpack(">H", leer(t, 2))[0])
        ms = (time.time() - inicio) * 1000
    ident_r, marcas, _, respuestas = struct.unpack(">HHHH", r[:8])
    if ident_r != ident or marcas & 0x0F or respuestas == 0:
        raise ValueError(f"respuesta incorrecta (código {marcas & 0x0F}, {respuestas} respuestas)")
    dias = int((caduca - time.time()) / 86400)
    print(f"{host}: bien, {ms:.0f} ms, certificado para {dias} días")
    return dias


def main():
    fallos = []
    for host in SERVIDORES:
        for intento in range(len(ESPERAS) + 1):
            try:
                dias = comprobar(host)
                if dias < DIAS_CERTIFICADO:
                    fallos.append(f"{host}: el certificado caduca en {dias} días")
                break
            except Exception as e:
                print(f"{host}: intento {intento + 1} fallido: {type(e).__name__}: {e}")
                if intento == len(ESPERAS):
                    fallos.append(f"{host} no responde bien: {type(e).__name__}: {e}")
                else:
                    time.sleep(ESPERAS[intento])
    for f in fallos:
        print(f"::error title=TuEscudo DNS::{f}")
    print(dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC"), "FALLO" if fallos else "TODO BIEN")
    return 1 if fallos else 0


if __name__ == "__main__":
    sys.exit(main())
