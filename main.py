

import argparse
import base64
import ftplib
import ipaddress
import json
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

try:
    import requests
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
except ImportError:
    print("Este script precisa do pacote 'requests'. Instale com:")
    print("    pip install -r requirements.txt")
    sys.exit(1)

# --------------------------------------------------------------------------
# Visual (ANSI) — ainda funciona em terminais que não suportam cor, só ignora
# --------------------------------------------------------------------------

GREEN = "\033[92m"
RED = "\033[91m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
BOLD = "\033[1m"
RESET = "\033[0m"

BANNER = f"""{GREEN}{BOLD}
 _____    _____    _____                 _ _ _
|_   _|__|_   _|  / ____|               | (_) |
  | |/ _ \\ | |   | (___   ___  ___ _   _| |_| |_ _   _
  | | (_) || |    \\___ \\ / _ \\/ __| | | | | | __| | | |
  | |\\___/ | |    ____) |  __/ (__| |_| | | | |_| |_| |
  |_|      |_|   |_____/ \\___|\\___|\\__,_|_|_|\\__|\\__, |
                                                   __/ |
                    IoT Security Auditor         |___/
{RESET}{CYAN}   Auditoria DEFENSIVA de dispositivos IoT — CyberGuard Academy{RESET}
{YELLOW}   Use apenas em redes/dispositivos que você possui ou tem autorização{RESET}
"""

# --------------------------------------------------------------------------
# Base de conhecimento: portas, assinaturas de dispositivo e credenciais
# padrão amplamente documentadas publicamente (manuais de fabricante,
# advisories de segurança, listas já públicas como a do botnet Mirai).
# --------------------------------------------------------------------------

PORT_INFO = {
    21: ("FTP", "Transferência de arquivos, frequentemente sem criptografia."),
    22: ("SSH", "Acesso remoto seguro — ainda assim pode ter credenciais fracas."),
    23: ("Telnet", "Protocolo sem criptografia, alvo clássico de botnets IoT (ex: Mirai)."),
    80: ("HTTP", "Interface web de administração."),
    81: ("HTTP-alt", "Interface web alternativa (comum em câmeras IP)."),
    88: ("HTTP-alt", "Porta de gerenciamento comum em DVRs/NVRs Hikvision."),
    443: ("HTTPS", "Interface web administrativa criptografada."),
    554: ("RTSP", "Streaming de vídeo — pode expor o feed da câmera sem autenticação."),
    1900: ("SSDP/UPnP", "Descoberta UPnP — pode indicar redirecionamento de porta não intencional."),
    2000: ("HTTP-alt", "Porta de gerenciamento alternativa."),
    5000: ("HTTP-alt/UPnP", "Painel de gerenciamento ou UPnP (comum em NAS e câmeras)."),
    7001: ("HTTP-alt", "Painel administrativo alternativo."),
    7547: ("TR-069/CWMP", "Gerenciamento remoto de operadoras — vetor clássico de botnets IoT."),
    8000: ("HTTP-alt", "Painel administrativo (comum em DVRs Dahua)."),
    8080: ("HTTP-alt", "Painel administrativo ou proxy."),
    8081: ("HTTP-alt", "Painel administrativo alternativo."),
    8443: ("HTTPS-alt", "Painel administrativo criptografado alternativo."),
    9000: ("HTTP-alt", "Painel administrativo alternativo."),
    34567: ("Dahua-proprietário", "Protocolo proprietário usado por DVRs Dahua e clones OEM."),
    37777: ("Dahua-proprietário", "Protocolo proprietário usado por DVRs Dahua e clones OEM."),
}

DEFAULT_PORTS = sorted(PORT_INFO.keys())

HTTP_PORTS = (80, 81, 88, 443, 2000, 5000, 7001, 8000, 8080, 8081, 8443, 9000)

# (serviço, usuário, senha, observação) — para checagem opcional (--check-credentials)
DEFAULT_CREDENTIALS = [
    ("telnet", "root", "vizxv", "Genérico/Dahua (lista pública Mirai)"),
    ("telnet", "root", "xc3511", "Genérico/Dahua (lista pública Mirai)"),
    ("telnet", "root", "888888", "Dahua/Hikvision"),
    ("telnet", "root", "666666", "Dahua"),
    ("telnet", "admin", "admin", "Genérico"),
    ("telnet", "admin", "1234", "Genérico"),
    ("telnet", "admin", "", "Genérico (sem senha)"),
    ("telnet", "root", "", "Genérico (sem senha)"),
    ("telnet", "root", "root", "Genérico"),
    ("telnet", "ubnt", "ubnt", "Ubiquiti"),
    ("telnet", "supervisor", "supervisor", "Genérico"),
    ("http", "admin", "admin", "Genérico"),
    ("http", "admin", "12345", "Genérico"),
    ("http", "admin", "123456", "Genérico"),
    ("http", "admin", "888888", "Dahua/Hikvision"),
    ("http", "admin", "", "Genérico (sem senha)"),
    ("http", "root", "admin", "Genérico"),
    ("http", "guest", "guest", "Genérico"),
    ("ftp", "admin", "admin", "Genérico"),
    ("ftp", "anonymous", "", "FTP anônimo habilitado"),
    ("rtsp", "admin", "admin", "Genérico"),
    ("rtsp", "admin", "12345", "Genérico"),
]

DEVICE_SIGNATURES = [
    ("dahua", "DVR/Câmera Dahua (ou clone OEM)"),
    ("hikvision", "DVR/Câmera Hikvision"),
    ("goahead", "Servidor embarcado GoAhead (comum em câmeras IP baratas)"),
    ("boa/", "Servidor embarcado Boa (comum em roteadores/câmeras)"),
    ("rtsp/1.0", "Servidor RTSP (streaming de vídeo)"),
    ("busybox", "Sistema embarcado BusyBox (típico de IoT)"),
    ("router", "Roteador doméstico"),
    ("ipcam", "Câmera IP genérica"),
]

RECOMMENDATIONS = {
    "telnet_open": "Desative o Telnet no dispositivo (se houver essa opção) ou bloqueie a porta 23 no firewall/roteador. Prefira SSH com autenticação por chave.",
    "default_credentials": "Troque IMEDIATAMENTE a senha padrão por uma senha forte e exclusiva para este dispositivo.",
    "rtsp_unauthenticated": "Habilite autenticação no stream RTSP e evite expor a porta 554 diretamente à internet (prefira VPN para acesso remoto).",
    "unencrypted_admin_panel": "Prefira acessar o painel administrativo via HTTPS; desative o HTTP puro se o dispositivo suportar.",
    "device_exposed_publicly": "Este IP não está em uma faixa privada — confirme se a exposição direta à internet é realmente intencional e necessária.",
    "upnp_detected": "Desative o UPnP no roteador para evitar que dispositivos abram portas para a internet sem você perceber.",
}


# --------------------------------------------------------------------------
# Descoberta e varredura
# --------------------------------------------------------------------------

def is_private_target(ip_str):
    try:
        return ipaddress.ip_address(ip_str).is_private
    except ValueError:
        return False


def expand_targets(spec):
    """Aceita IP único, hostname ou faixa CIDR e devolve uma lista de IPs."""
    try:
        network = ipaddress.ip_network(spec, strict=False)
        if network.num_addresses > 1:
            return [str(ip) for ip in network.hosts()]
        return [str(network.network_address)]
    except ValueError:
        pass
    try:
        resolved = socket.gethostbyname(spec)
        return [resolved]
    except socket.gaierror:
        print(f"{RED}Não foi possível resolver o alvo: {spec}{RESET}")
        sys.exit(1)


def grab_banner(ip, port, timeout):
    """Abre uma conexão TCP e tenta capturar um banner de identificação."""
    try:
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            sock.settimeout(min(timeout, 1.5))
            if port in HTTP_PORTS and port not in (443, 8443):
                sock.sendall(b"GET / HTTP/1.0\r\nHost: auditor\r\n\r\n")
                data = sock.recv(2048)
            elif port in (443, 8443):
                data = b""  # evita lidar com handshake TLS bruto aqui
            else:
                data = sock.recv(1024)
            return True, data.decode(errors="ignore")
    except (socket.timeout, ConnectionRefusedError, OSError):
        return False, ""


def scan_host(ip, ports, timeout, threads):
    open_ports = {}
    with ThreadPoolExecutor(max_workers=threads) as executor:
        futures = {executor.submit(grab_banner, ip, port, timeout): port for port in ports}
        for future in as_completed(futures):
            port = futures[future]
            try:
                is_open, banner = future.result()
            except Exception:
                is_open, banner = False, ""
            if is_open:
                open_ports[port] = banner
    return open_ports


def identify_device(banners):
    combined = " ".join(banners.values()).lower()
    findings = [label for sig, label in DEVICE_SIGNATURES if sig in combined]
    return findings or ["Dispositivo não identificado pela assinatura de banner"]


# --------------------------------------------------------------------------
# Checagem de credenciais padrão (somente com --check-credentials)
# --------------------------------------------------------------------------

def check_http_credentials(ip, port, timeout):
    found = []
    scheme = "https" if port in (443, 8443) else "http"
    url = f"{scheme}://{ip}:{port}/"
    for service, user, password, note in DEFAULT_CREDENTIALS:
        if service != "http":
            continue
        try:
            resp = requests.get(url, auth=(user, password), timeout=timeout, verify=False)
            if resp.status_code == 200:
                found.append((user, password, note))
                break
        except requests.RequestException:
            continue
    return found


def check_ftp_credentials(ip, port, timeout):
    found = []
    for service, user, password, note in DEFAULT_CREDENTIALS:
        if service != "ftp":
            continue
        try:
            ftp = ftplib.FTP()
            ftp.connect(ip, port, timeout=timeout)
            ftp.login(user, password)
            found.append((user, password, note))
            ftp.quit()
            break
        except Exception:
            continue
    return found


def check_telnet_credentials(ip, port, timeout):
    """Negociação simplificada de login/senha via socket bruto.

    Não implementa a negociação completa de opções Telnet (IAC) — suficiente
    para a maioria dos sistemas embarcados BusyBox, que só imprimem os
    prompts de texto puro.
    """
    found = []
    for service, user, password, note in DEFAULT_CREDENTIALS:
        if service != "telnet":
            continue
        try:
            with socket.create_connection((ip, port), timeout=timeout) as sock:
                sock.settimeout(timeout)
                banner = sock.recv(1024).decode(errors="ignore")
                if "login" not in banner.lower() and "user" not in banner.lower():
                    break  # prompt não reconhecido, não insiste nesta porta
                sock.sendall((user + "\r\n").encode())
                time.sleep(0.4)
                resp = sock.recv(1024).decode(errors="ignore")
                if "password" not in resp.lower() and "senha" not in resp.lower():
                    continue
                sock.sendall((password + "\r\n").encode())
                time.sleep(0.4)
                resp = sock.recv(1024).decode(errors="ignore")
                lowered = resp.lower()
                if any(x in lowered for x in ("incorrect", "failed", "denied", "invalid")):
                    continue
                if any(x in resp for x in ("$", "#", ">")) or "busybox" in lowered:
                    found.append((user, password, note))
                    break
        except Exception:
            continue
    return found


def check_rtsp_credentials(ip, port, timeout):
    found = []
    for service, user, password, note in DEFAULT_CREDENTIALS:
        if service != "rtsp":
            continue
        try:
            with socket.create_connection((ip, port), timeout=timeout) as sock:
                sock.settimeout(timeout)
                auth = base64.b64encode(f"{user}:{password}".encode()).decode()
                request = (
                    f"DESCRIBE rtsp://{ip}:{port}/ RTSP/1.0\r\n"
                    f"CSeq: 1\r\n"
                    f"Authorization: Basic {auth}\r\n\r\n"
                )
                sock.sendall(request.encode())
                resp = sock.recv(1024).decode(errors="ignore")
                if "200 ok" in resp.lower():
                    found.append((user, password, note))
                    break
        except Exception:
            continue
    return found


def check_default_credentials(ip, open_ports, timeout):
    results = []
    if 21 in open_ports:
        results += check_ftp_credentials(ip, 21, timeout)
    if 23 in open_ports:
        results += check_telnet_credentials(ip, 23, timeout)
    if 554 in open_ports:
        results += check_rtsp_credentials(ip, 554, timeout)
    for port in HTTP_PORTS:
        if port in open_ports:
            results += check_http_credentials(ip, port, timeout)
    return results


# --------------------------------------------------------------------------
# Descoberta UPnP/SSDP (opcional) — ajuda a flagar redirecionamento de porta
# que o próprio roteador fez sem o usuário perceber.
# --------------------------------------------------------------------------

def ssdp_discover(timeout=3):
    devices = []
    msg = (
        "M-SEARCH * HTTP/1.1\r\n"
        "HOST: 239.255.255.250:1900\r\n"
        "MAN: \"ssdp:discover\"\r\n"
        "MX: 2\r\n"
        "ST: ssdp:all\r\n\r\n"
    )
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(msg.encode(), ("239.255.255.250", 1900))
        start = time.time()
        while time.time() - start < timeout:
            try:
                data, addr = sock.recvfrom(2048)
                devices.append(addr[0])
            except socket.timeout:
                break
    except Exception:
        pass
    finally:
        sock.close()
    return sorted(set(devices))


# --------------------------------------------------------------------------
# Relatório
# --------------------------------------------------------------------------

def generate_report(results, ssdp_devices, output_path, fmt):
    timestamp = datetime.now().strftime("%d/%m/%Y %H:%M:%S")

    if fmt == "json":
        payload = {"gerado_em": timestamp, "resultados": results, "upnp_detectado": ssdp_devices}
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False, indent=2)
        return

    lines = [f"# Relatório de Auditoria IoT — {timestamp}", ""]
    lines.append("> Gerado pelo IoT Security Auditor (CyberGuard Academy) apenas para "
                  "dispositivos previamente autorizados pelo operador.\n")

    if not results:
        lines.append("Nenhum host com portas abertas foi encontrado no alvo informado.")
    for ip, data in results.items():
        lines.append(f"## Host: {ip}")
        lines.append(f"- **Dispositivo identificado:** {', '.join(data['device_guess'])}")
        lines.append(f"- **Classificação do IP:** {'Privado' if data['is_private'] else 'PÚBLICO'}")
        lines.append("- **Portas abertas:**")
        for port in sorted(data["open_ports"]):
            service, desc = PORT_INFO.get(port, ("Desconhecido", ""))
            lines.append(f"  - `{port}/tcp` — {service}: {desc}")

        if data["credentials_found"]:
            lines.append("- **Credenciais padrão funcionais encontradas:**")
            for service, user, password, note in data["credentials_found"]:
                shown_pw = password if password else "(em branco)"
                lines.append(f"  - {service.upper()}: `{user}` / `{shown_pw}` ({note})")

        if data["issues"]:
            lines.append("- **Recomendações:**")
            for issue in data["issues"]:
                lines.append(f"  - {RECOMMENDATIONS.get(issue, issue)}")
        lines.append("")

    if ssdp_devices:
        lines.append("## Dispositivos UPnP/SSDP detectados na rede")
        lines.append(f"- {RECOMMENDATIONS['upnp_detected']}")
        for ip in ssdp_devices:
            lines.append(f"  - {ip}")

    with open(output_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))


# --------------------------------------------------------------------------
# Confirmação de autorização — não é só um aviso decorativo, é um gate real
# --------------------------------------------------------------------------

def confirm_authorization(args):
    if args.yes:
        return True
    print(f"{YELLOW}{BOLD}AVISO LEGAL E ÉTICO{RESET}")
    print("Esta ferramenta só deve ser usada em redes e dispositivos que você")
    print("possui ou tem autorização explícita e por escrito para testar.")
    print("Acessar dispositivo alheio sem autorização pode configurar crime")
    print("(no Brasil: Lei 12.737/2012 e Marco Civil da Internet).\n")
    resp = input("Digite 'autorizo' para confirmar que você tem permissão para auditar este alvo: ")
    return resp.strip().lower() == "autorizo"


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="Auditor de segurança defensivo para dispositivos IoT em redes autorizadas."
    )
    parser.add_argument("target", help="IP único, hostname ou faixa CIDR (ex: 192.168.0.0/24)")
    parser.add_argument("--ports", help="Lista de portas separadas por vírgula (padrão: portas IoT comuns)")
    parser.add_argument("--timeout", type=float, default=2.0, help="Timeout de conexão em segundos (padrão: 2.0)")
    parser.add_argument("--threads", type=int, default=50, help="Threads simultâneas por host (padrão: 50)")
    parser.add_argument("--check-credentials", action="store_true",
                         help="Testa credenciais padrão conhecidas nos serviços encontrados")
    parser.add_argument("--check-upnp", action="store_true",
                         help="Também varre a rede local por dispositivos UPnP/SSDP")
    parser.add_argument("--allow-public", action="store_true",
                         help="Permite auditar IPs fora de faixas privadas (use com extremo cuidado)")
    parser.add_argument("--output", default="iot_audit_report.md", help="Arquivo de saída do relatório")
    parser.add_argument("--format", choices=["md", "json"], default="md", help="Formato do relatório")
    parser.add_argument("-y", "--yes", action="store_true",
                         help="Pula a confirmação interativa (use só em automações já autorizadas)")
    args = parser.parse_args()

    print(BANNER)

    if not confirm_authorization(args):
        print(f"{RED}Autorização não confirmada. Encerrando.{RESET}")
        sys.exit(1)

    ports = DEFAULT_PORTS
    if args.ports:
        ports = [int(p.strip()) for p in args.ports.split(",")]

    targets = expand_targets(args.target)

    public_targets = [ip for ip in targets if not is_private_target(ip)]
    if public_targets and not args.allow_public:
        print(f"{RED}O alvo inclui {len(public_targets)} IP(s) fora de faixas privadas (RFC1918).{RESET}")
        print("Por padrão esta ferramenta só audita redes privadas (ex: 192.168.x.x, 10.x.x.x).")
        print("Se você tem certeza de que possui autorização para auditar um IP público,")
        print("rode novamente com a flag --allow-public.")
        sys.exit(1)

    print(f"\n{CYAN}Escaneando {len(targets)} host(s) em até {len(ports)} porta(s) cada...{RESET}\n")

    results = {}
    for ip in targets:
        open_ports = scan_host(ip, ports, args.timeout, args.threads)
        if not open_ports:
            continue

        print(f"{GREEN}[+] {ip}{RESET} — portas abertas: {', '.join(str(p) for p in sorted(open_ports))}")

        device_guess = identify_device(open_ports)
        issues = []
        if 23 in open_ports:
            issues.append("telnet_open")
        if 554 in open_ports:
            issues.append("rtsp_unauthenticated")
        if any(p in open_ports for p in HTTP_PORTS if p not in (443, 8443)):
            issues.append("unencrypted_admin_panel")
        if not is_private_target(ip):
            issues.append("device_exposed_publicly")

        credentials_found = []
        if args.check_credentials:
            print(f"    {YELLOW}Testando credenciais padrão conhecidas...{RESET}")
            credentials_found = check_default_credentials(ip, open_ports, args.timeout)
            if credentials_found:
                issues.append("default_credentials")
                print(f"    {RED}{BOLD}Credenciais padrão funcionais encontradas!{RESET}")

        results[ip] = {
            "open_ports": open_ports,
            "device_guess": device_guess,
            "issues": list(dict.fromkeys(issues)),
            "credentials_found": credentials_found,
            "is_private": is_private_target(ip),
        }

    ssdp_devices = []
    if args.check_upnp:
        print(f"\n{CYAN}Procurando dispositivos UPnP/SSDP na rede...{RESET}")
        ssdp_devices = ssdp_discover()

    generate_report(results, ssdp_devices, args.output, args.format)
    print(f"\n{GREEN}{BOLD}Relatório salvo em: {args.output}{RESET}")


if __name__ == "__main__":
    main()