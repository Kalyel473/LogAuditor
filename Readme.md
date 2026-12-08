# IoT Security Auditor

Auditor de segurança defensivo para dispositivos IoT  câmeras IP, DVRs, NVRs e roteadores  escrito em Python puro, sem dependências além do `requests`.

![Python](https://img.shields.io/badge/python-3.8%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Status](https://img.shields.io/badge/status-ativo-brightgreen)
![Platform](https://img.shields.io/badge/plataforma-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey)

---

## Índice

- [Sobre o projeto](#sobre-o-projeto)
- [Funcionalidades](#funcionalidades)
- [Como funciona](#como-funciona)
- [Instalação](#instalação)
- [Uso](#uso)
- [Referência de parâmetros](#referência-de-parâmetros)
- [Portas e serviços monitorados](#portas-e-serviços-monitorados)
- [Detecção de credenciais padrão](#detecção-de-credenciais-padrão)
- [Formato do relatório](#formato-do-relatório)
- [Glossário técnico](#glossário-técnico)
- [Uso responsável e aspectos legais](#uso-responsável-e-aspectos-legais)
- [Limitações conhecidas](#limitações-conhecidas)
- [Roadmap](#roadmap)
- [Perguntas frequentes](#perguntas-frequentes)
- [Contribuindo](#contribuindo)
- [Licença](#licença)

---

## Sobre o projeto

A maior parte das ferramentas de reconhecimento IoT foi pensada para quem ataca: encontrar um alvo exposto e explorá-lo. O **IoT Security Auditor** inverte essa lógica. Ele foi construído para quem defende — administradores de rede, integradores de CFTV, profissionais de segurança e qualquer pessoa responsável por uma rede com câmeras, DVRs ou outros dispositivos embarcados conectados.

A proposta é simples: apontar a ferramenta para a própria rede (ou para uma rede com autorização formal de teste) e receber, em poucos minutos, um diagnóstico objetivo de onde estão os riscos — protocolos sem criptografia habilitados, credenciais de fábrica ainda ativas, redirecionamento de porta feito silenciosamente pelo roteador — junto com a recomendação de correção para cada item.

Por padrão, o escopo de varredura é restrito a faixas de IP privadas. Testar um alvo fora desse escopo exige uma flag explícita e uma segunda confirmação, exatamente para que a ferramenta não vire, por descuido, algo que ela não deveria ser.

## Funcionalidades

| Módulo | Descrição |
|---|---|
| **Descoberta de hosts** | Expande um IP único, hostname ou bloco CIDR (`/24`, `/29`, etc.) na lista de endereços a varrer. |
| **Varredura de portas** | Testa, em paralelo (multithread), um conjunto de portas tipicamente associadas a dispositivos IoT — administração web, Telnet, RTSP, FTP, protocolos proprietários de DVR. |
| **Fingerprinting de dispositivo** | Faz *banner grabbing* nas portas abertas e cruza o conteúdo da resposta com assinaturas conhecidas (Dahua, Hikvision, servidores embarcados GoAhead/Boa, BusyBox) para estimar o tipo de dispositivo. |
| **Checagem de credenciais padrão** *(opcional)* | Testa, contra Telnet, HTTP Basic Auth, FTP e RTSP, uma lista curta de combinações usuário/senha de fábrica já públicas e documentadas — interrompendo o teste assim que encontra uma válida. |
| **Descoberta UPnP/SSDP** *(opcional)* | Envia uma consulta `M-SEARCH` multicast para detectar dispositivos que respondem via UPnP, sinal frequente de redirecionamento de porta feito automaticamente pelo roteador. |
| **Geração de relatório** | Consolida os achados em um relatório Markdown (pronto para anexar a um laudo) ou JSON (para consumo por outra ferramenta ou pipeline). |
| **Barreira de autorização** | Exige confirmação explícita antes de iniciar qualquer varredura e bloqueia, por padrão, qualquer alvo fora de faixas de IP privadas. |

## Como funciona

O fluxo de execução segue sempre a mesma sequência, independentemente do alvo informado:

```mermaid
flowchart LR
    A[Alvo informado] --> B[Confirmação de autorização]
    B --> C[Expansão de hosts]
    C --> D[Varredura de portas]
    D --> E[Fingerprinting por banner]
    E --> F{--check-credentials?}
    F -- sim --> G[Teste de credenciais padrão]
    F -- não --> H[Classificação de riscos]
    G --> H
    H --> I{--check-upnp?}
    I -- sim --> J[Descoberta SSDP/UPnP]
    I -- não --> K[Geração do relatório]
    J --> K
```

Cada porta aberta é classificada contra uma tabela de risco interna (protocolo em texto puro, painel sem criptografia, serviço de streaming sem autenticação etc.) e vira uma linha de recomendação no relatório final. Nenhuma etapa tenta explorar uma falha — o objetivo é constatar a exposição, não utilizá-la.

## Instalação

Requisitos: Python 3.8 ou superior.

```bash
git clone https://github.com/Kalyel473/LogAuditor.git
cd LogAuditor
pip install -r requirements.txt
```

O único pacote externo é o `requests`, usado para os testes de autenticação HTTP.

## Uso

Ao ser executada, a ferramenta exibe um aviso de uso responsável e exige que o operador digite `autorizo` antes de iniciar qualquer varredura. Esse passo não pode ser pulado silenciosamente — só é ignorado com a flag `-y`, pensada para uso em automações sobre um alvo já previamente autorizado.

```bash
python3 iot_auditor.py 192.168.0.0/24
```

### Exemplos

Varredura completa de uma rede doméstica ou comercial, com relatório em Markdown:

```bash
python3 iot_auditor.py 192.168.1.0/24 --output relatorio.md
```

Incluindo checagem de credenciais padrão e descoberta de dispositivos UPnP:

```bash
python3 iot_auditor.py 192.168.1.0/24 --check-credentials --check-upnp
```

Host único, lista de portas customizada, saída em JSON (para integrar com outro sistema):

```bash
python3 iot_auditor.py 192.168.1.50 --ports 23,80,554,8080 --format json --output relatorio.json
```

Execução não interativa, para rodar em um cron job ou pipeline sobre um alvo já autorizado previamente:

```bash
python3 iot_auditor.py 192.168.1.0/24 -y --check-credentials --output /var/log/auditoria_iot.md
```

## Referência de parâmetros

| Parâmetro | Tipo | Padrão | Descrição |
|---|---|---|---|
| `target` | posicional | — | IP único, hostname ou bloco CIDR (ex.: `192.168.0.0/24`). |
| `--ports` | lista | portas IoT comuns | Portas a testar, separadas por vírgula. |
| `--timeout` | float | `2.0` | Timeout de conexão, em segundos, por porta testada. |
| `--threads` | int | `50` | Número de threads simultâneas por host durante a varredura de portas. |
| `--check-credentials` | flag | desativado | Ativa o teste de credenciais padrão nos serviços encontrados. |
| `--check-upnp` | flag | desativado | Ativa a descoberta de dispositivos UPnP/SSDP na rede local. |
| `--allow-public` | flag | desativado | Permite varrer IPs fora de faixas privadas (RFC 1918). Usar apenas com autorização formal para o IP em questão. |
| `--output` | caminho | `iot_audit_report.md` | Arquivo onde o relatório será salvo. |
| `--format` | `md` \| `json` | `md` | Formato do relatório gerado. |
| `-y`, `--yes` | flag | desativado | Pula a confirmação interativa de autorização. |

## Portas e serviços monitorados

| Porta | Serviço | Por que importa |
|---|---|---|
| 21 | FTP | Transferência de arquivos frequentemente sem criptografia. |
| 22 | SSH | Acesso remoto seguro — ainda assim vulnerável a credenciais fracas. |
| 23 | Telnet | Protocolo em texto puro; alvo histórico de botnets IoT como o Mirai. |
| 80 / 81 / 88 | HTTP | Interfaces web de administração, muitas vezes sem TLS. |
| 443 / 8443 | HTTPS | Interfaces administrativas criptografadas. |
| 554 | RTSP | Protocolo de streaming de vídeo — pode expor o feed da câmera sem autenticação. |
| 1900 | SSDP/UPnP | Descoberta automática de dispositivos; indício de redirecionamento de porta não intencional. |
| 2000 / 5000 / 7001 / 8000 / 8080 / 8081 / 9000 | HTTP alternativo | Painéis administrativos em portas não padrão, comuns em DVRs e NVRs. |
| 7547 | TR-069/CWMP | Protocolo de gerência remota usado por operadoras — vetor clássico de exploração em massa. |
| 34567 / 37777 | Protocolo proprietário Dahua | Usado por DVRs Dahua e por clones OEM da mesma plataforma. |

A lista completa, com a descrição de risco de cada porta, está em `PORT_INFO` no código-fonte e pode ser estendida conforme a necessidade do ambiente auditado.

## Detecção de credenciais padrão

Quando executada com `--check-credentials`, a ferramenta testa uma lista curta de combinações usuário/senha de fábrica contra os serviços Telnet, HTTP (Basic Auth), FTP e RTSP encontrados. Essas combinações não são segredo: são as mesmas já documentadas publicamente em manuais de fabricante, guias de *hardening* e relatórios de segurança — incluindo a lista que ficou pública após a análise do código-fonte do botnet Mirai em 2016.

O teste é propositalmente limitado: para cada serviço, a varredura para assim que encontra uma credencial válida, sem tentar combinações adicionais. Não há *brute force* de dicionário nem tentativa de explorar o acesso obtido além de constatar que ele existe. A lista completa está na constante `DEFAULT_CREDENTIALS`, no código-fonte.

## Formato do relatório

### Markdown (padrão)

```markdown
## Host: 192.168.1.64
- **Dispositivo identificado:** DVR/Câmera Dahua (ou clone OEM)
- **Classificação do IP:** Privado
- **Portas abertas:**
  - `23/tcp` — Telnet: Protocolo sem criptografia, alvo clássico de botnets IoT (ex: Mirai).
  - `80/tcp` — HTTP: Interface web de administração.
- **Credenciais padrão funcionais encontradas:**
  - TELNET: `root` / `vizxv` (Genérico/Dahua — lista pública Mirai)
- **Recomendações:**
  - Desative o Telnet no dispositivo ou bloqueie a porta 23 no firewall. Prefira SSH com autenticação por chave.
  - Troque imediatamente a senha padrão por uma senha forte e exclusiva para este dispositivo.
```

### JSON

```json
{
  "gerado_em": "08/12/2026 15:03:12",
  "resultados": {
    "192.168.1.64": {
      "open_ports": { "23": "...", "80": "..." },
      "device_guess": ["DVR/Câmera Dahua (ou clone OEM)"],
      "issues": ["telnet_open", "default_credentials"],
      "credentials_found": [["telnet", "root", "vizxv", "Genérico/Dahua — lista pública Mirai"]],
      "is_private": true
    }
  },
  "upnp_detectado": ["192.168.1.1"]
}
```

O JSON é útil para alimentar um dashboard interno, um pipeline de CI que valida a postura de segurança de um laboratório, ou qualquer outro sistema que precise consumir os achados programaticamente.

## Glossário técnico

| Termo | Definição |
|---|---|
| **Banner grabbing** | Técnica de identificar um serviço de rede a partir do texto que ele devolve ao ser contatado (ex.: cabeçalho HTTP, mensagem de boas-vindas de um servidor FTP). |
| **CIDR** | *Classless Inter-Domain Routing* — notação (`192.168.0.0/24`) usada para representar um bloco de endereços IP. |
| **CVE** | *Common Vulnerabilities and Exposures* — identificador público padronizado de uma vulnerabilidade conhecida. |
| **Fingerprinting** | Processo de inferir o modelo, fabricante ou sistema de um dispositivo a partir de características observáveis na rede. |
| **Mirai** | Botnet que, em 2016, comprometeu centenas de milhares de dispositivos IoT (majoritariamente câmeras e roteadores) explorando credenciais padrão via Telnet. Seu código-fonte, incluindo a lista de credenciais usada, tornou-se público após o ataque. |
| **RFC 1918** | Norma que define as faixas de endereço IP reservadas para redes privadas (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`). |
| **RTSP** | *Real Time Streaming Protocol* — protocolo usado por câmeras IP para transmitir vídeo; quando mal configurado, pode dispensar autenticação. |
| **SSDP** | *Simple Service Discovery Protocol* — protocolo usado pelo UPnP para anunciar e descobrir dispositivos em uma rede local. |
| **TR-069/CWMP** | Protocolo de gerência remota usado por operadoras de telecomunicações para configurar modems e roteadores; alvo recorrente de campanhas de exploração em massa. |
| **UPnP** | *Universal Plug and Play* — conjunto de protocolos que permite que dispositivos configurem automaticamente regras de rede, incluindo redirecionamento de porta no roteador, sem intervenção manual. |

## Uso responsável e aspectos legais

Esta ferramenta foi desenhada para auditoria **em dispositivos e redes que o operador possui ou está formalmente autorizado a testar**. Isso não é uma recomendação — é a premissa sobre a qual o próprio funcionamento da ferramenta foi construído:

- A execução exige confirmação explícita antes de qualquer varredura.
- Por padrão, somente faixas de IP privadas (RFC 1918) podem ser auditadas; qualquer IP fora desse escopo exige a flag `--allow-public` e uma segunda confirmação.
- Nenhuma rotina tenta explorar uma falha além de constatá-la — não há execução remota de código, não há acesso ao stream de vídeo de nenhuma câmera, não há persistência no dispositivo auditado.

No Brasil, acessar dispositivo de terceiros sem autorização pode configurar crime previsto na **Lei 12.737/2012** (Lei Carolina Dieckmann), além de implicações no âmbito do **Marco Civil da Internet (Lei 12.965/2014)**. Ao adaptar este código para outros contextos, mantenha a barreira de autorização e o bloqueio padrão de IPs públicos — eles existem por um motivo.

## Limitações conhecidas

- A identificação de dispositivo é heurística, baseada em assinaturas de banner, e pode errar em firmwares customizados ou pouco documentados.
- O cliente Telnet implementado é simplificado: não negocia as opções de protocolo via IAC, o que funciona bem contra a maioria dos sistemas embarcados baseados em BusyBox, mas pode falhar em implementações atípicas.
- A ferramenta não faz checagem de versão de firmware contra uma base de CVEs — a classificação de risco hoje é baseada em porta e protocolo, não em versão exata de software.
- A varredura por IP não substitui uma varredura por ARP em redes onde múltiplos dispositivos compartilham o mesmo IP ao longo do tempo (DHCP de lease curto).

## Roadmap

- [ ] Exportação de relatório também em HTML e PDF, para anexar diretamente a laudos de auditoria.
- [ ] Base de CVEs conhecidos por fabricante/modelo, cruzada com a versão de firmware identificada.
- [ ] Descoberta via ARP (usando `scapy`) como alternativa à varredura por IP em redes com DHCP de lease curto.
- [ ] Modo de varredura agendada com histórico comparativo entre execuções.

## Perguntas frequentes

**A ferramenta funciona sem a flag `--check-credentials`?**
Sim. Sem essa flag, ela apenas identifica portas abertas, tenta reconhecer o dispositivo e aponta riscos estruturais (protocolo sem criptografia, painel exposto) — nenhuma credencial é testada.

**Por que ela bloqueia IPs públicos por padrão?**
Porque o caso de uso pretendido é auditoria da própria infraestrutura ou de um ambiente com autorização formal, não reconhecimento de alvos na internet. O bloqueio existe para que isso não aconteça por engano.

**Posso rodar contra um único dispositivo, sem informar uma rede inteira?**
Sim — basta informar o IP ou hostname único no lugar do bloco CIDR.

**O relatório identifica o modelo exato da câmera?**
Na maioria das vezes, apenas o fabricante ou a plataforma embarcada (por exemplo, "DVR/Câmera Dahua"), não o modelo específico. A identificação por modelo exigiria uma base de assinaturas mais extensa, prevista no roadmap.

## Contribuindo

Pull requests são bem-vindos, principalmente para ampliar a base de assinaturas de dispositivo, adicionar novos protocolos de checagem ou implementar os itens do roadmap. Ao contribuir, mantenha a barreira de autorização e o escopo padrão restrito a redes privadas — qualquer mudança que remova essas proteções será rejeitada.

## Licença

Distribuído sob a licença MIT. Use, adapte e redistribua livremente, mantendo os avisos de autorização e uso responsável descritos acima.

---

Desenvolvido para o canal **Cybersegurança na Prática** (CyberGuard Academy).