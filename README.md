# VORTEX

Painel no estilo do [KARMA-DDoS](https://github.com/HyukIsBack/KARMA-DDoS), reescrito
e expandido — mesmos comandos de interface, métodos corrigidos e mais opções.

## Aviso legal

A VORTEX foi criada para **fins educacionais**. Testar um sistema sem permissão é crime: utilize a ferramenta somente em sistemas de sua propriedade ou com autorização expressa do responsável.

O autor não se responsabiliza por danos, perdas ou problemas causados pelo uso da ferramenta.

## Licença

Esta ferramenta é distribuída sob a licença **GPL (GNU General Public License)**.

## Senha de acesso

A senha é `hardened`.

```bash
pip3 install -r requirements.txt
python3 main.py
```

Versão C (principal): precisa de `gcc` + `libssl-dev` (OpenSSL p/ `https://`):

```bash
sh build.sh          # gera vortex (80K) e olho (24K), já stripados
./vortex             # menu, senha hardened
printf 'hardened\n' | ./vortex get https://exemplo.com 50 30 --nolog
```

`https://` faz handshake TLS de verdade (OpenSSL, `SSL_VERIFY_NONE`);
`slowloris` fica em HTTP puro por abrir várias fds por thread.

## Interface
`help` · `layer7` · `layer4` · `tools` · `credit` · `exit`

## L7
| `auto` | **Novo** — faz recon (stack/WP/CF/cache/TTFB) e divide as threads: CF → `pxcfb`+`pxsoc`, WordPress/PHP sem CDN → `soc` (paths WP) + `slowloris` + `mix`, genérico → `soc` + `slowloris` |
| Método | Descrição |
|---|---|
| `cfb` / `pxcfb` | Cloudflare via cloudscraper (+proxy) |
| `cfreq` / `cfsoc` | CF UAM/CAPTCHA/BFM + `cf_clearance` via Chrome headless |
| `sky` / `pxsky` | Google Shield / DDoS Guard / NoSec |
| `http2` / `pxhttp2` | HTTP/2 (httpx) |
| `get` `post` `head` | + versões `px*` com proxy |
| `soc` `pxsoc` `pxraw` | Socket keep-alive |
| `spoof` `pxspoof` | Headers X-Forwarded-For / Real-IP rotativos |
| `pps` | GET / puro, alta PPS |
| `slowloris` | Conexões parciais longas |
| `flood` `pxflood` | Async (aiohttp) |
| `tor` | Flood via rede Tor (SOCKS5 9050, sessão nova por request + NEWNYM) |
| `p2p` | Swarm/P2P: peers rotativos, paths de announce/peer/dht |
| `mix` | Combo GET/POST/HEAD + socket + HTTP/2 |

## L4
`udp` · `tcp` · `syn` `ack` `fin` `rst` (raw, precisa de sudo) · `amp` (DNS/53)

## Ferramentas
`recon` · `dns` · `geoip` · `subnet` · `fetchproxies` · `check` · `credit` · `wifideauth` (alias `deauth`/`wifi`) · `discorddos` (alias `discord`)

### `wifideauth` — derruba Wi-Fi pelo IP
Pede o IP (do cliente ou do roteador/gateway), resolve o MAC dele pelo ARP,
pega BSSID/canal do AP ao qual você está conectado, liga a interface em modo
monitor (`iw`/`airmon-ng`, precisa de `sudo`) e manda deauths em socket raw
`AF_PACKET` — sem scapy. Modo 2 = broadcast, derruba todos os clientes.
Só funciona na mesma rede Wi-Fi (IP sozinho não identifica o AP de longe);
BSSID/canal podem ser informados na mão se a detecção falhar.

### `discorddos` — ataque brutal na call
Pede só o que um usuário comum pega com o Modo de Desenvolvedor ligado
(Configurações > Avançado): botão direito > *Copiar ID* do servidor, do canal
de voz e (opcional) do usuário alvo, mais um token de bot (Developer Portal,
sem admin) ou o token do próprio usuário. Aí faz join/leave em loop,
toca o ring no alvo, tenta kická-lo (se tiver permissão de mover) e, se
der um canal de texto, spama mensagens — com threads e respeito ao `429`.
Valida o token e o tipo do canal antes de começar. Use em call sua / autorizada.

Interface colorida: L7 em verde, L4 em amarelo, tools em magenta; `px*` amarelo, `cf*` rosa, `syn/ack/fin/rst` vermelho, stats com ok em verde / erro em vermelho.

## CLI (sem menu)
```bash
python3 main.py get https://exemplo.com 50 30
python3 main.py cfb https://exemplo.com 50 30
sudo python3 main.py syn 127.0.0.1 20 10 80
python3 main.py udp 127.0.0.1 20 10 8080
```

Proxies: `proxy.txt` (um `ip:porta` por linha) — `fetchproxies` baixa uma lista.

Use só em servidor seu / com autorização. Sem garantia de "burlar" CF: CAPTCHA
forte (Turnstile/JS challenge) ainda pode exigir navegador real.
