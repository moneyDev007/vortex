/* olho.c - olho ASCII roxo animado, C puro, cor 24-bit (truecolor) ANSI.
 *
 * Compilar: cc -O2 -o olho olho.c -lm      (Termux: pkg install clang)
 * Rodar:    ./olho                         (Ctrl+C sai)
 *
 * O olho pisca, olha pra todos os lados e a pupila dilata e contrai.
 */
#define _GNU_SOURCE
#include <ctype.h>
#include <math.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/select.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#define PI 3.14159265f

typedef struct { float r, g, b; } Rgb;

static const Rgb BRANCO  = {242, 234, 255};
static const Rgb IRIS_IN = {240, 232, 255};
static const Rgb IRIS_EX = {205, 185, 255};
static const Rgb ROXO    = {150,  25, 235};
static const Rgb ARO     = {140,  60, 230};

static volatile sig_atomic_t running = 1;
static void on_sig(int s) { (void)s; running = 0; }

static float clampf(float x, float a, float b) { return x < a ? a : (x > b ? b : x); }

static float smooth(float a, float b, float x) {
    float t = clampf((x - a) / (b - a), 0.f, 1.f);
    return t * t * (3.f - 2.f * t);
}

static Rgb mix(Rgb a, Rgb b, float t) {
    return (Rgb){a.r + (b.r - a.r) * t, a.g + (b.g - a.g) * t, a.b + (b.b - a.b) * t};
}

static Rgb scale(Rgb a, float k) { return (Rgb){a.r * k, a.g * k, a.b * k}; }

static uint32_t hash3(int x, int y, int z) {
    uint32_t h = (uint32_t)x * 374761393u + (uint32_t)y * 668265263u + (uint32_t)z * 2246822519u;
    h = (h ^ (h >> 13)) * 1274126177u;
    return h ^ (h >> 16);
}

static float rnd(int x, int y, int z) { return (hash3(x, y, z) >> 8) / 16777216.f; }
static float frand(void) { return rand() / (float)RAND_MAX; }

/* estado animado: posicao da iris, abertura da palpebra, tamanho da pupila */
static float g_ix, g_iy, g_open = 1.f, g_pupil = .4f;
static float g_mx = 0.f, g_my = 0.f, g_mtime = -100.f;

static void update(float t) {
    static float fx, fy, tx, ty, ts = -100.f, mov = .16f, hold = 1.f;
    static float next_blink = 2.f, bstart = -1.f;

    if (t - g_mtime < 2.5f) { /* segue o mouse: interpola ate a posicao atual, sem travar */
        float mx = clampf(g_mx, -.5f, .5f);
        float my = -clampf(g_my, -.45f, .45f);
        g_ix += (mx - g_ix) * .45f + .006f * sinf(t * 17.f);
        g_iy += (my - g_iy) * .45f + .006f * sinf(t * 13.f + 1.f);
    } else {
        if (t > ts + mov + hold) {
            fx = g_ix; fy = g_iy; ts = t;
            if (frand() < .25f) { tx = 0.f; ty = 0.f; }
            else { tx = (frand() - .5f) * 1.0f; ty = (frand() - .45f) * .55f; }
            mov  = .14f + frand() * .10f;
            hold = .6f + frand() * 1.8f;
        }
        float k = smooth(0.f, 1.f, (t - ts) / mov);
        g_ix = fx + (tx - fx) * k + .006f * sinf(t * 17.f);
        g_iy = fy + (ty - fy) * k + .006f * sinf(t * 13.f + 1.f);
    }

    if (bstart < 0.f && t >= next_blink) bstart = t;
    g_open = 1.f;
    if (bstart >= 0.f) {
        float p = (t - bstart) / .26f;
        if (p >= 1.f) {
            bstart = -1.f;
            next_blink = t + (frand() < .2f ? .25f : 2.f + frand() * 4.f);
        } else {
            g_open = 1.f - .96f * sinf(PI * p);
        }
    }
    g_pupil = .55f + .18f * sinf(t * .8f) + .04f * sinf(t * 2.3f);
}

static size_t render(char *out, int W, int H, int fr) {
    const float RI = .50f;               /* raio da iris */
    const float HT = .60f, HB = .40f;    /* altura da palpebra de cima / de baixo */
    float ew = fminf(W * .40f, H * 1.15f); /* meia largura do olho, em celulas */
    float rp = RI * g_pupil;
    size_t n = 0;
    int lr = -1, lg = -1, lb = -1;

    for (int row = 0; row < H; row++) {
        n += sprintf(out + n, "\x1b[%d;1H", row + 1);
        for (int col = 0; col < W; col++) {
            float u  = (col + .5f - W * .5f) / ew;
            float v  = -((row + .5f - H * .5f) * 2.f) / ew; /* celula tem 2x de altura */
            float vv = v + .10f * u;                          /* inclinacao do olho */
            float au = fabsf(u);
            float t1 = au < 1.f ? 1.f - u * u : 0.f;
            float top = HT * g_open * powf(t1, .75f);
            float bot = HB * g_open * powf(t1, .85f);
            Rgb c = {0, 0, 0};
            int draw = 0;
            int strong = 0;

            if (au < 1.f && vv < top && vv > -bot) {
                float m = fminf(top - vv, vv + bot) / (top + bot + 1e-4f);
                float shade = (.55f + .45f * smooth(0.f, .25f, m)) * (1.f - .30f * smooth(.6f, 1.f, au));
                float dx = (u - g_ix) / (1.f - .55f * fabsf(g_ix)); /* iris achata nas bordas */
                float dy = (vv - g_iy) / (1.f - .30f * fabsf(g_iy));
                float d  = sqrtf(dx * dx + dy * dy);

                if (d < rp) {
                    /* pupila + reflexos */
                    float hx = dx + .38f * rp, hy = dy - .38f * rp;
                    float jx = dx - .50f * rp, jy = dy + .55f * rp;
                    c = (Rgb){10, 0, 18};
                    if (hx * hx + hy * hy < (.22f * rp) * (.22f * rp)) { c = (Rgb){255, 246, 255}; strong = 1; }
                    else if (jx * jx + jy * jy < (.11f * rp) * (.11f * rp)) { c = (Rgb){232, 218, 255}; strong = 1; }
                    draw = 1;
                } else if (d < RI) {
                    /* iris branca com raios roxos */
                    float rr = (d - rp) / (RI - rp);
                    float a  = atan2f(dy, dx);
                    float s  = powf(.5f + .5f * cosf(14.f * a), .7f + 2.6f * rr) * (1.f - .15f * rr);
                    Rgb base = mix(IRIS_IN, IRIS_EX, rr);
                    c = mix(base, ROXO, clampf(s * 1.6f, 0.f, 1.f));
                    c = scale(c, (.5f + .5f * smooth(0.f, .12f, rr)) * (.45f + .55f * shade));
                    strong = s > .35f;
                    draw = 1;
                } else if (d < RI + .055f) {
                    c = (Rgb){12, 0, 22}; /* anel escuro em volta da iris */
                    draw = 1;
                } else {
                    /* esclera: fica esparsa perto dos cantos */
                    float p = 1.f - .85f * smooth(.70f, 1.05f, u) - .5f * smooth(.85f, 1.05f, -u);
                    if (rnd(col, row, fr) <= p) {
                        c = mix(scale(BRANCO, shade), (Rgb){170, 120, 255}, .35f * smooth(.6f, 1.f, au));
                        draw = 1;
                    }
                }
            } else {
                /* borda das palpebras */
                if (au < 1.02f && ((vv >= top && vv < top + .06f) || (vv <= -bot && vv > -bot - .035f))) {
                    c = ARO; strong = 1; draw = 1;
                } else {
                    /* respingos de pele/cilios nos cantos */
                    float p = 0.f;
                    if (vv < 0.f) p = fmaxf(p, .70f * clampf(1.f - hypotf((u + .70f) * 1.3f, (vv + .42f) * 1.8f), 0.f, 1.f));
                    if (vv > 0.f) p = fmaxf(p, .45f * clampf(1.f - hypotf((u - .85f) * 1.8f, (vv - .45f) * 2.2f), 0.f, 1.f));
                    if (vv < 0.f) p = fmaxf(p, .40f * clampf(1.f - hypotf((u - .95f) * 1.6f, (vv + .22f) * 2.f), 0.f, 1.f));
                    if (p > 0.f && rnd(col, row, fr) < p) {
                        c = scale(mix(BRANCO, ROXO, .25f), .45f + .55f * rnd(row, col, 5));
                        draw = 1;
                    }
                }
            }

            float lum = fmaxf(c.r, fmaxf(c.g, c.b)) / 255.f;
            if (!draw || lum < .08f) { out[n++] = ' '; continue; }

            static const char ramp[] = " .:-=+*#%@";
            int idx = (int)(lum * 9.f + rnd(col, row, 9) * 1.4f - .2f);
            if (strong && idx < 8) idx = 8 + (int)(rnd(col, row, 3) * 2.f);
            idx = idx < 1 ? 1 : (idx > 9 ? 9 : idx);

            int r = ((int)clampf(c.r, 0.f, 255.f) & 0xF8) | 4;
            int g = ((int)clampf(c.g, 0.f, 255.f) & 0xF8) | 4;
            int b = ((int)clampf(c.b, 0.f, 255.f) & 0xF8) | 4;
            if (r != lr || g != lg || b != lb) {
                n += sprintf(out + n, "\x1b[38;2;%d;%d;%dm", r, g, b);
                lr = r; lg = g; lb = b;
            }
            out[n++] = ramp[idx];
        }
    }
    n += sprintf(out + n, "\x1b[0m");
    return n;
}

/* parse de um relato de mouse SGR (\x1b[<b;x;y M/m): atualiza g_mx/g_my.
 * Retorna 1 se houve clique (press/release) ou tecla — movimento solto nao abre a senha. */
static int parse_mouse(const char *buf, int n, int W, int H, float t) {
    int trig = 0;
    for (int i = 0; i < n; i++) {
        if ((unsigned char)buf[i] == 27 && i + 2 < n && buf[i + 1] == '[' && buf[i + 2] == '<') {
            int b, x, y; char fin;
            if (sscanf(buf + i + 3, "%d;%d;%d%c", &b, &x, &y, &fin) == 4 && (fin == 'M' || fin == 'm')) {
                if (W > 2 && H > 2) {
                    g_mx = (float)(2 * x - W) / (float)W;
                    g_my = (float)(2 * y - H) / (float)H;
                    g_mtime = t;
                }
                if (fin == 'm' || (fin == 'M' && (b & 3) != 0)) trig = 1; /* clique */
                i += 8; /* pula o relato pra nao recontar os digitos */
            }
        } else if ((unsigned char)buf[i] != 27 && (unsigned char)buf[i] != '\n' && (unsigned char)buf[i] != '\r') {
            trig = 1; /* tecla */
        }
    }
    return trig;
}

/* senha no meio da tela: mesma do vortex (hex de senha XOR 0x3C) */
static int ask_centered(void) {
    static const char *hex = "545d4e5859525958";
    char want[16] = {0};
    for (size_t i = 0; hex[2 * i] && i < sizeof(want) - 1; i++) {
        unsigned v; sscanf(hex + 2 * i, "%2x", &v);
        want[i] = (char)(v ^ 0x3C);
    }
    struct winsize ws; int W = 80, H = 24;
    if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_col > 0 && ws.ws_row > 0) {
        W = ws.ws_col; H = ws.ws_row;
    }
    const char *prompt = "[Senha]: ";
    int row = H / 2, col = (W - (int)strlen(prompt)) / 2 + 1;
    if (col < 1) col = 1;
    /* descarta o \n pendurado da tecla/clique que disparou o prompt */
    {
        fd_set rf; FD_ZERO(&rf); FD_SET(STDIN_FILENO, &rf);
        struct timeval tv = {0, 100000};
        if (select(STDIN_FILENO + 1, &rf, NULL, NULL, &tv) > 0) {
            char junk[64]; read(STDIN_FILENO, junk, sizeof(junk));
        }
    }
    struct termios o2, r2;
    int tty2 = tcgetattr(STDIN_FILENO, &o2) == 0;
    if (tty2) { r2 = o2; r2.c_lflag &= ~(ICANON | ECHO); r2.c_cc[VMIN] = 1; r2.c_cc[VTIME] = 0; tcsetattr(STDIN_FILENO, TCSANOW, &r2); }
    for (int t = 0; t < 3; ) {
        printf("\x1b[%d;%dH%s", row, col, prompt);
        fflush(stdout);
        char got[64] = {0}; int n = 0;
        for (;;) {
            char c; ssize_t r = read(STDIN_FILENO, &c, 1);
            if (r <= 0) break;
            if (c == 27) { /* descarta sequencia CSI (fragmento de mouse): ESC [ params final */
                char d;
                if (read(STDIN_FILENO, &d, 1) > 0 && d == '[')
                    while (read(STDIN_FILENO, &d, 1) > 0 && (unsigned char)d < 0x40) {}
                continue;
            }
            if (c == '\n' || c == '\r') break;
            if ((c == 127 || c == 8) && n > 0) { n--; printf("\b \b"); fflush(stdout); continue; }
            if (c >= ' ' && n < (int)sizeof(got) - 1) { got[n++] = c; printf("*"); fflush(stdout); }
        }
        got[n] = 0;
        /* linha com fragmento de relato de mouse: extrai a corrida de letras
           (senha e so letras; relatos tem digitos, < e ;) e ignora o resto */
        {
            int best = 0, blen = 0, cur = 0, cs = 0;
            for (int i = 0; i < n; i++) {
                if (isalpha((unsigned char)got[i])) { if (!cur) cs = i; cur++; }
                else { if (cur > blen) { best = cs; blen = cur; } cur = 0; }
            }
            if (cur > blen) { best = cs; blen = cur; }
            if (blen >= 4) {
                memmove(got, got + best, blen); got[blen] = 0; n = blen;
            } else if (t < 3) { memset(got, 0, sizeof(got)); printf("\x1b[%d;%dH", row, col); continue; }
        }
        t++;
        int ok = got[0] && !strcmp(got, want);
        memset(got, 0, sizeof(got));
        if (ok) { memset(want, 0, sizeof(want)); if (tty2) tcsetattr(STDIN_FILENO, TCSANOW, &o2); return 1; }
        printf("\x1b[%d;%dH%s%s [!] senha errada%s\x1b[%d;%dH", row + 1, (W - 18) / 2 + 1,
               "\x1b[38;2;177;58;255m", "\x1b[31m", "\x1b[0m", row, col);
    }
    memset(want, 0, sizeof(want));
    if (tty2) tcsetattr(STDIN_FILENO, TCSANOW, &o2);
    return 0;
}

int main(int argc, char **argv) {
    /* modo de teste: ./olho --still SEGUNDOS COLUNAS LINHAS  (imprime 1 quadro e sai) */
    if (argc >= 5 && !strcmp(argv[1], "--still")) {
        float T = (float)atof(argv[2]);
        int W = atoi(argv[3]), H = atoi(argv[4]);
        srand(7);
        for (float s = 0.f; s < T; s += 1.f / 30.f) update(s);
        update(T);
        char *buf = malloc((size_t)W * H * 24 + H * 16 + 64);
        if (!buf) return 1;
        size_t n = render(buf, W, H, (int)(T * 8.f));
        fwrite(buf, 1, n, stdout);
        free(buf);
        return 0;
    }

    srand((unsigned)time(NULL));
    signal(SIGINT, on_sig);
    signal(SIGTERM, on_sig);

    struct termios oldt, raw;
    int tty_ok = tcgetattr(STDIN_FILENO, &oldt) == 0;
    if (tty_ok) {
        raw = oldt;
        raw.c_lflag &= ~(ICANON | ECHO);
        raw.c_cc[VMIN] = 0; raw.c_cc[VTIME] = 0;
        tcsetattr(STDIN_FILENO, TCSANOW, &raw);
    }
    fputs("\x1b[?1049h\x1b[?25l\x1b[?1000h\x1b[?1006h\x1b[2J", stdout);

    struct timespec t0, now, nap = {0, 16000000L}; /* ~60fps: olho acompanha o mouse sem atraso */
    clock_gettime(CLOCK_MONOTONIC, &t0);
    char *buf = NULL;
    size_t cap = 0;
    int lastW = 0, lastH = 0;

    while (running) {
        clock_gettime(CLOCK_MONOTONIC, &now);
        float t = (now.tv_sec - t0.tv_sec) + (now.tv_nsec - t0.tv_nsec) / 1e9f;

        struct winsize ws;
        int W = 80, H = 24;
        if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_col > 0 && ws.ws_row > 0) {
            W = ws.ws_col; H = ws.ws_row;
        }
        if (W != lastW || H != lastH) { fputs("\x1b[2J", stdout); lastW = W; lastH = H; }

        size_t need = (size_t)W * H * 24 + (size_t)H * 16 + 64;
        if (need > cap) {
            char *nb = realloc(buf, need);
            if (!nb) break;
            buf = nb; cap = need;
        }
        /* entrada? drena tudo o que chegou: movimento atualiza o olho, clique/tecla abre a senha */
        if (tty_ok) {
            int trig = 0;
            while (1) {
                fd_set rfds; FD_ZERO(&rfds); FD_SET(STDIN_FILENO, &rfds);
                struct timeval tv = {0, 0};
                if (select(STDIN_FILENO + 1, &rfds, NULL, NULL, &tv) <= 0) break;
                char in[256]; ssize_t r = read(STDIN_FILENO, in, sizeof(in));
                if (r <= 0) break;
                if (parse_mouse(in, (int)r, W, H, t)) trig = 1;
            }
            if (trig) break;
        }
        update(t);
        size_t n = render(buf, W, H, (int)(t * 8.f));
        fwrite(buf, 1, n, stdout);
        fflush(stdout);
        nanosleep(&nap, NULL);
    }

    fputs("\x1b[0m\x1b[?25h\x1b[?1000l\x1b[?1006l\x1b[?1049l", stdout);
    if (tty_ok) tcsetattr(STDIN_FILENO, TCSANOW, &oldt);
    free(buf);

    /* senha no meio; certo libera o painel (exit 0), errado sai com 1 */
    if (ask_centered()) {
        printf("\x1b[38;2;177;58;255m\x1b[2K\r[+] acesso liberado\x1b[0m\n");
        fflush(stdout); sleep(1);
        return 0;
    }
    printf("\x1b[31m\x1b[2K\r[!] acesso negado\x1b[0m\n");
    fflush(stdout); sleep(1);
    return 1;
}
