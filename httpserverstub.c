#define _GNU_SOURCE
#define _FILE_OFFSET_BITS 64
#define _TIME_BITS 64

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <linux/audit.h>
#include <linux/capability.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/prctl.h>
#include <sys/random.h>
#include <sys/resource.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define CONFIG_FILE "server_http_config.888"
#define READ_FLAGS (O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY)

#define MAX_CLIENTS 256u
#define IP_SLOTS 4096u
#define MAX_PAGES 32u
#define HEADER_SIZE 8192u
#define MAX_CONFIG_SIZE 8192u
#define MAX_PAGE_SIZE 1048576u
#define MAX_HTML_TOTAL 4194304u
#define MAX_TARGET 2000u
#define MAX_BODY 4096u
#define DRAIN_TIMEOUT 1000u
#define ACCEPT_BATCH 64u
#define ACCEPT_PAUSE 100u
#define SEND_CHUNK 32768u
#define LOG_LIMIT 50u

enum {
    K_PORT,
    K_TIMEOUT,
    K_BIND,
    K_NAME,
    K_CLIENTS,
    K_PER_IP,
    K_RATE,
    K_LOG,
    K_HTML,
    K_DIR,
    K_FILES,
    K_COUNT
};

enum {
    ST_READ,
    ST_WRITE,
    ST_DRAIN
};

static char default_config[] =
    "[*Port:#8008#*\n"
    "*Client_timeout:#5000#*\n"
    "*Bind_ip:#127.0.0.1#*\n"
    "*Server_name:#httpserverstub#*\n"
    "*Max_clients:#256#*\n"
    "*Max_per_ip:#16#*\n"
    "*Rate_per_minute:#60#*\n"
    "*Terminal_logs:#1#*\n"
    "*Serve_html:#0#*\n"
    "*Html_dir:#www#*\n"
    "*Html_files:#index.html#*}\n";

static const char *const keys[K_COUNT] = {
    "Port",
    "Client_timeout",
    "Bind_ip",
    "Server_name",
    "Max_clients",
    "Max_per_ip",
    "Rate_per_minute",
    "Terminal_logs",
    "Serve_html",
    "Html_dir",
    "Html_files"
};

static char *values[K_COUNT];

typedef struct {
    unsigned port;
    unsigned timeout;
    unsigned clients;
    unsigned per_ip;
    unsigned rate;
    unsigned logs;
    unsigned html;
} Config;

typedef struct {
    char *data;
    size_t len;
} Blob;

typedef struct {
    char *name;
    Blob content;
} Page;

typedef struct {
    uint64_t key;
    uint64_t until;
    int family;
    unsigned active;
    unsigned pos;
    unsigned denied;
} Peer;

typedef struct {
    int fd;
    int state;
    Peer *peer;
    uint64_t deadline;
    uint64_t retry;
    size_t used;
    size_t sent;
    Blob body;
    char ip[INET6_ADDRSTRLEN];
    char buf[HEADER_SIZE];
} Client;

static Config cfg;
static Page pages[MAX_PAGES];
static size_t page_count;
static size_t html_bytes;

static Client pool[MAX_CLIENTS];
static Client *clients[MAX_CLIENTS];
static size_t client_count;

static Peer peers[IP_SLOTS];
static uint64_t *history;
static uint64_t hash_seed;
static uint64_t accept_resume;

static int tty_fd = -1;

static void message(const char *fmt, ...)
{
    if (tty_fd < 0)
        return;

    char buf[384];
    va_list ap;

    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);

    if (n > 0 && (size_t)n < sizeof buf) {
        ssize_t result = write(tty_fd, buf, (size_t)n);
        (void)result;
    }
}

static _Noreturn void fatal(const char *msg)
{
    message("ERROR: %s\n", msg);
    _exit(EXIT_FAILURE);
}

static void init_terminal(void)
{
    if (!isatty(STDERR_FILENO))
        return;

    tty_fd = open("/dev/tty",
                  O_WRONLY | O_NONBLOCK |
                  O_CLOEXEC | O_NOCTTY);

    if (tty_fd >= 0 && !isatty(tty_fd)) {
        close(tty_fd);
        tty_fd = -1;
    }
}

static uint64_t now_ms(void)
{
    struct timespec t;

    if (clock_gettime(CLOCK_MONOTONIC, &t) < 0)
        fatal("CLOCK_MONOTONIC failed");

    return (uint64_t)t.tv_sec * 1000u +
           (uint64_t)t.tv_nsec / 1000000u;
}

static void log_http(const Client *c,
                     const char *method,
                     int code,
                     uint64_t now)
{
    static uint64_t second;
    static unsigned lines;

    if (!cfg.logs || tty_fd < 0)
        return;

    uint64_t current = now / 1000u;

    if (second != current) {
        second = current;
        lines = 0;
    }

    if (lines >= LOG_LIMIT)
        return;

    lines++;

    message("%s %s -> %d\n",
            c->ip, method, code);
}

static Blob read_regular_file(int fd,
                              const char *name,
                              size_t limit)
{
    struct stat st;

    if (fd < 0 ||
        fstat(fd, &st) < 0 ||
        !S_ISREG(st.st_mode) ||
        st.st_nlink != 1 ||
        (st.st_mode & 0022) != 0 ||
        (st.st_uid != geteuid() && st.st_uid != 0) ||
        st.st_size < 0 ||
        (uintmax_t)st.st_size > limit) {

        message("Invalid or unreadable file: %s\n", name);
        _exit(EXIT_FAILURE);
    }

    size_t len = (size_t)st.st_size;
    char *data = malloc(len + 1u);

    if (!data)
        fatal("Memory allocation failed");

    size_t pos = 0;

    while (pos < len) {
        ssize_t n = read(fd, data + pos, len - pos);

        if (n > 0) {
            pos += (size_t)n;
            continue;
        }

        if (n < 0 && errno == EINTR)
            continue;

        fatal("File read failed");
    }

    ssize_t extra;

    do {
        extra = read(fd, data + len, 1);
    } while (extra < 0 && errno == EINTR);

    if (extra != 0)
        fatal("File changed during loading");

    if (close(fd) < 0)
        fatal("File close failed");

    data[len] = '\0';

    return (Blob) {
        .data = data,
        .len = len
    };
}

static Blob read_config_file(void)
{
    int fd = open(CONFIG_FILE, READ_FLAGS);

    if (fd < 0 && errno == ENOENT) {
        int out = open(CONFIG_FILE,
                       O_WRONLY | O_CREAT |
                       O_EXCL | O_CLOEXEC |
                       O_NOFOLLOW,
                       0600);

        if (out < 0 && errno != EEXIST)
            fatal("Cannot create configuration");

        if (out >= 0) {
            size_t len = sizeof default_config - 1u;
            size_t pos = 0;

            while (pos < len) {
                ssize_t n = write(out,
                                  default_config + pos,
                                  len - pos);

                if (n > 0) {
                    pos += (size_t)n;
                    continue;
                }

                if (n < 0 && errno == EINTR)
                    continue;

                fatal("Configuration write failed");
            }

            if (fsync(out) < 0)
                fatal("Configuration sync failed");

            if (close(out) < 0)
                fatal("Configuration close failed");

            message("Created %s\n", CONFIG_FILE);
        }

        fd = open(CONFIG_FILE, READ_FLAGS);
    }

    return read_regular_file(fd,
                             CONFIG_FILE,
                             MAX_CONFIG_SIZE);
}

static char *trim(char *s)
{
    s += strspn(s, " \t\r\n");

    size_t len = strlen(s);

    while (len > 0 &&
           strchr(" \t\r\n", s[len - 1u])) {
        s[--len] = '\0';
    }

    return s;
}

static void parse_config(char *text)
{
    unsigned seen[K_COUNT] = {0};
    unsigned fields = 0;

    text = trim(text);

    size_t len = strlen(text);

    if (len < 3u ||
        text[0] != '[' ||
        (text[len - 1u] != '}' &&
         text[len - 1u] != ']'))
        fatal("Invalid configuration boundaries");

    text[len - 1u] = '\0';
    text++;

    char *line;

    while ((line = strsep(&text, "\n")) != NULL) {
        line = trim(line);

        len = strlen(line);

        if (!len)
            continue;

        if (len < 7u ||
            line[0] != '*' ||
            strcmp(line + len - 2u, "#*") != 0)
            fatal("Invalid configuration syntax");

        line[len - 2u] = '\0';

        char *value = strstr(line + 1, ":#");

        if (!value)
            fatal("Invalid configuration separator");

        *value = '\0';
        value += 2;

        if (!value[0] ||
            strpbrk(value, "#*\r\n"))
            fatal("Invalid configuration value");

        size_t key = 0;

        while (key < K_COUNT &&
               strcmp(keys[key], line + 1) != 0)
            key++;

        if (key == K_COUNT)
            fatal("Unknown configuration key");

        if (seen[key])
            fatal("Duplicate configuration key");

        seen[key] = 1;
        values[key] = value;
        fields++;
    }

    if (!fields)
        fatal("Empty configuration");
}

static unsigned config_number(size_t key,
                              unsigned minimum,
                              unsigned maximum)
{
    const char *s = values[key];
    char *end = NULL;

    if (!s || !s[0])
        fatal("Missing configuration value");

    errno = 0;

    unsigned long n = strtoul(s, &end, 10);

    if (errno != 0 ||
        s[0] < '0' ||
        s[0] > '9' ||
        *end != '\0' ||
        n < minimum ||
        n > maximum) {

        message("Invalid %s: expected %u..%u\n",
                keys[key], minimum, maximum);

        _exit(EXIT_FAILURE);
    }

    return (unsigned)n;
}

static int safe_name(const char *s)
{
    static const char allowed[] =
        "abcdefghijklmnopqrstuvwxyz"
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        "0123456789_-.";

    size_t len = strlen(s);

    return len > 0u &&
           len <= 64u &&
           s[0] != '.' &&
           strspn(s, allowed) == len;
}

static void load_config(void)
{
    Blob file = read_config_file();

    if (memchr(file.data, '\0', file.len))
        fatal("Binary data in configuration");

    parse_config(default_config);
    parse_config(file.data);

    cfg.port = config_number(K_PORT, 1, 65535);
    cfg.timeout = config_number(K_TIMEOUT, 100, 60000);
    cfg.clients = config_number(K_CLIENTS, 1, MAX_CLIENTS);
    cfg.per_ip = config_number(K_PER_IP, 1, MAX_CLIENTS);
    cfg.rate = config_number(K_RATE, 1, 240);
    cfg.logs = config_number(K_LOG, 0, 1);
    cfg.html = config_number(K_HTML, 0, 1);

    if (!safe_name(values[K_NAME]))
        fatal("Invalid Server_name");

    if (!safe_name(values[K_DIR]))
        fatal("Invalid Html_dir");

    if (cfg.per_ip > cfg.clients)
        cfg.per_ip = cfg.clients;
}

static void load_pages(void)
{
    int dir = -1;

    if (cfg.html) {
        dir = open(values[K_DIR],
                   O_RDONLY | O_DIRECTORY |
                   O_CLOEXEC | O_NOFOLLOW);

        struct stat st;

        if (dir < 0 ||
            fstat(dir, &st) < 0 ||
            !S_ISDIR(st.st_mode) ||
            (st.st_mode & 0022) != 0 ||
            (st.st_uid != geteuid() &&
             st.st_uid != 0))
            fatal("Invalid HTML directory or permissions");
    }

    char *list = values[K_FILES];
    char *name;

    while ((name = strsep(&list, ",")) != NULL) {
        name = trim(name);

        size_t len = strlen(name);

        if (page_count >= MAX_PAGES)
            fatal("Too many HTML files");

        if (len < 6u ||
            !safe_name(name) ||
            strcmp(name + len - 5u, ".html") != 0)
            fatal("Invalid HTML filename");

        for (size_t i = 0; i < page_count; i++) {
            if (strcmp(pages[i].name, name) == 0)
                fatal("Duplicate HTML filename");
        }

        Page *page = &pages[page_count];

        page->name = name;

        if (cfg.html) {
            size_t remaining =
                MAX_HTML_TOTAL - html_bytes;

            size_t limit =
                remaining < MAX_PAGE_SIZE
                ? remaining
                : MAX_PAGE_SIZE;

            int fd = openat(dir, name, READ_FLAGS);

            page->content =
                read_regular_file(fd, name, limit);

            html_bytes += page->content.len;
        }

        page_count++;
    }

    if (dir >= 0)
        close(dir);

    if (!page_count)
        fatal("No HTML filenames specified");
}

static void init_memory(void)
{
    for (size_t i = 0; i < MAX_CLIENTS; i++)
        clients[i] = &pool[i];

    history = calloc((size_t)IP_SLOTS * cfg.rate,
                     sizeof *history);

    if (!history)
        fatal("Rate table allocation failed");

    ssize_t n;

    do {
        n = getrandom(&hash_seed,
                      sizeof hash_seed, 0);
    } while (n < 0 && errno == EINTR);

    if (n != (ssize_t)sizeof hash_seed)
        fatal("Random initialization failed");
}

static size_t hash_ip(uint64_t key, int family)
{
    uint64_t x = key ^ hash_seed ^
                 ((uint64_t)(unsigned)family << 56);

    x ^= x >> 30;
    x *= UINT64_C(0xbf58476d1ce4e5b9);
    x ^= x >> 27;
    x *= UINT64_C(0x94d049bb133111eb);
    x ^= x >> 31;

    return (size_t)(x & (IP_SLOTS - 1u));
}

static Peer *account_ip(const struct sockaddr_storage *ss,
                        Client *c,
                        uint64_t now)
{
    int family = ss->ss_family;
    const void *address;

    if (family == AF_INET) {
        const struct sockaddr_in *a =
            (const struct sockaddr_in *)ss;

        address = &a->sin_addr;

    } else if (family == AF_INET6) {
        const struct sockaddr_in6 *a =
            (const struct sockaddr_in6 *)ss;

        if (IN6_IS_ADDR_V4MAPPED(&a->sin6_addr)) {
            family = AF_INET;
            address = a->sin6_addr.s6_addr + 12;
        } else {
            address = &a->sin6_addr;
        }
    } else {
        return NULL;
    }

    if (!inet_ntop(family, address,
                   c->ip, sizeof c->ip))
        return NULL;

    uint64_t key = 0;

    memcpy(&key, address,
           family == AF_INET ? 4u : 8u);

    size_t pos = hash_ip(key, family);

    Peer *entry = NULL;
    Peer *available = NULL;

    for (size_t i = 0; i < 32u; i++) {
        Peer *p =
            &peers[(pos + i) & (IP_SLOTS - 1u)];

        if (p->family == family &&
            p->key == key) {
            entry = p;
            break;
        }

        if (!available &&
            !p->active &&
            p->until <= now)
            available = p;
    }

    if (!entry) {
        if (!available)
            return NULL;

        entry = available;

        *entry = (Peer) {
            .key = key,
            .family = family
        };

        size_t base =
            (size_t)(entry - peers) * cfg.rate;

        memset(history + base, 0,
               (size_t)cfg.rate * sizeof *history);
    }

    size_t base =
        (size_t)(entry - peers) * cfg.rate;

    uint64_t *slot =
        &history[base + entry->pos];

    unsigned limit = cfg.per_ip;

    c->retry = 0;

    if (*slot > now) {
        if (entry->denied >= cfg.rate)
            return NULL;

        entry->denied++;

        c->retry = *slot;

        if (limit > 4u)
            limit = 4u;
    } else {
        *slot = now + 60000u;
        entry->until = *slot;

        entry->pos =
            (entry->pos + 1u) % cfg.rate;

        entry->denied = 0;
    }

    if (entry->active >= limit)
        return NULL;

    entry->active++;

    return entry;
}

static int valid_token(const char *s)
{
    static const char chars[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        "abcdefghijklmnopqrstuvwxyz"
        "0123456789"
        "!#$%&'*+-.^_`|~";

    return s[0] &&
           strspn(s, chars) == strlen(s);
}

static int known_method(const char *method)
{
    static const char *const methods[] = {
        "POST",
        "PUT",
        "DELETE",
        "PATCH",
        "OPTIONS",
        "TRACE",
        "CONNECT",
        NULL
    };

    for (size_t i = 0; methods[i]; i++) {
        if (strcmp(method, methods[i]) == 0)
            return 1;
    }

    return 0;
}

static int parse_request(Client *c, char *end)
{
    if (!end) {
        if (memchr(c->buf, '\0', c->used))
            return 400;

        return memmem(c->buf, c->used,
                      "\r\n", 2) ? 431 : 414;
    }

    char *method = c->buf;

    size_t header_len =
        (size_t)(end - method);

    if (memchr(method, '\0', header_len))
        return 400;

    end[2] = '\0';

    char *line = strstr(method, "\r\n");

    if (!line || line > end)
        return 400;

    *line = '\0';

    for (const unsigned char *p =
             (const unsigned char *)method;
         *p; p++) {

        if (*p < 0x20 || *p > 0x7e)
            return 400;
    }

    char *target = strchr(method, ' ');

    if (!target)
        return 400;

    *target++ = '\0';

    char *version = strchr(target, ' ');

    if (!version)
        return 400;

    *version++ = '\0';

    if (!valid_token(method) ||
        !target[0] ||
        !version[0] ||
        strchr(version, ' '))
        return 400;

    if (strlen(method) > 16u)
        return 501;

    if (strlen(target) > MAX_TARGET)
        return 414;

    int http11 =
        strcmp(version, "HTTP/1.1") == 0;

    if (!http11 &&
        strcmp(version, "HTTP/1.0") != 0) {

        if (strlen(version) == 8u &&
            memcmp(version, "HTTP/", 5) == 0 &&
            version[5] >= '0' &&
            version[5] <= '9' &&
            version[6] == '.' &&
            version[7] >= '0' &&
            version[7] <= '9')
            return 505;

        return 400;
    }

    unsigned hosts = 0;
    unsigned lengths = 0;
    unsigned body_size = 0;

    char *p = line + 2;

    while (*p) {
        char *next = strstr(p, "\r\n");

        if (!next || next > end)
            return 400;

        *next = '\0';

        char *value = strchr(p, ':');

        if (!value)
            return 400;

        *value++ = '\0';

        if (!valid_token(p))
            return 400;

        for (const unsigned char *q =
                 (const unsigned char *)value;
             *q; q++) {

            if ((*q < 0x20 && *q != '\t') ||
                *q == 0x7f)
                return 400;
        }

        value = trim(value);

        if (strcasecmp(p, "Host") == 0) {
            hosts++;

            static const char host_chars[] =
                "abcdefghijklmnopqrstuvwxyz"
                "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                "0123456789.:-_[]";

            if (hosts != 1u ||
                !value[0] ||
                strspn(value, host_chars) !=
                strlen(value))
                return 400;

        } else if (strcasecmp(
                       p, "Transfer-Encoding") == 0) {

            return 400;

        } else if (strcasecmp(
                       p, "Content-Length") == 0) {

            lengths++;

            if (lengths != 1u || !value[0])
                return 400;

            for (char *q = value; *q; q++) {
                if (*q < '0' || *q > '9')
                    return 400;

                if (body_size <= MAX_BODY)
                    body_size =
                        body_size * 10u +
                        (unsigned)(*q - '0');
            }
        }

        p = next + 2;
    }

    if (http11 && hosts != 1u)
        return 400;

    if (body_size > MAX_BODY)
        return 413;

    if (strcmp(method, "GET") != 0 &&
        strcmp(method, "HEAD") != 0)
        return known_method(method) ? 405 : 501;

    if (body_size != 0u ||
        target[0] != '/' ||
        strchr(target, '#') ||
        strchr(target, '\\'))
        return 400;

    if (!cfg.html)
        return 403;

    char *query = strchr(target, '?');

    if (query)
        *query = '\0';

    const char *name =
        target[1] ? target + 1 : pages[0].name;

    for (size_t i = 0; i < page_count; i++) {
        if (strcmp(name, pages[i].name) == 0) {
            c->body = pages[i].content;
            return 200;
        }
    }

    return 404;
}

static const char *http_status(int code)
{
    switch (code) {
        case 200:
            return "200 OK";

        case 400:
            return "400 Bad Request";

        case 403:
            return "403 Forbidden";

        case 404:
            return "404 Not Found";

        case 405:
            return "405 Method Not Allowed";

        case 413:
            return "413 Content Too Large";

        case 414:
            return "414 URI Too Long";

        case 429:
            return "429 Too Many Requests";

        case 431:
            return "431 Request Header Fields Too Large";

        case 501:
            return "501 Not Implemented";

        case 505:
            return "505 HTTP Version Not Supported";

        default:
            return "500 Internal Server Error";
    }
}

static void http_date(char out[64])
{
    struct timespec ts;
    struct tm tm;

    if (clock_gettime(CLOCK_REALTIME, &ts) < 0 ||
        !gmtime_r(&ts.tv_sec, &tm) ||
        !strftime(out, 64,
                  "Date: %a, %d %b %Y %H:%M:%S GMT\r\n",
                  &tm))
        out[0] = '\0';
}

static int prepare_response(Client *c,
                            char *end,
                            uint64_t now)
{
    int head =
        c->used >= 5u &&
        memcmp(c->buf, "HEAD ", 5) == 0;

    int get =
        c->used >= 4u &&
        memcmp(c->buf, "GET ", 4) == 0;

    const char *method =
        head ? "HEAD" : get ? "GET" : "OTHER";

    int code = c->retry
               ? 429
               : parse_request(c, end);

    const char *status = http_status(code);

    char date[64];
    char extra[64] = "";
    char error_page[192] = "";

    http_date(date);

    if (code == 405) {
        snprintf(extra, sizeof extra,
                 "Allow: GET, HEAD\r\n");

    } else if (code == 429) {
        uint64_t remain =
            c->retry > now
            ? c->retry - now
            : 1u;

        unsigned seconds =
            (unsigned)((remain + 999u) / 1000u);

        snprintf(extra, sizeof extra,
                 "Retry-After: %u\r\n",
                 seconds);
    }

    if (code != 200) {
        int n = snprintf(
            error_page, sizeof error_page,
            "<!doctype html>"
            "<meta charset=\"utf-8\">"
            "<title>%s</title>"
            "<h1>%s</h1>\n",
            status, status
        );

        if (n < 0 ||
            (size_t)n >= sizeof error_page)
            return -1;
    }

    size_t content_length =
        code == 200
        ? c->body.len
        : strlen(error_page);

    int n = snprintf(
        c->buf, sizeof c->buf,

        "HTTP/1.1 %s\r\n"
        "%s"
        "Server: %s\r\n"
        "Content-Type: text/html; charset=utf-8\r\n"
        "Content-Length: %zu\r\n"
        "Connection: close\r\n"
        "Cache-Control: no-store\r\n"
        "X-Content-Type-Options: nosniff\r\n"
        "X-Frame-Options: DENY\r\n"
        "Referrer-Policy: no-referrer\r\n"
        "Content-Security-Policy: "
        "default-src 'none'; "
        "style-src 'unsafe-inline'; "
        "img-src data:; "
        "base-uri 'none'; "
        "form-action 'none'; "
        "frame-ancestors 'none'\r\n"
        "%s"
        "\r\n"
        "%s",

        status,
        date,
        values[K_NAME],
        content_length,
        extra,
        head ? "" : error_page
    );

    if (n < 0 || (size_t)n >= sizeof c->buf)
        return -1;

    if (head)
        c->body.len = 0;

    c->used = (size_t)n;
    c->sent = 0;
    c->state = ST_WRITE;

    log_http(c, method, code, now);

    return 0;
}

static int io_result(ssize_t n, short events)
{
    if (n < 0 &&
        !(events & POLLHUP) &&
        (errno == EINTR ||
         errno == EAGAIN ||
         errno == EWOULDBLOCK))
        return 0;

    return -1;
}

static int service_client(Client *c,
                          short events)
{
    uint64_t now = now_ms();

    if (now >= c->deadline)
        return -1;

    if (events & (POLLERR | POLLNVAL))
        return -1;

    if (!events)
        return 0;

    if (c->state == ST_READ) {
        if (c->used >= sizeof c->buf)
            return -1;

        size_t previous = c->used;

        ssize_t n = recv(
            c->fd,
            c->buf + c->used,
            sizeof c->buf - c->used,
            0
        );

        if (n <= 0)
            return io_result(n, events);

        c->used += (size_t)n;

        size_t from =
            previous >= 3u
            ? previous - 3u
            : 0u;

        char *end = memmem(
            c->buf + from,
            c->used - from,
            "\r\n\r\n",
            4
        );

        if (!end && c->used < sizeof c->buf)
            return 0;

        return prepare_response(c, end, now);
    }

    if (c->state == ST_WRITE) {
        const char *data;
        size_t left;

        if (c->sent < c->used) {
            data = c->buf + c->sent;
            left = c->used - c->sent;

        } else {
            size_t offset =
                c->sent - c->used;

            if (offset >= c->body.len ||
                !c->body.data)
                return -1;

            data = c->body.data + offset;
            left = c->body.len - offset;
        }

        if (left > SEND_CHUNK)
            left = SEND_CHUNK;

        ssize_t n = send(
            c->fd,
            data,
            left,
            MSG_NOSIGNAL
        );

        if (n <= 0)
            return io_result(n, events);

        c->sent += (size_t)n;

        if (c->sent < c->used + c->body.len)
            return 0;

        if (shutdown(c->fd, SHUT_WR) < 0)
            return -1;

        c->state = ST_DRAIN;
        c->used = MAX_BODY;

        uint64_t drain_end =
            now + DRAIN_TIMEOUT;

        if (drain_end < c->deadline)
            c->deadline = drain_end;

        return 0;
    }

    if (!c->used || c->used > sizeof c->buf)
        return -1;

    ssize_t n = recv(
        c->fd,
        c->buf,
        c->used,
        0
    );

    if (n <= 0)
        return io_result(n, events);

    c->used -= (size_t)n;

    return c->used ? 0 : -1;
}

static void remove_client(size_t index)
{
    Client *c = clients[index];

    close(c->fd);

    if (c->peer->active > 0u)
        c->peer->active--;

    client_count--;

    clients[index] = clients[client_count];
    clients[client_count] = c;
}

static void accept_clients(int listener)
{
    for (unsigned i = 0;
         i < ACCEPT_BATCH &&
         client_count < cfg.clients;
         i++) {

        struct sockaddr_storage ss = {0};
        socklen_t len = sizeof ss;

        int fd = accept4(
            listener,
            (struct sockaddr *)&ss,
            &len,
            SOCK_NONBLOCK | SOCK_CLOEXEC
        );

        if (fd < 0) {
            if (errno == EAGAIN ||
                errno == EWOULDBLOCK)
                break;

            if (errno == EINTR ||
                errno == ECONNABORTED ||
                errno == EPROTO)
                continue;

            accept_resume =
                now_ms() + ACCEPT_PAUSE;

            break;
        }

        uint64_t now = now_ms();

        Client *c = clients[client_count];

        Peer *peer = account_ip(&ss, c, now);

        if (!peer) {
            close(fd);
            continue;
        }

        c->fd = fd;
        c->peer = peer;
        c->state = ST_READ;
        c->deadline = now + cfg.timeout;
        c->used = 0;
        c->sent = 0;
        c->body = (Blob){0};

        client_count++;
    }
}

static int create_listener(void)
{
    struct sockaddr_in a4 = {0};
    struct sockaddr_in6 a6 = {0};

    struct sockaddr *addr;
    socklen_t len;
    int family;

    if (inet_pton(AF_INET,
                  values[K_BIND],
                  &a4.sin_addr) == 1) {

        family = AF_INET;
        a4.sin_family = AF_INET;
        a4.sin_port =
            htons((uint16_t)cfg.port);

        addr = (struct sockaddr *)&a4;
        len = sizeof a4;

    } else if (inet_pton(AF_INET6,
                         values[K_BIND],
                         &a6.sin6_addr) == 1) {

        family = AF_INET6;
        a6.sin6_family = AF_INET6;
        a6.sin6_port =
            htons((uint16_t)cfg.port);

        addr = (struct sockaddr *)&a6;
        len = sizeof a6;

    } else {
        fatal("Invalid Bind_ip");
    }

    int fd = socket(
        family,
        SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC,
        0
    );

    if (fd < 0)
        fatal("Socket creation failed");

    int one = 1;

    if (setsockopt(fd,
                   SOL_SOCKET,
                   SO_REUSEADDR,
                   &one, sizeof one) < 0)
        fatal("SO_REUSEADDR failed");

    if (setsockopt(fd,
                   IPPROTO_TCP,
                   TCP_NODELAY,
                   &one, sizeof one) < 0)
        fatal("TCP_NODELAY failed");

    if (family == AF_INET6) {
        int only =
            IN6_IS_ADDR_UNSPECIFIED(
                &a6.sin6_addr) ? 0 : 1;

        if (setsockopt(fd,
                       IPPROTO_IPV6,
                       IPV6_V6ONLY,
                       &only, sizeof only) < 0)
            fatal("IPV6_V6ONLY failed");
    }

    if (bind(fd, addr, len) < 0)
        fatal("Bind failed");

    if (listen(fd, 128) < 0)
        fatal("Listen failed");

    return fd;
}

static int create_signal_fd(void)
{
    sigset_t mask;

    if (sigemptyset(&mask) < 0 ||
        sigaddset(&mask, SIGINT) < 0 ||
        sigaddset(&mask, SIGTERM) < 0 ||
        sigprocmask(SIG_BLOCK,
                    &mask, NULL) < 0)
        fatal("Signal setup failed");

    int fd = signalfd(
        -1,
        &mask,
        SFD_NONBLOCK | SFD_CLOEXEC
    );

    if (fd < 0)
        fatal("signalfd failed");

    return fd;
}
static void harden_process(void)
{
    if (geteuid() == 0) {
        struct passwd *pw = getpwnam("nobody");
        uid_t uid = pw ? pw->pw_uid : 65534;
        gid_t gid = pw ? pw->pw_gid : 65534;
        if (uid == 0 || gid == 0)
            fatal("Refusing uid/gid 0");
        if (setgroups(0, NULL) < 0)
            fatal("setgroups failed");
        if (setresgid(gid, gid, gid) < 0)
            fatal("setresgid failed");
        if (setresuid(uid, uid, uid) < 0)
            fatal("setresuid failed");
        if (getuid() == 0 || geteuid() == 0)
            fatal("Failed to drop root");
        message("Privileges dropped to nobody (%u:%u)\n",
                (unsigned)uid, (unsigned)gid);
    }
    struct rlimit zero = {
        .rlim_cur = 0,
        .rlim_max = 0
    };

    if (setrlimit(RLIMIT_FSIZE, &zero) < 0)
        fatal("RLIMIT_FSIZE failed");

    struct rlimit limit;

    if (getrlimit(RLIMIT_NOFILE, &limit) < 0 ||
        limit.rlim_cur <= 32u)
        fatal("Invalid descriptor limit");

    rlim_t desired =
        (rlim_t)cfg.clients + 32u;

    if (desired > limit.rlim_cur) {
        desired = limit.rlim_cur;
        cfg.clients = (unsigned)(desired - 32u);
    }

    limit.rlim_cur = desired;
    limit.rlim_max = desired;

    if (setrlimit(RLIMIT_NOFILE, &limit) < 0)
        fatal("RLIMIT_NOFILE failed");

    struct __user_cap_header_struct h = {
        .version = _LINUX_CAPABILITY_VERSION_3,
        .pid = 0
    };

    struct __user_cap_data_struct d[2] = {{0}};

    if (syscall(SYS_capset, &h, d) < 0)
        fatal("Capability removal failed");

    if (prctl(PR_SET_DUMPABLE,
              0L, 0L, 0L, 0L) < 0)
        fatal("PR_SET_DUMPABLE failed");

    if (prctl(PR_SET_NO_NEW_PRIVS,
              1L, 0L, 0L, 0L) < 0)
        fatal("PR_SET_NO_NEW_PRIVS failed");
}

#if defined(__x86_64__) && !defined(__ILP32__)
#define SERVER_ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__) && defined(__AARCH64EL__)
#define SERVER_ARCH AUDIT_ARCH_AARCH64
#elif defined(__arm__) && defined(__ARMEL__)
#define SERVER_ARCH AUDIT_ARCH_ARM
#elif defined(__i386__)
#define SERVER_ARCH AUDIT_ARCH_I386
#elif defined(__riscv) && (__riscv_xlen == 64)
#define SERVER_ARCH AUDIT_ARCH_RISCV64
#else
#error Unsupported CPU architecture
#endif
#define ALLOW_SYSCALL(name) \
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, \
             SYS_##name, 0, 1), \
    BPF_STMT(BPF_RET | BPF_K, \
             SECCOMP_RET_ALLOW)

#define DENY_SYSCALL (SECCOMP_RET_ERRNO | EPERM)

static void install_seccomp(void)
{
    struct sock_filter filter[] = {
        BPF_STMT(
            BPF_LD | BPF_W | BPF_ABS,
            offsetof(struct seccomp_data, arch)
        ),

        BPF_JUMP(
            BPF_JMP | BPF_JEQ | BPF_K,
            SERVER_ARCH, 1, 0
        ),

        BPF_STMT(
            BPF_RET | BPF_K,
            SECCOMP_RET_KILL_PROCESS
        ),

        BPF_STMT(
            BPF_LD | BPF_W | BPF_ABS,
            offsetof(struct seccomp_data, nr)
        ),

#ifdef SYS_poll
        ALLOW_SYSCALL(poll),
#endif
#ifdef SYS_ppoll
        ALLOW_SYSCALL(ppoll),
#endif
#ifdef SYS_ppoll_time64
        ALLOW_SYSCALL(ppoll_time64),
#endif
#ifdef SYS_clock_gettime
        ALLOW_SYSCALL(clock_gettime),
#endif
#ifdef SYS_clock_gettime64
        ALLOW_SYSCALL(clock_gettime64),
#endif
#ifdef SYS_recv
        ALLOW_SYSCALL(recv),
#endif
#ifdef SYS_send
        ALLOW_SYSCALL(send),
#endif
#ifdef SYS_restart_syscall
        ALLOW_SYSCALL(restart_syscall),
#endif
        ALLOW_SYSCALL(accept4),
        ALLOW_SYSCALL(recvfrom),
        ALLOW_SYSCALL(sendto),
        ALLOW_SYSCALL(shutdown),
        ALLOW_SYSCALL(close),
        ALLOW_SYSCALL(exit),
        ALLOW_SYSCALL(exit_group),
        ALLOW_SYSCALL(rt_sigreturn),

        BPF_JUMP(
            BPF_JMP | BPF_JEQ | BPF_K,
            SYS_write, 0, 5
        ),

        BPF_STMT(
            BPF_LD | BPF_W | BPF_ABS,
            offsetof(struct seccomp_data, args[0]) + 4u
        ),

        BPF_JUMP(
            BPF_JMP | BPF_JEQ | BPF_K,
            0, 0, 3
        ),

        BPF_STMT(
            BPF_LD | BPF_W | BPF_ABS,
            offsetof(struct seccomp_data, args[0])
        ),

        BPF_JUMP(
            BPF_JMP | BPF_JEQ | BPF_K,
            (uint32_t)tty_fd, 0, 1
        ),

        BPF_STMT(
            BPF_RET | BPF_K,
            tty_fd >= 0
            ? SECCOMP_RET_ALLOW
            : DENY_SYSCALL
        ),

        BPF_STMT(
            BPF_RET | BPF_K,
            DENY_SYSCALL
        )
    };

    struct sock_fprog program = {
        .len = (unsigned short)(
            sizeof filter / sizeof filter[0]
        ),
        .filter = filter
    };

    if (prctl(PR_SET_SECCOMP,
              SECCOMP_MODE_FILTER,
              &program,
              0L, 0L) < 0)
        fatal("Seccomp installation failed");
}

static void event_loop(int listener,
                       int signal_fd)
{
    struct pollfd pfds[MAX_CLIENTS + 2u];

    for (;;) {
        uint64_t now = now_ms();

        int can_accept =
            client_count < cfg.clients &&
            now >= accept_resume;

        pfds[0] = (struct pollfd) {
            .fd = signal_fd,
            .events = POLLIN
        };

        pfds[1] = (struct pollfd) {
            .fd = can_accept ? listener : -1,
            .events = POLLIN
        };

        uint64_t nearest = UINT64_MAX;

        if (client_count < cfg.clients &&
            accept_resume > now)
            nearest = accept_resume;

        for (size_t i = 0;
             i < client_count;
             i++) {

            Client *c = clients[i];

            pfds[i + 2u] = (struct pollfd) {
                .fd = c->fd,
                .events = (short)(
                    c->state == ST_WRITE
                    ? POLLOUT : POLLIN
                )
            };

            if (c->deadline < nearest)
                nearest = c->deadline;
        }

        int timeout = -1;

        if (nearest != UINT64_MAX) {
            uint64_t remaining =
                nearest > now
                ? nearest - now
                : 0u;

            timeout = remaining > 60000u
                      ? 60000
                      : (int)remaining;
        }

        int result = poll(
            pfds,
            (nfds_t)(client_count + 2u),
            timeout
        );

        if (result < 0) {
            if (errno == EINTR)
                continue;

            fatal("Poll failed");
        }

        if (pfds[0].revents)
            break;

        now = now_ms();

        for (size_t i = client_count; i > 0u;) {
            i--;

            Client *c = clients[i];

            short events =
                pfds[i + 2u].revents;

            if (!events &&
                now < c->deadline)
                continue;

            if (service_client(c, events) < 0)
                remove_client(i);
        }

        if (pfds[1].revents & POLLNVAL)
            fatal("Invalid listening socket");

        if (pfds[1].revents &
            (POLLERR | POLLHUP)) {

            accept_resume =
                now_ms() + ACCEPT_PAUSE;

        } else if (pfds[1].revents & POLLIN) {
            accept_clients(listener);
        }
    }
}

int main(void)
{
    init_terminal();

    if (getuid() != geteuid() || getgid() != getegid())
        fatal("Setuid/setgid binaries not allowed");

    if (getuid() == 0 || geteuid() == 0) {
        message("  WARNING: RUNNING AS ROOT IS UNSAFE!  \n");
        sleep(3);
    }
    umask(0077);

    struct rlimit zero = {
        .rlim_cur = 0,
        .rlim_max = 0
    };

    if (setrlimit(RLIMIT_CORE, &zero) < 0)
        fatal("RLIMIT_CORE failed");

    if (prctl(PR_SET_DUMPABLE,
              0L, 0L, 0L, 0L) < 0)
        fatal("PR_SET_DUMPABLE failed");

    if (setenv("TZ", "UTC0", 1) < 0)
        fatal("Timezone setup failed");

    tzset();

    char initial_date[64];
    http_date(initial_date);

    load_config();
    load_pages();
    init_memory();

    int signal_fd = create_signal_fd();
    int listener = create_listener();

    harden_process();
    install_seccomp();

    message(
        "\n%s v6\n"
        "Address: %s\n"
        "Port: %u\n"
        "Workers: 1\n"
        "Max clients: %u\n"
        "Max per IP: %u\n"
        "Rate: %u/min\n"
        "Timeout: %u ms\n"
        "HTML: %s\n"
        "HTML files: %zu\n"
        "HTML memory: %zu bytes\n"
        "Terminal logs: %s\n"
        "Seccomp: enabled\n\n",

        values[K_NAME],
        values[K_BIND],
        cfg.port,
        cfg.clients,
        cfg.per_ip,
        cfg.rate,
        cfg.timeout,
        cfg.html ? "enabled" : "disabled",
        cfg.html ? page_count : (size_t)0,
        html_bytes,
        cfg.logs ? "enabled" : "disabled"
    );

    event_loop(listener, signal_fd);

    while (client_count > 0u)
        remove_client(client_count - 1u);

    close(listener);
    close(signal_fd);

    message("Server stopped\n");

    if (tty_fd >= 0)
        close(tty_fd);

    _exit(EXIT_SUCCESS);
}
