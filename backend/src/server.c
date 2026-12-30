#include "server.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

#ifdef _WIN32
  typedef SOCKET sock_t;
  #define INVALID_SOCK INVALID_SOCKET
  #define close_sock(s) closesocket(s)
#else
  #include <sys/types.h>
  #include <sys/socket.h>
  #include <netinet/in.h>
  #include <arpa/inet.h>
  #include <signal.h>
  typedef int sock_t;
  #define INVALID_SOCK (-1)
  #define close_sock(s) close(s)
#endif

typedef struct {
    ChronosServer *srv;
    sock_t client;
} ClientTask;

static bool send_all(sock_t s, const char *data, size_t len) {
    size_t sent = 0;
    while (sent < len) {
#ifdef _WIN32
        int n = send(s, data + sent, (int)(len - sent), 0);
#else
        ssize_t n = send(s, data + sent, len - sent, 0);
#endif
        if (n <= 0) return false;
        sent += (size_t)n;
    }
    return true;
}

static void send_json_response(sock_t client, int status, const char *status_text, const char *body, size_t body_len) {
    char hdr[512];
    int hlen = snprintf(hdr, sizeof(hdr),
                        "HTTP/1.1 %d %s\r\n"
                        "Content-Type: application/json; charset=utf-8\r\n"
                        "Content-Length: %lu\r\n"
                        "Access-Control-Allow-Origin: *\r\n"
                        "Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n"
                        "Access-Control-Allow-Headers: Content-Type, Accept\r\n"
                        "Cache-Control: no-cache\r\n"
                        "Connection: close\r\n\r\n",
                        status, status_text, (unsigned long)body_len);
    if (hlen > 0) {
        send_all(client, hdr, (size_t)hlen);
        if (body && body_len > 0) {
            send_all(client, body, body_len);
        }
    }
}

static void send_cors_preflight(sock_t client) {
    const char *resp =
        "HTTP/1.1 204 No Content\r\n"
        "Access-Control-Allow-Origin: *\r\n"
        "Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n"
        "Access-Control-Allow-Headers: Content-Type, Accept\r\n"
        "Access-Control-Max-Age: 86400\r\n"
        "Connection: close\r\n\r\n";
    send_all(client, resp, strlen(resp));
}

/* Lightweight JSON field extractors (zero external dependencies) */
static bool json_get_string(const char *json, const char *key, char *out, size_t out_sz) {
    if (!json || !key || !out || out_sz == 0) return false;
    out[0] = '\0';
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(json, pat);
    if (!p) return false;
    p += strlen(pat);
    while (*p && (*p == ' ' || *p == '\t' || *p == ':')) p++;
    if (*p != '"') return false;
    p++;
    size_t i = 0;
    while (*p && *p != '"' && i + 1 < out_sz) {
        if (*p == '\\' && *(p + 1) != '\0') {
            p++;
        }
        out[i++] = *p++;
    }
    out[i] = '\0';
    return true;
}

static bool json_get_int(const char *json, const char *key, int *out_val) {
    if (!json || !key || !out_val) return false;
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(json, pat);
    if (!p) return false;
    p += strlen(pat);
    while (*p && (*p == ' ' || *p == '\t' || *p == ':')) p++;
    if (*p == '"') p++;
    if (*p != '-' && !isdigit((unsigned char)*p)) return false;
    *out_val = atoi(p);
    return true;
}

static void handle_sse_stream(ChronosServer *srv, sock_t client) {
    const char *hdr =
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: text/event-stream\r\n"
        "Cache-Control: no-cache\r\n"
        "X-Accel-Buffering: no\r\n"
        "Connection: keep-alive\r\n"
        "Access-Control-Allow-Origin: *\r\n\r\n";
    if (!send_all(client, hdr, strlen(hdr))) {
        close_sock(client);
        return;
    }

    while (srv->running) {
        JsonBuf jb;
        jbuf_init(&jb, 16384);
        siem_state_json(srv->engine, &jb);

        char prefix[32];
        snprintf(prefix, sizeof(prefix), "event: state\ndata: ");
        bool ok = send_all(client, prefix, strlen(prefix)) &&
                  send_all(client, jb.data, jb.len) &&
                  send_all(client, "\n\n", 2);
        jbuf_free(&jb);

        if (!ok) break;
        chronos_sleep_ms(650);
    }
    close_sock(client);
}

static int find_header_end(const char *buf, int len) {
    for (int i = 0; i + 3 < len; i++) {
        if (buf[i] == '\r' && buf[i + 1] == '\n' && buf[i + 2] == '\r' && buf[i + 3] == '\n') {
            return i + 4;
        }
    }
    return -1;
}

static bool prefix_match_ci(const char *s, const char *pat) {
    while (*pat) {
        if (*s == '\0') return false;
        if (tolower((unsigned char)*s) != tolower((unsigned char)*pat)) return false;
        s++;
        pat++;
    }
    return true;
}

static int parse_content_length(const char *hdrs) {
    const char *p = hdrs;
    while (*p) {
        if (prefix_match_ci(p, "content-length:")) {
            return atoi(p + 15);
        }
        const char *nl = strchr(p, '\n');
        if (!nl) break;
        p = nl + 1;
    }
    return 0;
}

static void client_worker(void *arg) {
    ClientTask *task = (ClientTask *)arg;
    ChronosServer *srv = task->srv;
    sock_t client = task->client;
    free(task);

    char req[8192];
    int total = 0;
    int hdr_end = -1;

    while (total < (int)sizeof(req) - 1) {
#ifdef _WIN32
        int n = recv(client, req + total, (int)sizeof(req) - 1 - total, 0);
#else
        ssize_t n = recv(client, req + total, sizeof(req) - 1 - (size_t)total, 0);
#endif
        if (n <= 0) break;
        total += (int)n;
        req[total] = '\0';
        hdr_end = find_header_end(req, total);
        if (hdr_end >= 0) break;
    }

    if (hdr_end < 0) {
        close_sock(client);
        return;
    }

    int content_len = parse_content_length(req);
    if (content_len > 4096) content_len = 4096;
    while (total - hdr_end < content_len && total < (int)sizeof(req) - 1) {
#ifdef _WIN32
        int n = recv(client, req + total, (int)sizeof(req) - 1 - total, 0);
#else
        ssize_t n = recv(client, req + total, sizeof(req) - 1 - (size_t)total, 0);
#endif
        if (n <= 0) break;
        total += (int)n;
        req[total] = '\0';
    }

    char method[16] = {0};
    char path[256] = {0};
    sscanf(req, "%15s %255s", method, path);
    char *qmark = strchr(path, '?');
    if (qmark) *qmark = '\0';
    const char *body = req + hdr_end;

    if (strcmp(method, "OPTIONS") == 0) {
        send_cors_preflight(client);
        close_sock(client);
        return;
    }

    if (strcmp(method, "GET") == 0 && strcmp(path, "/api/stream") == 0) {
        handle_sse_stream(srv, client);
        return;
    }

    JsonBuf resp;
    jbuf_init(&resp, 16384);

    if (strcmp(method, "GET") == 0 && strcmp(path, "/api/health") == 0) {
        jbuf_appendf(&resp, "{\"ok\":true,\"service\":\"CHRONOS-SIEM-C11\"}");
        send_json_response(client, 200, "OK", resp.data, resp.len);
    } else if (strcmp(method, "GET") == 0 && strcmp(path, "/api/state") == 0) {
        siem_state_json(srv->engine, &resp);
        send_json_response(client, 200, "OK", resp.data, resp.len);
    } else if (strcmp(method, "POST") == 0 && strcmp(path, "/api/simulate") == 0) {
        char mode[32] = "ssh_bruteforce";
        json_get_string(body, "mode", mode, sizeof(mode));
        siem_simulate(srv->engine, mode, &resp);
        send_json_response(client, 200, "OK", resp.data, resp.len);
    } else if (strcmp(method, "POST") == 0 && strcmp(path, "/api/query/range") == 0) {
        int s = 0, e = 59;
        json_get_int(body, "start", &s);
        json_get_int(body, "end", &e);
        siem_query_range(srv->engine, s, e, &resp);
        send_json_response(client, 200, "OK", resp.data, resp.len);
    } else if (strcmp(method, "POST") == 0 && strcmp(path, "/api/rule/eval") == 0) {
        char expr[256] = "(fails > 3 & risk >= 40)";
        json_get_string(body, "expr", expr, sizeof(expr));
        siem_eval_rule(srv->engine, expr, &resp);
        send_json_response(client, 200, "OK", resp.data, resp.len);
    } else if (strcmp(method, "POST") == 0 && strcmp(path, "/api/block") == 0) {
        char ip[32] = {0};
        char reason[64] = "Analyst quarantine";
        json_get_string(body, "ip", ip, sizeof(ip));
        json_get_string(body, "reason", reason, sizeof(reason));
        siem_block_ip(srv->engine, ip, reason, &resp);
        send_json_response(client, 200, "OK", resp.data, resp.len);
    } else if (strcmp(method, "POST") == 0 && strcmp(path, "/api/unblock") == 0) {
        char ip[32] = {0};
        json_get_string(body, "ip", ip, sizeof(ip));
        siem_unblock_ip(srv->engine, ip, &resp);
        send_json_response(client, 200, "OK", resp.data, resp.len);
    } else if (strcmp(method, "POST") == 0 && strcmp(path, "/api/undo") == 0) {
        siem_undo(srv->engine, &resp);
        send_json_response(client, 200, "OK", resp.data, resp.len);
    } else if (strcmp(method, "POST") == 0 && strcmp(path, "/api/redo") == 0) {
        siem_redo(srv->engine, &resp);
        send_json_response(client, 200, "OK", resp.data, resp.len);
    } else {
        jbuf_appendf(&resp, "{\"ok\":false,\"error\":\"Not found\",\"path\":\"%s\"}", path);
        send_json_response(client, 404, "Not Found", resp.data, resp.len);
    }

    jbuf_free(&resp);
    close_sock(client);
}

bool server_start(ChronosServer *srv, SiemEngine *engine, int port) {
    if (!srv || !engine) return false;
    srv->engine = engine;
    srv->port = port;
    srv->running = true;

#ifdef _WIN32
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        fprintf(stderr, "[CHRONOS] WSAStartup failed\n");
        return false;
    }
#else
    signal(SIGPIPE, SIG_IGN);
#endif

    sock_t listen_sock = socket(AF_INET, SOCK_STREAM, 0);
    if (listen_sock == INVALID_SOCK) {
        fprintf(stderr, "[CHRONOS] socket() failed\n");
        return false;
    }

    int opt = 1;
    setsockopt(listen_sock, SOL_SOCKET, SO_REUSEADDR, (const char *)&opt, sizeof(opt));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons((uint16_t)port);

    if (bind(listen_sock, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        fprintf(stderr, "[CHRONOS] bind() on port %d failed\n", port);
        close_sock(listen_sock);
        return false;
    }

    if (listen(listen_sock, 64) < 0) {
        fprintf(stderr, "[CHRONOS] listen() failed\n");
        close_sock(listen_sock);
        return false;
    }

    printf("[CHRONOS] C11 SIEM HTTP/1.1 + SSE Engine listening on http://localhost:%d\n", port);
    fflush(stdout);

    while (srv->running) {
        struct sockaddr_in caddr;
        socklen_t clen = sizeof(caddr);
        sock_t client = accept(listen_sock, (struct sockaddr *)&caddr, &clen);
        if (client == INVALID_SOCK) {
            continue;
        }
        ClientTask *task = (ClientTask *)malloc(sizeof(ClientTask));
        if (!task) {
            close_sock(client);
            continue;
        }
        task->srv = srv;
        task->client = client;
        if (!chronos_thread_spawn(client_worker, task)) {
            free(task);
            close_sock(client);
        }
    }

    close_sock(listen_sock);
#ifdef _WIN32
    WSACleanup();
#endif
    return true;
}
