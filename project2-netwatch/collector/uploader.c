/**
 * uploader.c — Lightweight HTTP POST uploader with offline JSONL file fallback.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netdb.h>
#include <fcntl.h>
#include <time.h>
#include <stdint.h>
#include "uploader.h"

#define DEFAULT_MAX_BUFFER 100
#define MAX_BUFFER_RECORDS 10000
#define BUFFER_MEM_LIMIT (1024 * 1024) /* 1MB */

struct nw_uploader {
    nw_uploader_config_t config;
    char **records;
    int    record_count;
    int    capacity;
    size_t current_bytes;
    FILE  *offline_fp;
};

nw_uploader_t *uploader_init(const nw_uploader_config_t *cfg) {
    nw_uploader_t *up = (nw_uploader_t *)calloc(1, sizeof(nw_uploader_t));
    if (!up) return NULL;

    if (cfg) {
        memcpy(&up->config, cfg, sizeof(nw_uploader_config_t));
    }
    if (up->config.max_buffer_records <= 0) {
        up->config.max_buffer_records = DEFAULT_MAX_BUFFER;
    }
    if (up->config.max_buffer_records > MAX_BUFFER_RECORDS) {
        up->config.max_buffer_records = MAX_BUFFER_RECORDS;
    }
    up->capacity = up->config.max_buffer_records;
    up->records = (char **)calloc(up->capacity, sizeof(char *));
    if (!up->records) {
        free(up);
        return NULL;
    }

    if (up->config.offline_file[0] != '\0') {
        up->offline_fp = fopen(up->config.offline_file, "a");
    }

    return up;
}

static int parse_url(const char *url, char *host, int *port, char *path) {
    /* Expected format: http://host:port/path or http://host/path */
    if (strncmp(url, "http://", 7) != 0) {
        return -1;
    }
    const char *p = url + 7;
    const char *slash = strchr(p, '/');
    char host_port[256];

    if (slash) {
        size_t hlen = slash - p;
        if (hlen >= sizeof(host_port)) return -1;
        strncpy(host_port, p, hlen);
        host_port[hlen] = '\0';
        strncpy(path, slash, 255);
        path[255] = '\0';
    } else {
        strncpy(host_port, p, sizeof(host_port) - 1);
        host_port[sizeof(host_port) - 1] = '\0';
        path[0] = '/';
        path[1] = '\0';
    }

    char *colon = strchr(host_port, ':');
    if (colon) {
        *colon = '\0';
        strncpy(host, host_port, 255);
        *port = atoi(colon + 1);
    } else {
        strncpy(host, host_port, 255);
        *port = 80;
    }
    return 0;
}

static int send_http_post(const char *url, const char *auth_token, const char *payload, size_t payload_len) {
    char host[256];
    int port = 80;
    char path[256];

    if (parse_url(url, host, &port, path) != 0) {
        return -1;
    }

    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%d", port);

    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    if (getaddrinfo(host, port_str, &hints, &res) != 0 || !res) {
        return -1;
    }

    int sock = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (sock < 0) {
        freeaddrinfo(res);
        return -1;
    }

    struct timeval tv;
    tv.tv_sec = 3;
    tv.tv_usec = 0;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char*)&tv, sizeof(tv));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, (const char*)&tv, sizeof(tv));

    if (connect(sock, res->ai_addr, res->ai_addrlen) < 0) {
        close(sock);
        freeaddrinfo(res);
        return -1;
    }
    freeaddrinfo(res);

    char header[1024];
    int hlen = snprintf(header, sizeof(header),
        "POST %s HTTP/1.1\r\n"
        "Host: %s\r\n"
        "User-Agent: NetWatch-Collector/1.0\r\n"
        "Content-Type: application/json\r\n"
        "Authorization: Bearer %s\r\n"
        "Content-Length: %zu\r\n"
        "Connection: close\r\n\r\n",
        path, host, auth_token, payload_len);

    if (write(sock, header, hlen) < 0 || write(sock, payload, payload_len) < 0) {
        close(sock);
        return -1;
    }

    char response[1024];
    int r = read(sock, response, sizeof(response) - 1);
    close(sock);

    if (r > 0) {
        response[r] = '\0';
        if (strstr(response, "HTTP/1.1 200") || strstr(response, "HTTP/1.1 201") || strstr(response, "HTTP/1.1 202")) {
            return 0;
        }
    }
    return -1;
}

static void write_offline(nw_uploader_t *up, const char *data) {
    if (up->offline_fp) {
        fputs(data, up->offline_fp);
        fflush(up->offline_fp);
    }
}

int uploader_flush(nw_uploader_t *up) {
    if (!up || up->record_count == 0) return 0;

    size_t total_chars = 4; /* opening and closing delimiters plus terminator space */
    for (int i = 0; i < up->record_count; i++) {
        size_t record_length = strlen(up->records[i]);
        if (record_length > SIZE_MAX - total_chars - 2) {
            for (int j = 0; j < up->record_count; j++) {
                write_offline(up, up->records[j]);
                free(up->records[j]);
            }
            up->record_count = 0;
            up->current_bytes = 0;
            return -1;
        }
        total_chars += record_length + 2; /* record and separator */
    }

    char *json_array = (char *)malloc(total_chars + 1);
    if (!json_array) {
        for (int i = 0; i < up->record_count; i++) {
            write_offline(up, up->records[i]);
            free(up->records[i]);
        }
        up->record_count = 0;
        up->current_bytes = 0;
        return -1;
    }

    size_t used = 0;
    memcpy(json_array + used, "[\n", 2);
    used += 2;
    for (int i = 0; i < up->record_count; i++) {
        size_t record_length = strlen(up->records[i]);
        memcpy(json_array + used, up->records[i], record_length);
        used += record_length;
        if (i < up->record_count - 1) {
            memcpy(json_array + used, ",\n", 2);
            used += 2;
        } else {
            json_array[used++] = '\n';
        }
    }
    json_array[used++] = ']';
    json_array[used] = '\0';

    int success = -1;
    if (up->config.backend_url[0] != '\0') {
        /* Retry up to 2 times */
        for (int retry = 0; retry < 2; retry++) {
            if (send_http_post(up->config.backend_url, up->config.auth_token,
                               json_array, strlen(json_array)) == 0) {
                success = 0;
                break;
            }
            usleep(100000); /* 100ms backoff */
        }
    }

    if (success != 0) {
        /* Fallback offline write */
        for (int i = 0; i < up->record_count; i++) {
            write_offline(up, up->records[i]);
            if (up->records[i][strlen(up->records[i]) - 1] != '\n') {
                write_offline(up, "\n");
            }
        }
    }

    free(json_array);
    for (int i = 0; i < up->record_count; i++) {
        free(up->records[i]);
    }
    up->record_count = 0;
    up->current_bytes = 0;
    return success;
}

int uploader_push_json(nw_uploader_t *up, const char *json_line) {
    if (!up || !json_line) return -1;

    size_t len = strlen(json_line);
    if (len > BUFFER_MEM_LIMIT) {
        if (up->offline_fp) {
            write_offline(up, json_line);
            write_offline(up, "\n");
            return 0;
        }
        return -1;
    }
    if (up->record_count > 0 && len > BUFFER_MEM_LIMIT - up->current_bytes) {
        uploader_flush(up);
    }
    char *copy = strdup(json_line);
    if (!copy) return -1;

    /* Trim trailing newline if present */
    while (len > 0 && (copy[len - 1] == '\n' || copy[len - 1] == '\r')) {
        copy[len - 1] = '\0';
        len--;
    }

    up->records[up->record_count++] = copy;
    up->current_bytes += len;

    if (up->record_count >= up->capacity || up->current_bytes >= BUFFER_MEM_LIMIT) {
        return uploader_flush(up);
    }
    return 0;
}

void uploader_destroy(nw_uploader_t *up) {
    if (!up) return;
    uploader_flush(up);
    if (up->offline_fp) {
        fclose(up->offline_fp);
        up->offline_fp = NULL;
    }
    if (up->records) {
        for (int i = 0; i < up->record_count; i++) {
            free(up->records[i]);
        }
        free(up->records);
    }
    free(up);
}
