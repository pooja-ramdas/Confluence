/**
 * main.c — Entry point for NetWatch native C11 metrics collector.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>
#include <getopt.h>
#include <sys/wait.h>
#include <sys/types.h>

#include "netwatch.h"
#include "proc_reader.h"
#include "rate_calc.h"
#include "output.h"
#include "uploader.h"

static volatile sig_atomic_t g_running = 1;

static void sig_handler(int sig) {
    (void)sig;
    g_running = 0;
}

static void print_usage(const char *prog) {
    printf("NetWatch C11 Metrics Collector (Linux/WSL2)\n");
    printf("Usage: %s [OPTIONS]\n\n", prog);
    printf("Options:\n");
    printf("  --system                 Collect system-level CPU, memory, load, uptime\n");
    printf("  --pid PID                Attach to process by PID for CPU, memory, threads, IO\n");
    printf("  --launch COMMAND         Launch child command and monitor its process\n");
    printf("  --interface IFACE        Monitor specific network interface (or all non-lo)\n");
    printf("  --disk                   Monitor disk I/O metrics\n");
    printf("  --interval SECONDS       Sampling interval in seconds (default: 1.0)\n");
    printf("  --duration SECONDS       Total run duration in seconds (0 = infinite)\n");
    printf("  --output FILE            Write JSONL metric samples to file (default: stdout)\n");
    printf("  --backend URL            HTTP backend URL to ingest samples\n");
    printf("  --token TOKEN            Bearer token for backend authentication\n");
    printf("  --session-id ID          Custom session identifier\n");
    printf("  --help                   Display this help message\n");
}

int main(int argc, char **argv) {
    nw_config_t config;
    memset(&config, 0, sizeof(config));
    config.pid = -1;
    config.interval_s = 1.0;
    config.duration_s = 0.0;
    config.buffer_max = 50;

    char session_id[128] = "nw-live-session";
    char host_id[128] = "linux-wsl2";

    static struct option long_options[] = {
        {"system",      no_argument,       0, 's'},
        {"pid",         required_argument, 0, 'p'},
        {"launch",      required_argument, 0, 'l'},
        {"interface",   required_argument, 0, 'i'},
        {"disk",        no_argument,       0, 'd'},
        {"interval",    required_argument, 0, 't'},
        {"duration",    required_argument, 0, 'u'},
        {"output",      required_argument, 0, 'o'},
        {"backend",     required_argument, 0, 'b'},
        {"token",       required_argument, 0, 'k'},
        {"session-id",  required_argument, 0, 'S'},
        {"help",        no_argument,       0, 'h'},
        {0, 0, 0, 0}
    };

    int opt, option_index = 0;
    while ((opt = getopt_long(argc, argv, "sp:l:i:dt:u:o:b:k:S:h", long_options, &option_index)) != -1) {
        switch (opt) {
            case 's':
                config.collect_system = true;
                break;
            case 'p':
                config.pid = atoi(optarg);
                config.collect_process = true;
                break;
            case 'l':
                strncpy(config.launch_cmd, optarg, sizeof(config.launch_cmd) - 1);
                config.collect_process = true;
                break;
            case 'i':
                strncpy(config.interface, optarg, sizeof(config.interface) - 1);
                config.collect_network = true;
                break;
            case 'd':
                config.collect_disk = true;
                break;
            case 't':
                config.interval_s = atof(optarg);
                if (config.interval_s < 0.1) config.interval_s = 0.1;
                break;
            case 'u':
                config.duration_s = atof(optarg);
                break;
            case 'o':
                strncpy(config.output_file, optarg, sizeof(config.output_file) - 1);
                break;
            case 'b':
                strncpy(config.backend_url, optarg, sizeof(config.backend_url) - 1);
                break;
            case 'k':
                strncpy(config.backend_token, optarg, sizeof(config.backend_token) - 1);
                break;
            case 'S':
                strncpy(session_id, optarg, sizeof(session_id) - 1);
                break;
            case 'h':
            default:
                print_usage(argv[0]);
                return 0;
        }
    }

    /* Default if nothing specified: collect system and network */
    if (!config.collect_system && !config.collect_process && !config.collect_network && !config.collect_disk) {
        config.collect_system = true;
        config.collect_network = true;
    }

    /* Register signal handlers */
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = sig_handler;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    /* Launch command if requested */
    pid_t child_pid = -1;
    if (config.launch_cmd[0] != '\0') {
        child_pid = fork();
        if (child_pid == 0) {
            /* Child process */
            execl("/bin/sh", "sh", "-c", config.launch_cmd, (char *)NULL);
            perror("execl failed");
            _exit(127);
        } else if (child_pid > 0) {
            config.pid = child_pid;
            fprintf(stderr, "[NetWatch] Launched '%s' (PID %d)\n", config.launch_cmd, config.pid);
        } else {
            perror("fork failed");
            return 1;
        }
    }

    FILE *out_fp = stdout;
    if (config.output_file[0] != '\0') {
        out_fp = fopen(config.output_file, "a");
        if (!out_fp) {
            perror("Cannot open output file");
            out_fp = stdout;
        }
    }

    /* Uploader init if backend specified */
    nw_uploader_t *uploader = NULL;
    if (config.backend_url[0] != '\0') {
        nw_uploader_config_t ucfg;
        memset(&ucfg, 0, sizeof(ucfg));
        strncpy(ucfg.backend_url, config.backend_url, sizeof(ucfg.backend_url) - 1);
        strncpy(ucfg.auth_token, config.backend_token, sizeof(ucfg.auth_token) - 1);
        strncpy(ucfg.offline_file, config.output_file[0] ? config.output_file : "netwatch_offline.jsonl", sizeof(ucfg.offline_file) - 1);
        ucfg.max_buffer_records = 20;
        uploader = uploader_init(&ucfg);
    }

    fprintf(stderr, "[NetWatch] Starting collector (interval=%.2fs, duration=%.2fs, pid=%d)\n",
            config.interval_s, config.duration_s, config.pid);

    /* State tracking for rate diffs */
    nw_system_sample_t prev_sys, cur_sys;
    bool has_prev_sys = false;

    nw_process_sample_t prev_proc, cur_proc;
    bool has_prev_proc = false;

    #define MAX_NET_IFACES 16
    nw_net_sample_t prev_net[MAX_NET_IFACES], cur_net[MAX_NET_IFACES];
    int prev_net_count = 0, cur_net_count = 0;

    #define MAX_DISKS 8
    nw_disk_sample_t prev_disk[MAX_DISKS], cur_disk[MAX_DISKS];
    int prev_disk_count = 0, cur_disk_count = 0;

    double elapsed_total = 0.0;
    useconds_t sleep_us = (useconds_t)(config.interval_s * 1000000.0);

    while (g_running) {
        /* 1. Check child process status if launched */
        if (child_pid > 0) {
            int status;
            pid_t p = waitpid(child_pid, &status, WNOHANG);
            if (p == child_pid) {
                fprintf(stderr, "[NetWatch] Child process %d terminated\n", child_pid);
                break;
            }
        }

        /* 2. System collection */
        if (config.collect_system) {
            if (proc_read_system(&cur_sys) == 0) {
                output_system(out_fp, &cur_sys, has_prev_sys ? &prev_sys : NULL, session_id, host_id);
                prev_sys = cur_sys;
                has_prev_sys = true;
            }
        }

        /* 3. Process collection */
        if (config.collect_process && config.pid > 0) {
            int rc = proc_read_process(config.pid, &cur_proc);
            if (rc == NW_AVAILABLE) {
                output_process(out_fp, &cur_proc, has_prev_proc ? &prev_proc : NULL, session_id, host_id);
                prev_proc = cur_proc;
                has_prev_proc = true;
            } else if (rc == NW_NOTFOUND) {
                fprintf(stderr, "[NetWatch] Process %d not found (terminated)\n", config.pid);
                if (child_pid > 0) break;
            }
        }

        /* 4. Network collection */
        if (config.collect_network) {
            cur_net_count = proc_read_network(config.interface, cur_net, MAX_NET_IFACES);
            if (cur_net_count > 0) {
                output_net(out_fp, cur_net, cur_net_count,
                           prev_net_count > 0 ? prev_net : NULL, prev_net_count,
                           session_id, host_id);
                memcpy(prev_net, cur_net, sizeof(nw_net_sample_t) * cur_net_count);
                prev_net_count = cur_net_count;
            }
        }

        /* 5. Disk collection */
        if (config.collect_disk) {
            cur_disk_count = proc_read_disk(cur_disk, MAX_DISKS);
            if (cur_disk_count > 0) {
                output_disk(out_fp, cur_disk, cur_disk_count,
                            prev_disk_count > 0 ? prev_disk : NULL, prev_disk_count,
                            session_id, host_id);
                memcpy(prev_disk, cur_disk, sizeof(nw_disk_sample_t) * cur_disk_count);
                prev_disk_count = cur_disk_count;
            }
        }

        fflush(out_fp);

        elapsed_total += config.interval_s;
        if (config.duration_s > 0.0 && elapsed_total >= config.duration_s) {
            break;
        }

        usleep(sleep_us);
    }

    if (uploader) {
        uploader_destroy(uploader);
    }
    if (out_fp != stdout && out_fp != NULL) {
        fclose(out_fp);
    }

    /* Terminate child if still running */
    if (child_pid > 0) {
        kill(child_pid, SIGTERM);
        waitpid(child_pid, NULL, 0);
    }

    fprintf(stderr, "[NetWatch] Stopped cleanly. Elapsed: %.2fs\n", elapsed_total);
    return 0;
}
