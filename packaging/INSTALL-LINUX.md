# Confluence native package — Linux x86-64 (glibc)

The current prerelease targets glibc-based x86-64 Linux systems (including Ubuntu and Debian, and WSL2 distributions based on them). Alpine/musl binaries are not supported. Download the [latest Confluence release](https://github.com/pooja-ramdas/Confluence/releases) and verify `SHA256SUMS` before installation. The NetWatch collector reads Linux `/proc`; native Windows collection is not supported. On Windows, use a supported WSL2 Linux distribution and run the collector inside it.

## Install

```sh
curl -fL -o confluence-linux-x86_64-v1.0.0-rc.2.tar.gz https://github.com/pooja-ramdas/Confluence/releases/download/v1.0.0-rc.2/confluence-linux-x86_64-v1.0.0-rc.2.tar.gz
curl -fL -o SHA256SUMS https://github.com/pooja-ramdas/Confluence/releases/download/v1.0.0-rc.2/SHA256SUMS
grep 'confluence-linux-x86_64-v1.0.0-rc.2.tar.gz$' SHA256SUMS | sha256sum --check -
tar -xzf confluence-linux-x86_64-v1.0.0-rc.2.tar.gz
cd confluence-v1.0.0-rc.2
sudo install -Dm755 lib/libcalltrace.so /usr/local/lib/libcalltrace.so
sudo install -Dm644 lib/libcalltrace.a /usr/local/lib/libcalltrace.a
sudo install -Dm644 include/calltrace/calltrace.h /usr/local/include/calltrace/calltrace.h
sudo install -Dm755 bin/ct_diag /usr/local/bin/ct_diag
sudo install -Dm755 bin/netwatch /usr/local/bin/netwatch
sudo ldconfig
```

The public CallTrace-C header, linked and `dlopen` consumer examples, third-party integration example, source archive, license, and release metadata are under `share/confluence/`.

## Collector

```sh
# Host CPU, memory, network, and disk metrics
netwatch --system --interface eth0 --disk --interval 1 --duration 30

# Attach to an existing process by PID
netwatch --pid 1234 --interval 1 --duration 30

# Upload to a configured Confluence API (keep the ingestion token private)
netwatch --system --interface eth0 --interval 1 --duration 30 \
  --backend https://YOUR_API_HOST/api/v2/metrics/ingest --token "$API_AUTH_TOKEN"
```

## Link a third-party C application

```sh
gcc -I/usr/local/include \
  share/confluence/examples/calltrace/consumer_linked.c \
  -L/usr/local/lib -Wl,-rpath,/usr/local/lib -lcalltrace -pthread \
  -o consumer-linked
./consumer-linked
```

For dynamic loading, compile `consumer_dlopen.c` with `-ldl`, then pass the installed `libcalltrace.so` path as its first argument. Never link or load from an untrusted directory.
