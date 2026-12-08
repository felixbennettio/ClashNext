#include "pump.h"
#include "cn_profile.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <unistd.h>

enum { MTU = 1500 };
static pthread_mutex_t lifecycle = PTHREAD_MUTEX_INITIALIZER;
static pthread_t worker;
static atomic_bool running;
static CNTunHandle session;
static int tunnel = -1;

static bool transient(void) {
    return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR;
}

static void *forward(void *unused) {
    (void)unused;
    uint8_t inbound[MTU], outbound[MTU];
    size_t incoming = 0, outgoing = 0;
    while (atomic_load(&running)) {
        if (!outgoing) {
            int rc = cn_tun_recv_packet(session, outbound, sizeof(outbound), &outgoing);
            if (rc < 0) break;
        }
        struct pollfd p = { .fd = tunnel, .events = (incoming ? 0 : POLLIN) | (outgoing ? POLLOUT : 0) };
        int rc = poll(&p, 1, 10); // Rust's egress queue has no pollable descriptor.
        if (rc < 0 && errno == EINTR) continue;
        if (rc < 0 || (p.revents & (POLLERR | POLLHUP | POLLNVAL))) break;
        if (p.revents & POLLIN) {
            ssize_t n = read(tunnel, inbound, sizeof(inbound));
            if (n == 0 || (n < 0 && !transient())) break;
            if (n > 0) incoming = (size_t)n;
        }
        if (incoming) {
            rc = cn_tun_send_packet(session, inbound, incoming);
            if (rc == -2) break;
            if (rc != 1) incoming = 0; // Drop malformed frames, retain on backpressure.
        }
        if (p.revents & POLLOUT) {
            ssize_t n = write(tunnel, outbound, outgoing);
            if (n < 0 && transient()) continue;
            if (n != (ssize_t)outgoing) break; // A partial frame cannot be resumed.
            outgoing = 0;
        }
    }
    atomic_store(&running, false);
    return NULL;
}

bool pump_start(int fd, const uint8_t *profile, size_t length) {
    bool started = false;
    pthread_mutex_lock(&lifecycle);
    if (session) goto done;
    tunnel = fcntl(fd, F_DUPFD_CLOEXEC, 0);
    if (tunnel < 0) goto done;
    int flags = fcntl(tunnel, F_GETFL);
    if (flags < 0 || fcntl(tunnel, F_SETFL, flags | O_NONBLOCK) < 0) goto fail;
    // The VPN configuration excludes our bundle before this runtime opens sockets.
    session = cn_tun_open(profile, length, NULL, 0, MTU, 0);
    if (!session) goto fail;
    atomic_store(&running, true);
    if (pthread_create(&worker, NULL, forward, NULL) != 0) {
        atomic_store(&running, false);
        cn_tun_close(&session);
        goto fail;
    }
    started = true;
    goto done;
fail:
    close(tunnel);
    tunnel = -1;
done:
    pthread_mutex_unlock(&lifecycle);
    return started;
}

char *pump_snapshot(void) {
    pthread_mutex_lock(&lifecycle);
    char *json = atomic_load(&running) ? cn_tun_snapshot_json(session) : NULL;
    pthread_mutex_unlock(&lifecycle);
    return json;
}

bool pump_select(const char *group, size_t glen, const char *member, size_t mlen) {
    pthread_mutex_lock(&lifecycle);
    bool ok = atomic_load(&running) && cn_tun_select_group(session, (const uint8_t *)group, glen,
                                                           (const uint8_t *)member, mlen) == 0;
    pthread_mutex_unlock(&lifecycle);
    return ok;
}

char *pump_trace(uint64_t id) {
    pthread_mutex_lock(&lifecycle);
    char *json = atomic_load(&running) ? cn_tun_trace_json(session, NULL, 0, 0, id) : NULL;
    pthread_mutex_unlock(&lifecycle);
    return json;
}

void pump_stop(void) {
    pthread_mutex_lock(&lifecycle);
    if (session) {
        atomic_store(&running, false);
        pthread_join(worker, NULL);
        close(tunnel);
        tunnel = -1;
        cn_tun_close(&session);
    }
    pthread_mutex_unlock(&lifecycle);
}
