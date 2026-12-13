#include "kira_fast_lpc.h"

#include <string.h>

#define KIRA_HPC_RING_MAX_CAP 64u

typedef struct {
    uint32_t port_id;
    int32_t  status;
    uint32_t bytes_transferred;
    uint32_t seq;
} kira_hpc_cqe_t;

typedef struct {
    uint32_t       capacity;
    uint32_t       mask;
    uint32_t       head;
    uint32_t       tail;
    uint64_t       overflow_drops;
    kira_hpc_cqe_t entries[KIRA_HPC_RING_MAX_CAP];
} kira_hpc_ring_t;

static bool kira_hpc_is_pow2(uint32_t cap) {
    return (cap != 0u) && (cap <= KIRA_HPC_RING_MAX_CAP) && ((cap & (cap - 1u)) == 0u);
}

static kira_lpc_err_t kira_hpc_ring_init(kira_hpc_ring_t *r, uint32_t capacity) {
    if (r == NULL || !kira_hpc_is_pow2(capacity)) {
        return KIRA_LPC_ERR_INVALID;
    }
    memset(r, 0, sizeof(*r));
    r->capacity = capacity;
    r->mask = capacity - 1u;
    return KIRA_LPC_OK;
}

static uint32_t kira_hpc_ring_occupancy(const kira_hpc_ring_t *r) {
    if (r == NULL || !kira_hpc_is_pow2(r->capacity)) {
        return 0u;
    }
    return (uint32_t)(r->head - r->tail);
}

static kira_lpc_err_t kira_hpc_ring_push(kira_hpc_ring_t *r, const kira_hpc_cqe_t *cqe) {
    if (r == NULL || cqe == NULL || !kira_hpc_is_pow2(r->capacity)) {
        return KIRA_LPC_ERR_INVALID;
    }
    if ((uint32_t)(r->head - r->tail) >= r->capacity) {
        r->overflow_drops++;
        return KIRA_LPC_ERR_FULL;
    }
    r->entries[r->head & r->mask] = *cqe;
    r->head++;
    return KIRA_LPC_OK;
}

static kira_lpc_err_t kira_hpc_ring_pop(kira_hpc_ring_t *r, kira_hpc_cqe_t *out) {
    if (r == NULL || out == NULL || !kira_hpc_is_pow2(r->capacity)) {
        return KIRA_LPC_ERR_INVALID;
    }
    if ((uint32_t)(r->head - r->tail) == 0u) {
        return KIRA_LPC_ERR_NOT_FOUND;
    }
    *out = r->entries[r->tail & r->mask];
    r->tail++;
    return KIRA_LPC_OK;
}

static kira_lpc_peer_t *find_peer(kira_lpc_broker_t *b, uint32_t port_id) {
    for (uint32_t i = 0u; i < KIRA_LPC_MAX_PEERS; ++i) {
        if (b->peers[i].active && b->peers[i].port_id == port_id) {
            return &b->peers[i];
        }
    }
    return NULL;
}

static kira_lpc_err_t kira_hpc_dispatch_completion(kira_lpc_broker_t *b,
                                                   kira_hpc_ring_t *r,
                                                   uint32_t port_id,
                                                   int32_t status,
                                                   uint32_t bytes_transferred) {
    if (b == NULL || r == NULL || port_id == 0u) {
        return KIRA_LPC_ERR_INVALID;
    }
    if (find_peer(b, port_id) == NULL) {
        return KIRA_LPC_ERR_NOT_FOUND;
    }
    kira_hpc_cqe_t cqe;
    cqe.port_id = port_id;
    cqe.status = status;
    cqe.bytes_transferred = bytes_transferred;
    cqe.seq = r->head;
    return kira_hpc_ring_push(r, &cqe);
}

void kira_lpc_init(kira_lpc_broker_t *b) {
    if (b == NULL) {
        return;
    }
    memset(b, 0, sizeof(*b));
}

kira_lpc_err_t kira_lpc_connect(kira_lpc_broker_t *b,
                                uint32_t port_id,
                                uint32_t peer_uid,
                                int32_t peer_pid) {
    if (b == NULL || port_id == 0u || peer_pid <= 0) {
        return KIRA_LPC_ERR_INVALID;
    }
    if (find_peer(b, port_id) != NULL) {
        return KIRA_LPC_ERR_INVALID;
    }
    for (uint32_t i = 0u; i < KIRA_LPC_MAX_PEERS; ++i) {
        if (!b->peers[i].active) {
            memset(&b->peers[i], 0, sizeof(b->peers[i]));
            b->peers[i].port_id = port_id;
            b->peers[i].peer_uid = peer_uid;
            b->peers[i].peer_pid = peer_pid;
            b->peers[i].active = true;
            b->active_peers++;
            return KIRA_LPC_OK;
        }
    }
    return KIRA_LPC_ERR_FULL;
}

kira_lpc_err_t kira_lpc_send_inline(kira_lpc_broker_t *b,
                                    uint32_t port_id,
                                    uint32_t caller_uid,
                                    size_t payload_len) {
    if (b == NULL || port_id == 0u) {
        return KIRA_LPC_ERR_INVALID;
    }
    kira_lpc_peer_t *p = find_peer(b, port_id);
    if (p == NULL) {
        return KIRA_LPC_ERR_NOT_FOUND;
    }
    if (p->peer_uid != caller_uid) {
        return KIRA_LPC_ERR_CRED_MISMATCH;
    }
    if (payload_len == 0u || payload_len > KIRA_LPC_INLINE_MAX) {
        return KIRA_LPC_ERR_PAYLOAD_TOO_BIG;
    }
    p->msgs_inline++;
    return KIRA_LPC_OK;
}

kira_lpc_err_t kira_lpc_send_section(kira_lpc_broker_t *b,
                                     uint32_t port_id,
                                     uint32_t caller_uid,
                                     uint32_t memfd_seals) {
    if (b == NULL || port_id == 0u) {
        return KIRA_LPC_ERR_INVALID;
    }
    kira_lpc_peer_t *p = find_peer(b, port_id);
    if (p == NULL) {
        return KIRA_LPC_ERR_NOT_FOUND;
    }
    if (p->peer_uid != caller_uid) {
        return KIRA_LPC_ERR_CRED_MISMATCH;
    }
    if ((memfd_seals & KIRA_LPC_SEAL_REQUIRED) != KIRA_LPC_SEAL_REQUIRED) {
        b->rejected_seal++;
        return KIRA_LPC_ERR_UNSEALED_MEMFD;
    }
    if (p->inflight_fds >= KIRA_LPC_MAX_INFLIGHT_FDS) {
        b->rejected_quota++;
        return KIRA_LPC_ERR_QUOTA_EXCEEDED;
    }
    p->inflight_fds++;
    p->msgs_section++;
    return KIRA_LPC_OK;
}

kira_lpc_err_t kira_lpc_release_section(kira_lpc_broker_t *b,
                                        uint32_t port_id) {
    if (b == NULL || port_id == 0u) {
        return KIRA_LPC_ERR_INVALID;
    }
    kira_lpc_peer_t *p = find_peer(b, port_id);
    if (p == NULL) {
        return KIRA_LPC_ERR_NOT_FOUND;
    }
    if (p->inflight_fds > 0u) {
        p->inflight_fds--;
    }
    return KIRA_LPC_OK;
}

kira_lpc_err_t kira_lpc_disconnect_hup(kira_lpc_broker_t *b,
                                       uint32_t port_id) {
    if (b == NULL || port_id == 0u) {
        return KIRA_LPC_ERR_INVALID;
    }
    kira_lpc_peer_t *p = find_peer(b, port_id);
    if (p == NULL) {
        return KIRA_LPC_ERR_NOT_FOUND;
    }
    memset(p, 0, sizeof(*p));
    if (b->active_peers > 0u) {
        b->active_peers--;
    }
    return KIRA_LPC_OK;
}

int kira_fast_lpc_selftest(void) {
    kira_lpc_broker_t b;
    kira_lpc_init(&b);
    if (kira_lpc_connect(&b, 100u, 1000u, 4242) != KIRA_LPC_OK) {
        return -1;
    }
    if (kira_lpc_send_inline(&b, 100u, 9999u, 64u) != KIRA_LPC_ERR_CRED_MISMATCH) {
        return -2;
    }
    if (kira_lpc_send_inline(&b, 100u, 1000u, 512u) != KIRA_LPC_ERR_PAYLOAD_TOO_BIG) {
        return -3;
    }
    if (kira_lpc_send_inline(&b, 100u, 1000u, 128u) != KIRA_LPC_OK) {
        return -4;
    }
    if (kira_lpc_send_section(&b, 100u, 1000u, 0x03u) != KIRA_LPC_ERR_UNSEALED_MEMFD) {
        return -5;
    }
    for (uint32_t i = 0u; i < KIRA_LPC_MAX_INFLIGHT_FDS; ++i) {
        if (kira_lpc_send_section(&b, 100u, 1000u, KIRA_LPC_SEAL_REQUIRED) != KIRA_LPC_OK) {
            return -6;
        }
    }
    if (kira_lpc_send_section(&b, 100u, 1000u, KIRA_LPC_SEAL_REQUIRED) != KIRA_LPC_ERR_QUOTA_EXCEEDED) {
        return -7;
    }

    kira_hpc_ring_t ring;
    if (kira_hpc_ring_init(&ring, 0u) != KIRA_LPC_ERR_INVALID ||
        kira_hpc_ring_init(&ring, 3u) != KIRA_LPC_ERR_INVALID ||
        kira_hpc_ring_init(&ring, KIRA_HPC_RING_MAX_CAP * 2u) != KIRA_LPC_ERR_INVALID) {
        return -9;
    }
    if (kira_hpc_ring_init(&ring, 4u) != KIRA_LPC_OK) {
        return -10;
    }
    for (uint32_t i = 0u; i < 4u; ++i) {
        if (kira_hpc_dispatch_completion(&b, &ring, 100u, 0, 64u + i) != KIRA_LPC_OK) {
            return -11;
        }
    }
    if (kira_hpc_ring_occupancy(&ring) != 4u) {
        return -12;
    }
    if (kira_hpc_dispatch_completion(&b, &ring, 100u, 0, 128u) != KIRA_LPC_ERR_FULL ||
        ring.overflow_drops != 1u) {
        return -13;
    }
    kira_hpc_cqe_t cqe;
    for (uint32_t i = 0u; i < 4u; ++i) {
        if (kira_hpc_ring_pop(&ring, &cqe) != KIRA_LPC_OK ||
            cqe.port_id != 100u ||
            cqe.bytes_transferred != 64u + i) {
            return -14;
        }
    }
    if (kira_hpc_ring_occupancy(&ring) != 0u ||
        kira_hpc_ring_pop(&ring, &cqe) != KIRA_LPC_ERR_NOT_FOUND) {
        return -15;
    }

    ring.head = UINT32_MAX - 1u;
    ring.tail = UINT32_MAX - 1u;
    for (uint32_t i = 0u; i < 3u; ++i) {
        if (kira_hpc_dispatch_completion(&b, &ring, 100u, 0, 256u + i) != KIRA_LPC_OK) {
            return -16;
        }
    }
    if (kira_hpc_ring_occupancy(&ring) != 3u) {
        return -17;
    }
    for (uint32_t i = 0u; i < 3u; ++i) {
        if (kira_hpc_ring_pop(&ring, &cqe) != KIRA_LPC_OK ||
            cqe.bytes_transferred != 256u + i) {
            return -18;
        }
    }
    if (kira_hpc_ring_occupancy(&ring) != 0u) {
        return -19;
    }

    if (kira_lpc_disconnect_hup(&b, 100u) != KIRA_LPC_OK || b.active_peers != 0u) {
        return -8;
    }
    return 0;
}
