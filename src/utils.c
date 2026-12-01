/*
 * Copyright (c) 2023-2026 Joris Vink <joris@sanctorum.se>
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

#include <sys/types.h>
#include <sys/socket.h>
#include <sys/shm.h>
#include <sys/ioctl.h>
#include <sys/un.h>

#include <arpa/inet.h>

#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>

#include "sanctum.h"

/* The window in seconds for logging rejected offers. */
#define OFFER_REJECT_LOG_WINDOW		5

static void			utils_offer_rejected(u_int32_t *);

/* The last time we logged an offer rejection log. */
static u_int64_t		last_reject_log = 0;

/* Number of offers we rejected due to timestamp issues. */
static u_int32_t		offers_time_rejected = 0;

/* Number of offers we rejected due to integrity failures. */
static u_int32_t		offers_integrity_rejected = 0;

/*
 * Log a message to either stdout or sanctum_log, prio is sanctum_log level.
 */
void
sanctum_log(int prio, const char *fmt, ...)
{
	va_list		args;

	PRECOND(prio >= 0);
	PRECOND(fmt != NULL);

	va_start(args, fmt);
	sanctum_logv(prio, fmt, args);
	va_end(args);
}

/*
 * Log a message to either stdout or sanctum_log, prio is sanctum_log level.
 */
void
sanctum_logv(int prio, const char *fmt, va_list args)
{
	struct timespec		ts;
	struct tm		*t;
	struct sanctum_proc	*proc;
	char			tbuf[32];

	PRECOND(prio >= 0);
	PRECOND(fmt != NULL);

	if (sanctum->flags & SANCTUM_FLAG_DAEMONIZED) {
		vsyslog(prio, fmt, args);
	} else {
		(void)clock_gettime(CLOCK_REALTIME, &ts);
		t = gmtime(&ts.tv_sec);

		if (strftime(tbuf, sizeof(tbuf), "%Y-%m-%d %H:%M:%S", t) > 0) {
			printf("\33[2;37m%s.%03ldZ\33[m ",
			    tbuf, ts.tv_nsec / 1000000);
		}

		switch (prio) {
		case LOG_INFO:
			printf("\33[32m  INFO\33[m ");
			break;
		case LOG_NOTICE:
			printf("\33[33mNOTICE\33[m ");
			break;
		case LOG_ERR:
			printf("\33[31m ERROR\33[m ");
			break;
		default:
			printf("%d ", prio);
			break;
		}

		printf("[\33[2;36m");
		if ((proc = sanctum_process()) != NULL)
			printf("%s", proc->name);
		else
			printf("guardian");
		printf("\33[m]: ");

		switch (prio) {
		case LOG_NOTICE:
			printf("\33[33m");
			break;
		case LOG_ERR:
			printf("\33[31m");
			break;
		}

		vprintf(fmt, args);
		printf("\n");
		fflush(stdout);

		printf("\33[m");
	}
}

/*
 * Update the address of the peer if it does not match with the
 * one from the packet.
 *
 * If we're using a cathedral, do not allow a swap back to the cathedral
 * until the required time has passed.
 *
 * This MUST ONLY be called AFTER integrity has been verified.
 */
void
sanctum_peer_update(u_int32_t ip, u_int16_t port)
{
	struct in_addr		in;
	u_int32_t		local;
	u_int64_t		now, next;

	local = sanctum_atomic_read(&shared->local_ip);
	if (local == ip)
		return;

	if (sanctum->flags & SANCTUM_FLAG_CATHEDRAL_ACTIVE) {
		now = sanctum_atomic_read(&shared->uptime);
		next = sanctum_atomic_read(&shared->peer_update);

		if (ip == shared->cathedral.sin_addr.s_addr) {
			if (next != 0 && now < next)
				return;
			sanctum_atomic_write(&shared->peer_update, 0);
		} else {
			sanctum_atomic_write(&shared->peer_update, now + 10);
		}
	}

	if (ip != shared->peer_ip || port != shared->peer_port) {
		in.s_addr = ip;
		sanctum_log(LOG_NOTICE, "peer address change (new=%s:%u)",
		    inet_ntoa(in), ntohs(port));

		sanctum_atomic_write(&shared->peer_ip, ip);
		sanctum_atomic_write(&shared->peer_port, port);
		sanctum_atomic_write(&shared->mtu_start, 1);
	}
}

/*
 * Erase the given SA contexts if the key state says we have to erase.
 */
int
sanctum_key_erase(const char *s, struct sanctum_key *key,
    struct sanctum_sa *active, struct sanctum_sa *pending)
{
	PRECOND(s != NULL);
	PRECOND(key != NULL);
	PRECOND(active != NULL);
	/* pending may be NULL */

	if (!sanctum_atomic_cas_simple(&key->state,
	    SANCTUM_KEY_ERASE, SANCTUM_KEY_INSTALLING))
		return (-1);

	sanctum_log(LOG_NOTICE,
	    "%s SA erased (spi=0x%08x)", s, active->spi);
	sanctum_sa_clear(active);

	if (pending != NULL && pending->spi != 0) {
		sanctum_log(LOG_NOTICE,
		    "%s SA erased (spi=0x%08x)", s, pending->spi);
		sanctum_sa_clear(pending);
	}

	if (!sanctum_atomic_cas_simple(&key->state,
	    SANCTUM_KEY_INSTALLING, SANCTUM_KEY_EMPTY))
		fatal("failed to swap key state to empty");

	return (0);
}

/*
 * Install the key pending under the given `key` data structure into
 * the SA context `sa`.
 *
 * This is called from the bless or confess processes only.
 */
int
sanctum_key_install(struct sanctum_key *key, struct sanctum_sa *sa)
{
	struct sanctum_proc	*proc;

	PRECOND(key != NULL);
	PRECOND(sa != NULL);

	proc = sanctum_process();
	VERIFY(proc->type == SANCTUM_PROC_BLESS ||
	    proc->type == SANCTUM_PROC_CONFESS);

	if (sanctum_atomic_read(&key->state) != SANCTUM_KEY_PENDING)
		return (-1);

	if (!sanctum_atomic_cas_simple(&key->state,
	    SANCTUM_KEY_PENDING, SANCTUM_KEY_INSTALLING))
		fatal("failed to swap key state to installing");

	if (sa->cipher != NULL)
		sanctum_cipher_cleanup(sa->cipher);

	sa->cipher = sanctum_cipher_setup(key);
	nyfe_mem_zero(key->key, sizeof(key->key));

	sa->seqnr = 1;
	sa->pending = 1;
	sa->spi = sanctum_atomic_read(&key->spi);
	sa->salt = sanctum_atomic_read(&key->salt);
	sa->age = sanctum_atomic_read(&shared->uptime);

	if (!sanctum_atomic_cas_simple(&key->state,
	    SANCTUM_KEY_INSTALLING, SANCTUM_KEY_EMPTY))
		fatal("failed to swap key state to empty");

	return (0);
}

/*
 * Clear the entire given SA state, wiping its internal keys etc.
 */
void
sanctum_sa_clear(struct sanctum_sa *sa)
{
	PRECOND(sa != NULL);

	if (sa->cipher != NULL)
		sanctum_cipher_cleanup(sa->cipher);

	nyfe_mem_zero(sa, sizeof(*sa));
}

/*
 * Install a shroud key into the given sanctum shroud data structure.
 * This should only be called by the chapel process.
 */
void
sanctum_shroud_install(struct sanctum_shroud *shroud, u_int8_t *key, size_t len)
{
	struct sanctum_proc	*proc;

	PRECOND(shroud != NULL);
	PRECOND(key != NULL);
	PRECOND(len == SANCTUM_KEY_LENGTH);

	proc = sanctum_process();
	VERIFY(proc->type == SANCTUM_PROC_CHAPEL);

	while (sanctum_atomic_read(&shroud->state) != SANCTUM_KEY_EMPTY)
		sanctum_cpu_pause();

	if (!sanctum_atomic_cas_simple(&shroud->state,
	    SANCTUM_KEY_EMPTY, SANCTUM_KEY_GENERATING))
		fatal("failed to swap shroud state to generating");

	nyfe_memcpy(shroud->key, key, len);

	if (!sanctum_atomic_cas_simple(&shroud->state,
	    SANCTUM_KEY_GENERATING, SANCTUM_KEY_PENDING))
		fatal("failed to swap key state to pending");
}

/*
 * Copy the shroud data from src to dst, erasing the key in src once
 * the copy has occurred. This should only be called from the purgatory-rx
 * or purgatory-tx processes.
 */
int
sanctum_shroud_copy(struct sanctum_shroud *src, struct sanctum_shroud *dst)
{
	struct sanctum_proc	*proc;

	PRECOND(src != NULL);
	PRECOND(dst != NULL);

	proc = sanctum_process();
	VERIFY(proc->type == SANCTUM_PROC_PURGATORY_RX ||
	    proc->type == SANCTUM_PROC_PURGATORY_TX);

	if (sanctum_atomic_read(&src->state) != SANCTUM_KEY_PENDING)
		return (-1);

	if (!sanctum_atomic_cas_simple(&src->state,
	    SANCTUM_KEY_PENDING, SANCTUM_KEY_INSTALLING))
		fatal("failed to swap shroud state from pending to installing");

	dst->valid = 1;

	nyfe_memcpy(dst->key, src->key, sizeof(src->key));
	nyfe_mem_zero(src->key, sizeof(src->key));

	if (!sanctum_atomic_cas_simple(&src->state,
	    SANCTUM_KEY_INSTALLING, SANCTUM_KEY_EMPTY))
		fatal("failed to swap shroud state from installing to empty");

	return (0);
}

/*
 * Reset interface statistics for the given struct.
 */
void
sanctum_stat_clear(struct sanctum_ifstat *ifc)
{
	PRECOND(ifc != NULL);

	sanctum_atomic_write(&ifc->age, 0);
	sanctum_atomic_write(&ifc->spi, 0);
	sanctum_atomic_write(&ifc->pkt, 0);
	sanctum_atomic_write(&ifc->bytes, 0);
}

/*
 * Create a new UNIX socket at the given path, owned by the supplied
 * uid and gid and with the given permissions.
 */
int
sanctum_unix_socket(struct sanctum_sun *cfg, mode_t mode)
{
	struct sockaddr_un	sun;
	int			fd, len, flags;

	PRECOND(cfg != NULL);

	if ((fd = socket(AF_UNIX, SOCK_DGRAM, 0)) == -1)
		fatal("socket: %s", errno_s);

	memset(&sun, 0, sizeof(sun));
	sun.sun_family = AF_UNIX;

	len = snprintf(sun.sun_path, sizeof(sun.sun_path), "%s", cfg->path);
	if (len < 0 || (size_t)len >= sizeof(sun.sun_path))
		fatal("path '%s' didnt fit into sun.sun_path", cfg->path);

	if (unlink(sun.sun_path) == -1 && errno != ENOENT)
		fatal("unlink(%s): %s", sun.sun_path, errno_s);

	if (bind(fd, (const struct sockaddr *)&sun, sizeof(sun)) == -1)
		fatal("bind(%s): %s", sun.sun_path, errno_s);

	if (chown(sun.sun_path, cfg->uid, cfg->gid) == -1)
		fatal("chown(%s): %s", sun.sun_path, errno_s);

	if (chmod(sun.sun_path, mode) == -1)
		fatal("chmod(%s): %s", sun.sun_path, errno_s);

	if ((flags = fcntl(fd, F_GETFL, 0)) == -1)
		fatal("fcntl: %s", errno_s);

	flags |= O_NONBLOCK;

	if (fcntl(fd, F_SETFL, flags) == -1)
		fatal("fcntl: %s", errno_s);

	return (fd);
}

/*
 * Allocate a shared memory segment with the given len as its size.
 * If key is not NULL, the shm key is written to it.
 *
 * The shared memory segment is attached automatically after allocation
 * and returned to the caller.
 *
 * Before returning the segment to the caller, it is marked for deletion
 * so that once the process exits the shared memory goes away.
 */
void *
sanctum_alloc_shared(size_t len)
{
	int		tmp;
	void		*ptr;

	tmp = shmget(IPC_PRIVATE, len, IPC_CREAT | IPC_EXCL | 0600);
	if (tmp == -1)
		fatal("%s: shmget: %s", __func__, errno_s);

	if ((ptr = shmat(tmp, NULL, 0)) == (void *)-1)
		fatal("%s: shmat: %s", __func__, errno_s);

	if (shmctl(tmp, IPC_RMID, NULL) == -1)
		fatal("%s: shmctl: %s", __func__, errno_s);

	return (ptr);
}

/*
 * Detach from a shared memory segment.
 */
void
sanctum_shm_detach(void *ptr)
{
	if (ptr == NULL)
		return;

	if (shmdt(ptr) == -1)
		fatal("failed to detach from %p (%s)", ptr, errno_s);
}

/*
 * Helper to parse an IPv4 address into a struct sockaddr_in its sin_addr.
 */
void
sanctum_inet_addr(void *saddr, const char *ip)
{
	struct sockaddr_in	*sin;

	PRECOND(saddr != NULL);
	PRECOND(ip != NULL);

	sin = saddr;
	memset(sin, 0, sizeof(*sin));

	sin->sin_family = AF_INET;

#if !defined(__linux__)
	sin->sin_len = sizeof(*sin);
#endif

	if (inet_pton(AF_INET, ip, &sin->sin_addr) != 1)
		fatal("'%s' not a valid IPv4 address", ip);
}

/*
 * Helper that takes a netmask in cidr form and stuff it into a sockaddr_in.
 */
void
sanctum_inet_mask(void *saddr, u_int32_t mask)
{
	struct sockaddr_in	*sin;

	PRECOND(saddr != NULL);
	PRECOND(mask <= 32);

	sin = saddr;
	memset(sin, 0, sizeof(*sin));

#if !defined(__linux__)
	sin->sin_len = sizeof(*sin);
#endif

	sin->sin_family = AF_INET;

	if (mask == 0)
		sin->sin_addr.s_addr = 0;
	else
		sin->sin_addr.s_addr = htonl(0xffffffff << (32 - mask));
}

/*
 * Returns the given struct sockaddr_in as a human string in ip:port format.
 */
const char *
sanctum_inet_string(struct sockaddr_in *sin)
{
	int		len;
	static char	buf[48];

	PRECOND(sin != NULL);

	len = snprintf(buf, sizeof(buf), "%s:%u",
	    inet_ntoa(sin->sin_addr), be16toh(sin->sin_port));
	if (len < 0 || (size_t)len >= sizeof(buf))
		fatal("snprintf on inet addr failed");

	return (buf);
}

/*
 * Open the given path as read-only and return the fd for it, or -1.
 */
int
sanctum_file_open(const char *path, struct stat *st)
{
	int		fd;
	struct stat	fst;

	PRECOND(path != NULL);
	/* st is optional */

	if ((fd = open(path, O_RDONLY | O_NOFOLLOW)) == -1) {
		sanctum_log(LOG_NOTICE,
		    "failed to open '%s': %s", path, errno_s);
		return (-1);
	}

	if (fstat(fd, &fst) == -1) {
		sanctum_log(LOG_NOTICE,
		    "failed to fstat '%s': %s", path, errno_s);
		(void)close(fd);
		return (-1);
	}

	if (!S_ISREG(fst.st_mode)) {
		sanctum_log(LOG_NOTICE,
		    "'%s': not a regular file", path);
		(void)close(fd);
		return (-1);
	}

	if (st != NULL)
		memcpy(st, &fst, sizeof(fst));

	return (fd);
}

/*
 * Derive a base key from the given secret for a specified purpose.
 *
 * Essentially doing this:
 *	secret = load_from_file()
 *
 *	if flock_src <= flock_dst:
 *		flock_a = flock_src
 *		flock_b = flock_dst
 *	else:
 *		flock_a = flock_dst
 *		flock_b = flock_src
 *
 *	x = len(flock_a) || flock_a || len(flock_b) || flock_b
 *	K = KMAC256(secret, label_for_purpose, x), 256-bit
 *
 * The flock is the configured cathedral flock-id if a cathedral is in use
 * (or we are the cathedral), otherwise it is 0. This is done to separate
 * base key derivation between different flock domains.
 */
int
sanctum_base_key(const char *path, u_int64_t flock_src, u_int64_t flock_dst,
    u_int32_t purpose, void *out, size_t len)
{
	int				fd;
	struct nyfe_kmac256		kdf;
	u_int8_t			flen;
	const char			*label;
	u_int8_t			secret[SANCTUM_KEY_LENGTH];

	PRECOND(path != NULL);
	PRECOND(out != NULL);
	PRECOND(len == SANCTUM_KEY_LENGTH);

	switch (purpose) {
	case SANCTUM_KDF_PURPOSE_PEER_OFFER:
		label = SANCTUM_PEER_OFFER_KDF_LABEL;
		break;
	case SANCTUM_KDF_PURPOSE_CATHEDRAL_OFFER:
		label = SANCTUM_CATHEDRAL_OFFER_KDF_LABEL;
		break;
	case SANCTUM_KDF_PURPOSE_SHROUD_CATHEDRAL:
		label = SANCTUM_CATHEDRAL_SHROUD_KEY_KDF_LABEL;
		break;
	case SANCTUM_KDF_PURPOSE_TRAFFIC_RX:
		label = SANCTUM_KEY_TRAFFIC_RX_KDF_LABEL;
		break;
	case SANCTUM_KDF_PURPOSE_TRAFFIC_TX:
		label = SANCTUM_KEY_TRAFFIC_TX_KDF_LABEL;
		break;
	case SANCTUM_KDF_PURPOSE_KEK_UNWRAP:
		label = SANCTUM_KEY_KEK_UNWRAP_KDF_LABEL;
		break;
	case SANCTUM_KDF_PURPOSE_SHROUD_PEER:
		label = SANCTUM_SHROUD_KEY_KDF_LABEL;
		break;
	default:
		fatal("unknown purpose %u", purpose);
	}

	if ((fd = sanctum_file_open(path, NULL)) == -1)
		return (-1);

	nyfe_zeroize_register(secret, sizeof(secret));

	if (nyfe_file_read(fd, secret, sizeof(secret)) != sizeof(secret)) {
		(void)close(fd);
		nyfe_zeroize(secret, sizeof(secret));
		sanctum_log(LOG_NOTICE,
		    "failed to read all data from '%s', will try again", path);
		return (-1);
	}

	(void)close(fd);

	flen = sizeof(flock_src);
	nyfe_zeroize_register(&kdf, sizeof(kdf));
	nyfe_kmac256_init(&kdf, secret, sizeof(secret), label, strlen(label));

	if (flock_src <= flock_dst) {
		flock_src = htobe64(flock_src);
		flock_dst = htobe64(flock_dst);
		nyfe_kmac256_update(&kdf, &flen, sizeof(flen));
		nyfe_kmac256_update(&kdf, &flock_src, sizeof(flock_src));
		nyfe_kmac256_update(&kdf, &flen, sizeof(flen));
		nyfe_kmac256_update(&kdf, &flock_dst, sizeof(flock_dst));
	} else {
		flock_src = htobe64(flock_src);
		flock_dst = htobe64(flock_dst);
		nyfe_kmac256_update(&kdf, &flen, sizeof(flen));
		nyfe_kmac256_update(&kdf, &flock_dst, sizeof(flock_dst));
		nyfe_kmac256_update(&kdf, &flen, sizeof(flen));
		nyfe_kmac256_update(&kdf, &flock_src, sizeof(flock_src));
	}

	nyfe_kmac256_final(&kdf, out, len);

	nyfe_zeroize(&kdf, sizeof(kdf));
	nyfe_zeroize(secret, sizeof(secret));

	return (0);
}

/*
 * Derive a symmetrical key from the given seed, and the given secret
 * for the purpose of encrypting an offer that will be sent to a peer
 * or a cathedral.
 */
int
sanctum_offer_kdf(const char *path, const char *label,
    struct sanctum_key *key, void *seed, size_t seed_len,
    u_int64_t flock_a, u_int64_t flock_b)
{
	struct nyfe_kmac256		kdf;
	u_int8_t			len;
	int				purpose;
	u_int8_t			secret[SANCTUM_KEY_LENGTH];

	PRECOND(path != NULL);
	PRECOND(label != NULL);
	PRECOND(key != NULL);
	PRECOND(seed != NULL);
	PRECOND(seed_len == 64);

	nyfe_zeroize_register(&kdf, sizeof(kdf));
	nyfe_zeroize_register(secret, sizeof(secret));

	if (!strcmp(label, SANCTUM_CATHEDRAL_KDF_LABEL)) {
		purpose = SANCTUM_KDF_PURPOSE_CATHEDRAL_OFFER;
	} else {
		purpose = SANCTUM_KDF_PURPOSE_PEER_OFFER;
	}

	if (sanctum_base_key(path, flock_a, flock_b,
	    purpose, secret, sizeof(secret)) == -1) {
		nyfe_zeroize(&kdf, sizeof(kdf));
		nyfe_zeroize(secret, sizeof(secret));
		return (-1);
	}

	len = seed_len;

	nyfe_kmac256_init(&kdf, secret, sizeof(secret), label, strlen(label));
	nyfe_kmac256_update(&kdf, &len, sizeof(len));
	nyfe_kmac256_update(&kdf, seed, seed_len);
	nyfe_kmac256_final(&kdf, key->key, sizeof(key->key));

	nyfe_zeroize(&kdf, sizeof(kdf));
	nyfe_zeroize(secret, sizeof(secret));

	return (0);
}

/*
 * Derive a new traffic key based on our shared secret, the derived secret
 * from the ecdh exchange and the direction-specific derived secret from
 * the ML-KEM-1024 exchange.
 *
 * IKM = len(ecdh_ss) || ecdh_ss || len(mlkem1024_ss) || mlkem1024_ss ||
 *       len(local.pub) || local.pub || len(offer.pub) || offer.pub ||
 *       len(random) || random
 *
 * OKM = KMAC256(traffic_key, SANCTUM_TRAFFIC_KDF_LABEL, IKM)
 *
 * This is ONLY used for tunnel mode traffic, pilgrim/shrine mode work
 * in a very different way as those are only one-directional.
 */
int
sanctum_traffic_kdf(struct sanctum_kex *kex, u_int8_t *okm, size_t okm_len)
{
	struct nyfe_kmac256		kdf;
	u_int8_t			len;
	u_int8_t			ecdh[SANCTUM_KEY_LENGTH];
	u_int8_t			secret[SANCTUM_KEY_LENGTH];

	PRECOND(kex != NULL);
	PRECOND(okm != NULL);
	PRECOND(okm_len == SANCTUM_KEY_LENGTH);
	PRECOND(sanctum->secret != NULL);
	PRECOND(sanctum->mode == SANCTUM_MODE_TUNNEL);

	nyfe_zeroize_register(ecdh, sizeof(ecdh));

	if (sanctum_asymmetry_derive(kex, ecdh, sizeof(ecdh)) == -1) {
		nyfe_zeroize(ecdh, sizeof(ecdh));
		sanctum_log(LOG_NOTICE,
		    "failed to calculate ecdh shared secret");
		return (-1);
	}

	nyfe_zeroize_register(&kdf, sizeof(kdf));
	nyfe_zeroize_register(secret, sizeof(secret));

	if (sanctum_base_key(sanctum->secret,
	    sanctum->cathedral_flock, sanctum->cathedral_flock_dst,
	    kex->purpose, secret, sizeof(secret)) == -1) {
		nyfe_zeroize(ecdh, sizeof(ecdh));
		nyfe_zeroize(&kdf, sizeof(kdf));
		nyfe_zeroize(secret, sizeof(secret));
		return (-1);
	}

	nyfe_kmac256_init(&kdf, secret, sizeof(secret),
	    SANCTUM_TRAFFIC_KDF_LABEL, strlen(SANCTUM_TRAFFIC_KDF_LABEL));

	len = sizeof(ecdh);
	nyfe_kmac256_update(&kdf, &len, sizeof(len));
	nyfe_kmac256_update(&kdf, ecdh, sizeof(ecdh));

	len = sizeof(kex->kem);
	nyfe_kmac256_update(&kdf, &len, sizeof(len));
	nyfe_kmac256_update(&kdf, kex->kem, sizeof(kex->kem));

	len = sizeof(kex->pub1);
	nyfe_kmac256_update(&kdf, &len, sizeof(len));
	nyfe_kmac256_update(&kdf, kex->pub1, sizeof(kex->pub1));

	len = sizeof(kex->pub2);
	nyfe_kmac256_update(&kdf, &len, sizeof(len));
	nyfe_kmac256_update(&kdf, kex->pub2, sizeof(kex->pub2));

	len = sizeof(kex->random);
	nyfe_kmac256_update(&kdf, &len, sizeof(len));
	nyfe_kmac256_update(&kdf, kex->random, sizeof(kex->random));

	nyfe_kmac256_final(&kdf, okm, okm_len);

	nyfe_zeroize(&kdf, sizeof(kdf));
	nyfe_zeroize(ecdh, sizeof(ecdh));
	nyfe_zeroize(secret, sizeof(secret));

	return (0);
}

/*
 * Return a nonce containing a single 0x01 byte to the caller.
 * We use this for key offers, cathedral messages and ambries.
 *
 * This might look scary but this does not lead to (key, nonce) pair re-use
 * under a stream cipher as the keys for these type of messages are uniquely
 * derived per message. Don't blindly copy this idiom unless you know what
 * you are doing.
 */
void
sanctum_offer_nonce(u_int8_t *nonce, size_t nonce_len)
{
	PRECOND(nonce != NULL);
	PRECOND(nonce_len == SANCTUM_NONCE_LENGTH);

	nyfe_mem_zero(nonce, nonce_len);
	nonce[nonce_len - 1] = 0x01;
}

/*
 * Set the initial information for a sanctum_offer inside of the
 * given sanctum packet.
 */
struct sanctum_offer *
sanctum_offer_init(struct sanctum_packet *pkt, u_int32_t spi,
    u_int64_t magic, u_int8_t type)
{
	struct timespec		ts;
	struct sanctum_offer	*op;

	PRECOND(pkt != NULL);
	PRECOND(type == SANCTUM_OFFER_TYPE_KEY ||
	    type == SANCTUM_OFFER_TYPE_AMBRY ||
	    type == SANCTUM_OFFER_TYPE_INFO ||
	    type == SANCTUM_OFFER_TYPE_LITURGY ||
	    type == SANCTUM_OFFER_TYPE_REMEMBRANCE ||
	    type == SANCTUM_OFFER_TYPE_EXCHANGE ||
	    type == SANCTUM_OFFER_TYPE_P2P_INFO);

	op = sanctum_packet_head(pkt);

	op->data.type = type;
	op->hdr.spi = htobe32(spi);
	op->hdr.magic = htobe64(magic);

	sanctum_random_bytes(&op->extra, sizeof(op->extra));
	sanctum_random_bytes(op->hdr.seed, sizeof(op->hdr.seed));
	sanctum_random_bytes(&op->hdr.flock_src, sizeof(op->hdr.flock_src));
	sanctum_random_bytes(&op->hdr.flock_dst, sizeof(op->hdr.flock_dst));

	(void)clock_gettime(CLOCK_REALTIME, &ts);
	op->data.timestamp = htobe64((u_int64_t)ts.tv_sec);

	return (op);
}

/*
 * Encrypt and authenticate a sanctum_offer data structure.
 * Note: does not zeroize the key, this is the caller its responsibility.
 * Note: do not call this with the same key twice, the given key shall
 * be derived using sanctum_offer_kdf() first.
 */
void
sanctum_offer_encrypt(struct sanctum_key *key, struct sanctum_offer *op)
{
	struct sanctum_cipher	cipher;
	u_int8_t		nonce[SANCTUM_NONCE_LENGTH];

	PRECOND(key != NULL);
	PRECOND(op != NULL);

	cipher.ctx = sanctum_cipher_setup(key);

	cipher.aad = &op->hdr;
	cipher.aad_len = sizeof(op->hdr);

	sanctum_offer_nonce(nonce, sizeof(nonce));
	cipher.nonce_len = sizeof(nonce);
	cipher.nonce = nonce;

	cipher.pt = &op->data;
	cipher.ct = &op->data;
	cipher.tag = &op->tag[0];
	cipher.data_len = sizeof(op->data) + sizeof(op->extra);

	sanctum_cipher_encrypt(&cipher);
	sanctum_cipher_cleanup(cipher.ctx);
}

/*
 * Sign the offer using the private key given in path.
 */
int
sanctum_offer_sign(struct sanctum_offer *op)
{
	int		fd;
	u_int8_t	sk[SANCTUM_ED25519_SIGN_SECRET_LENGTH];

	PRECOND(op != NULL);

	VERIFY(sanctum->mode == SANCTUM_MODE_TUNNEL ||
	    sanctum->mode == SANCTUM_MODE_CATHEDRAL ||
	    sanctum->mode == SANCTUM_MODE_LITURGY);

	if (sanctum->mode == SANCTUM_MODE_TUNNEL) {
		VERIFY(op->data.type == SANCTUM_OFFER_TYPE_INFO ||
		    op->data.type == SANCTUM_OFFER_TYPE_LITURGY);
	} else {
		VERIFY(op->data.type == SANCTUM_OFFER_TYPE_AMBRY ||
		    op->data.type == SANCTUM_OFFER_TYPE_INFO ||
		    op->data.type == SANCTUM_OFFER_TYPE_LITURGY ||
		    op->data.type == SANCTUM_OFFER_TYPE_REMEMBRANCE);
	}

	if ((fd = sanctum_file_open(sanctum->cathedral_cosk, NULL)) == -1)
		return (-1);

	nyfe_zeroize_register(sk, sizeof(sk));

	if (nyfe_file_read(fd, sk, sizeof(sk)) != sizeof(sk)) {
		nyfe_zeroize(sk, sizeof(sk));
		sanctum_log(LOG_NOTICE, "failed to read cathedral sign key");
		(void)close(fd);
		return (-1);
	}

	(void)close(fd);

	if (sanctum_signature_create(sk, sizeof(sk), &op->data,
	    sizeof(op->data), op->extra.sig, sizeof(op->extra.sig)) == -1) {
		nyfe_zeroize(sk, sizeof(sk));
		sanctum_log(LOG_NOTICE, "failed to sign cathedral offer");
		return (-1);
	}

	nyfe_zeroize(sk, sizeof(sk));

	return (0);
}

/*
 * Verify an offer its signature against the given public key.
 */
int
sanctum_offer_verify(const char *path, struct sanctum_offer *op)
{
	int		fd;
	u_int8_t	pk[SANCTUM_ED25519_SIGN_PUBLIC_LENGTH];

	PRECOND(path != NULL);

	VERIFY(sanctum->mode == SANCTUM_MODE_TUNNEL ||
	    sanctum->mode == SANCTUM_MODE_CATHEDRAL ||
	    sanctum->mode == SANCTUM_MODE_LITURGY);

	if (sanctum->mode == SANCTUM_MODE_CATHEDRAL) {
		switch (op->data.type) {
		case SANCTUM_OFFER_TYPE_INFO:
		case SANCTUM_OFFER_TYPE_LITURGY:
			break;
		default:
			sanctum_log(LOG_NOTICE,
			    "a peer sent an invalid signed offer (0x%02x)",
			    op->data.type);
			return (-1);
		}
	} else {
		switch (op->data.type) {
		case SANCTUM_OFFER_TYPE_INFO:
		case SANCTUM_OFFER_TYPE_AMBRY:
		case SANCTUM_OFFER_TYPE_LITURGY:
		case SANCTUM_OFFER_TYPE_REMEMBRANCE:
			break;
		default:
			sanctum_log(LOG_NOTICE,
			    "a cathedral sent an invalid signed offer (0x%02x)",
			    op->data.type);
			return (-1);
		}
	}

	if ((fd = sanctum_file_open(path, NULL)) == -1)
		return (-1);

	if (nyfe_file_read(fd, pk, sizeof(pk)) != sizeof(pk)) {
		sanctum_log(LOG_NOTICE, "failed to read public key %s", path);
		(void)close(fd);
		return (-1);
	}

	(void)close(fd);

	if (sanctum_signature_verify(pk, sizeof(pk), &op->data,
	    sizeof(op->data), op->extra.sig, sizeof(op->extra.sig)) == -1)
		return (-1);

	return (0);
}

/*
 * Provide TFC for the offer when tfc is enabled, this hides
 * the fact that this is an offer on the wire.
 *
 * The configuration check will have made sure our tun_mtu is
 * sane and not <= sizeof(offer).
 *
 * The remaining bytes in the packet are filled with random data.
 */
void
sanctum_offer_tfc(struct sanctum_packet *pkt)
{
	u_int8_t	*data;
	size_t		offset;

	PRECOND(pkt != NULL);
	PRECOND(pkt->length == sizeof(struct sanctum_offer));

	if (sanctum->flags & SANCTUM_FLAG_TFC_ENABLED) {
		offset = pkt->length;
		pkt->length = sanctum->tun_mtu +
		    sizeof(struct sanctum_proto_hdr) +
		    sizeof(struct sanctum_proto_tail) +
		    SANCTUM_TAG_LENGTH;
		data = sanctum_packet_head(pkt);
		sanctum_random_bytes(&data[offset], pkt->length - offset);
	}
}

/*
 * Verify and decrypt a sanctum_offer packet.
 * Note: does not zeroize the key, this is the caller its responsibility.
 */
int
sanctum_offer_decrypt(struct sanctum_key *key,
    struct sanctum_offer *op, int valid)
{
	struct timespec		ts;
	struct sanctum_cipher	cipher;
	u_int64_t		timestamp;
	u_int8_t		nonce[SANCTUM_NONCE_LENGTH];

	PRECOND(key != NULL);
	PRECOND(op != NULL);
	PRECOND(valid > 0);

	cipher.ctx = sanctum_cipher_setup(key);

	cipher.aad = &op->hdr;
	cipher.aad_len = sizeof(op->hdr);

	sanctum_offer_nonce(nonce, sizeof(nonce));
	cipher.nonce_len = sizeof(nonce);
	cipher.nonce = nonce;

	cipher.ct = &op->data;
	cipher.pt = &op->data;
	cipher.tag = &op->tag[0];
	cipher.data_len = sizeof(op->data) + sizeof(op->extra);

	if (sanctum_cipher_decrypt(&cipher) == -1) {
		sanctum_cipher_cleanup(cipher.ctx);
		utils_offer_rejected(&offers_integrity_rejected);
		return (-1);
	}

	sanctum_cipher_cleanup(cipher.ctx);

	(void)clock_gettime(CLOCK_REALTIME, &ts);
	timestamp = be64toh(op->data.timestamp);

	if (timestamp < ((u_int64_t)ts.tv_sec - valid) ||
	    timestamp > ((u_int64_t)ts.tv_sec + valid)) {
		utils_offer_rejected(&offers_time_rejected);
		return (-1);
	}

	return (0);
}

/*
 * Install the given key offer to into the given state.
 */
void
sanctum_offer_install(struct sanctum_key *state, struct sanctum_offer *op)
{
	struct sanctum_key_offer	*key;

	PRECOND(state != NULL);
	PRECOND(op != NULL);
	PRECOND(op->data.type == SANCTUM_OFFER_TYPE_KEY);

	key = &op->data.offer.key;

	sanctum_install_key_material(state, op->hdr.spi, key->salt,
	    key->key, sizeof(key->key));
}

/*
 * We received a list of all cathedrals from the one we are currently
 * talking too. We save the list for later if a path for it was
 * configured, otherwise this is just ignored.
 */
void
sanctum_offer_remembrance(struct sanctum_offer *op, u_int64_t now)
{
	struct sanctum_remembrance_offer	*list;
	char					path[1024];
	int					fd, i, len;

	PRECOND(op != NULL);
	PRECOND(op->data.type == SANCTUM_OFFER_TYPE_REMEMBRANCE);

	if (sanctum->cathedral_remembrance == NULL) {
		sanctum_log(LOG_NOTICE,
		    "cathedral sent an unsolicited remembrance");
		return;
	}

	fd = -1;

	len = snprintf(path, sizeof(path), "%s.new",
	    sanctum->cathedral_remembrance);
	if (len < 0 || (size_t)len >= sizeof(path))
		fatal("failed to create tmp remembrance path");

	if (unlink(path) == -1 && errno != ENOENT) {
		sanctum_log(LOG_NOTICE,
		    "failed to remove tmp file %s (%s)", path, errno_s);
	} else {
		if ((fd = open(path,
		    O_CREAT | O_TRUNC | O_WRONLY | O_EXCL, 0400)) == -1) {
			sanctum_log(LOG_NOTICE,
			    "failed to open '%s': %s", path, errno_s);
		}
	}

	sanctum->cathedral_idx = 0;
	list = &op->data.offer.remembrance;

	nyfe_mem_zero(sanctum->cathedrals, sizeof(sanctum->cathedrals));

	for (i = 0; i < SANCTUM_CATHEDRALS_MAX; i++) {
		if (list->ips[i] == 0 || list->ports[i] == 0)
			break;
		sanctum->cathedrals[i].sin_port = list->ports[i];
		sanctum->cathedrals[i].sin_addr.s_addr = list->ips[i];
	}

	if (fd != -1) {
		nyfe_file_write(fd, list->ips, sizeof(list->ips));
		nyfe_file_write(fd, list->ports, sizeof(list->ports));

		if (close(fd) == -1) {
			sanctum_log(LOG_NOTICE, "close() failed on '%s': %s",
			    path, errno_s);
			(void)unlink(path);
		} else {
			if (rename(path,
			    sanctum->cathedral_remembrance) == -1) {
				sanctum_log(LOG_NOTICE,
				    "failed to rename remembrance file: %s",
				    errno_s);
				(void)unlink(path);
			}
		}
	} else {
		sanctum_log(LOG_NOTICE, "remembrance not saved");
	}
}

/*
 * Prune an offer cache of entries that should be expired.
 */
void
sanctum_offer_prune(struct sanctum_offer_cache *cache)
{
	u_int64_t			now;
	struct sanctum_offer_entry	*entry, *next;

	PRECOND(cache != NULL);

	now = sanctum_ms();

	for (entry = LIST_FIRST(cache); entry != NULL; entry = next) {
		next = LIST_NEXT(entry, list);

		if ((now - entry->age) >= SANCTUM_OFFER_CACHE_MAX_AGE) {
			LIST_REMOVE(entry, list);
			free(entry);
		}
	}
}

/*
 * Recall if the given offer has been seen before from a cached list.
 */
int
sanctum_offer_recall(struct sanctum_offer_cache *cache,
    struct sanctum_offer *op, int nat)
{
	struct sanctum_offer_entry	*entry;

	PRECOND(cache != NULL);
	PRECOND(op != NULL);
	PRECOND(nat == 0 || nat == 1);

	LIST_FOREACH(entry, cache, list) {
		if (entry->nat == nat &&
		    !memcmp(op->extra.sig, entry->sig, sizeof(entry->sig)))
			return (-1);
	}

	return (0);
}

/*
 * Record an offer that we just received in the given offer cache.
 */
void
sanctum_offer_record(struct sanctum_offer_cache *cache,
    struct sanctum_offer *op, int nat)
{
	struct sanctum_offer_entry	*entry;

	PRECOND(cache != NULL);
	PRECOND(op != NULL);
	PRECOND(nat == 0 || nat == 1);

	if ((entry = calloc(1, sizeof(*entry))) == NULL)
		fatal("calloc: failed to allocate offer entry");

	entry->nat = nat;
	entry->age = sanctum_ms();
	memcpy(entry->sig, op->extra.sig, sizeof(op->extra.sig));

	LIST_INSERT_HEAD(cache, entry, list);
}

/*
 * Calculate a shroud key using the given secret and other information.
 */
int
sanctum_shroud_key(const char *path, int purpose, u_int8_t *out, size_t len)
{
	int		ret;
	u_int64_t	flock_src, flock_dst;

	PRECOND(path != NULL);
	PRECOND(purpose == SANCTUM_KDF_PURPOSE_SHROUD_CATHEDRAL ||
	    purpose == SANCTUM_KDF_PURPOSE_SHROUD_PEER);
	PRECOND(out != NULL);
	PRECOND(len == SANCTUM_KEY_LENGTH);
	VERIFY(sanctum->mode != SANCTUM_MODE_CATHEDRAL);

	flock_src = sanctum->cathedral_flock;
	flock_dst = sanctum->cathedral_flock_dst;

	if (purpose == SANCTUM_KDF_PURPOSE_SHROUD_CATHEDRAL) {
		flock_src &= ~SANCTUM_FLOCK_DOMAIN_MASK;
		flock_dst &= ~SANCTUM_FLOCK_DOMAIN_MASK;
	}

	ret = sanctum_base_key(path, flock_src, flock_dst, purpose, out, len);

	return (ret);
}

/*
 * Calculate a base shroud identity based on the given parameters.
 */
void
sanctum_shroud_identity_base(u_int64_t flock_src, u_int64_t flock_dst,
    u_int32_t id, u_int8_t *p, size_t len)
{
	struct nyfe_kmac256	kmac;
	u_int8_t		in_len;
	u_int64_t		flock_a, flock_b;
	char			zeroes[SANCTUM_KEY_LENGTH];

	PRECOND(p != NULL);
	PRECOND(len == SANCTUM_SHROUD_ID_LENGTH);

	nyfe_mem_zero(zeroes, sizeof(zeroes));
	nyfe_zeroize_register(&kmac, sizeof(kmac));

	flock_src &= ~SANCTUM_FLOCK_DOMAIN_MASK;
	flock_dst &= ~SANCTUM_FLOCK_DOMAIN_MASK;

	if (flock_src < flock_dst) {
		flock_a = htobe64(flock_src);
		flock_b = htobe64(flock_dst);
	} else {
		flock_a = htobe64(flock_dst);
		flock_b = htobe64(flock_src);
	}

	nyfe_kmac256_init(&kmac, zeroes, sizeof(zeroes),
	    SANCTUM_SHROUD_IDENTITY_BASE_KDF_LABEL,
	    sizeof(SANCTUM_SHROUD_IDENTITY_BASE_KDF_LABEL) - 1);

	id = htobe32(id);

	in_len = 8;
	nyfe_kmac256_update(&kmac, &in_len, sizeof(in_len));
	nyfe_kmac256_update(&kmac, &flock_a, sizeof(flock_a));
	nyfe_kmac256_update(&kmac, &in_len, sizeof(in_len));
	nyfe_kmac256_update(&kmac, &flock_b, sizeof(flock_b));

	in_len = 4;
	nyfe_kmac256_update(&kmac, &in_len, sizeof(in_len));
	nyfe_kmac256_update(&kmac, &id, sizeof(id));

	nyfe_kmac256_final(&kmac, p, len);
	nyfe_zeroize(&kmac, sizeof(kmac));
}

/*
 * Derive a shroud identity from the given base ID and seed.
 */
void
sanctum_shroud_identity(const u_int8_t *base, size_t blen,
    const u_int8_t *seed, size_t slen, u_int8_t *p, size_t len)
{
	struct nyfe_kmac256	kmac;

	PRECOND(base != NULL);
	PRECOND(blen == SANCTUM_SHROUD_ID_LENGTH);
	PRECOND(seed != NULL);
	PRECOND(slen == SANCTUM_SHROUD_SEED_LENGTH);
	PRECOND(p != NULL);
	PRECOND(len == SANCTUM_SHROUD_ID_LENGTH);

	nyfe_zeroize_register(&kmac, sizeof(kmac));

	nyfe_kmac256_init(&kmac, base, blen, SANCTUM_SHROUD_IDENTITY_KDF_LABEL,
	    sizeof(SANCTUM_SHROUD_IDENTITY_KDF_LABEL) - 1);
	nyfe_kmac256_update(&kmac, seed, slen);
	nyfe_kmac256_final(&kmac, p, len);
	nyfe_zeroize(&kmac, sizeof(kmac));
}

/*
 * Install the given spi, salt and key into the given state.
 */
void
sanctum_install_key_material(struct sanctum_key *state, u_int32_t spi,
    u_int32_t salt, const void *key, size_t len)
{
	PRECOND(state != NULL);
	PRECOND(spi > 0);
	PRECOND(key != NULL);
	PRECOND(len == SANCTUM_KEY_LENGTH);

	while (sanctum_atomic_read(&state->state) != SANCTUM_KEY_EMPTY)
		sanctum_cpu_pause();

	if (!sanctum_atomic_cas_simple(&state->state,
	    SANCTUM_KEY_EMPTY, SANCTUM_KEY_GENERATING))
		fatal("failed to swap key state to generating");

	nyfe_memcpy(state->key, key, len);
	sanctum_atomic_write(&state->spi, spi);
	sanctum_atomic_write(&state->salt, salt);

	if (!sanctum_atomic_cas_simple(&state->state,
	    SANCTUM_KEY_GENERATING, SANCTUM_KEY_PENDING))
		fatal("failed to swap key state to pending");
}

/*
 * Bind a socket to our configured local address and return it.
 */
int
sanctum_bind_local(struct sockaddr_in *sin)
{
	int		fd, val;

	PRECOND(sin != NULL);

	if ((fd = socket(AF_INET, SOCK_DGRAM, 0)) == -1)
		fatal("%s: socket: %s", __func__, errno_s);

	sin->sin_family = AF_INET;

	if (bind(fd, (struct sockaddr *)sin, sizeof(*sin)) == -1)
		fatal("%s: bind: %s", __func__, errno_s);

	if ((val = fcntl(fd, F_GETFL, 0)) == -1)
		fatal("%s: fcntl: %s", __func__, errno_s);

	val |= O_NONBLOCK;

	if (fcntl(fd, F_SETFL, val) == -1)
		fatal("%s: fcntl: %s", __func__, errno_s);

	sanctum_platform_ip_fragmentation(fd, 1);

	return (fd);
}

/*
 * Check if we can detect if our current cathedral has timed out and if
 * so we will select the next one from our remembrance list.
 * This will only have an effect if remembrance was enabled.
 */
void
sanctum_cathedral_timeout(u_int64_t now)
{
	PRECOND(sanctum->flags & SANCTUM_FLAG_CATHEDRAL_ACTIVE);

	if (sanctum->cathedral_remembrance == NULL)
		return;

	if (sanctum->cathedral_alive == 0 && sanctum->cathedral_pkts > 0) {
		sanctum->cathedral_alive = 1;
		sanctum_log(LOG_INFO, "cathedral %s alive",
		    sanctum_inet_string(&shared->cathedral));
	}

	if ((now - sanctum->cathedral_last) < SANCTUM_CATHEDRAL_TIMEOUT)
		return;

	sanctum->cathedral_last = now;
	sanctum_log(LOG_INFO, "cathedral %s is unresponsive",
	    sanctum_inet_string(&shared->cathedral));

	if (sanctum->cathedrals[0].sin_addr.s_addr == 0)
		return;

	sanctum->cathedral_idx = (sanctum->cathedral_idx + 1) &
	    (SANCTUM_CATHEDRALS_MAX - 1);

	if (sanctum->cathedrals[sanctum->cathedral_idx].sin_addr.s_addr == 0)
		sanctum->cathedral_idx = 0;

	sanctum->cathedral_pkts = 0;
	sanctum->cathedral_alive = 0;
	sanctum->cathedral_last = sanctum_atomic_read(&shared->uptime);
	shared->cathedral = sanctum->cathedrals[sanctum->cathedral_idx];

	sanctum_log(LOG_INFO, "switching to cathedral %s",
	    sanctum_inet_string(&shared->cathedral));
}

/*
 * Load previously stored cathedrals from the configured cathedral_remembrance
 * file. This should only be called when we have a cathedral configured and a
 * remembrance file was configured.
 */
void
sanctum_cathedrals_remembrance(void)
{
	int		fd, i;
	u_int32_t	ips[SANCTUM_CATHEDRALS_MAX];
	u_int16_t	ports[SANCTUM_CATHEDRALS_MAX];

	PRECOND(sanctum->flags & SANCTUM_FLAG_CATHEDRAL_ACTIVE);
	PRECOND(sanctum->cathedral_remembrance != NULL);

	nyfe_mem_zero(&sanctum->cathedrals, sizeof(sanctum->cathedrals));

	fd = sanctum_file_open(sanctum->cathedral_remembrance, NULL);
	if (fd == -1)
		return;

	if (nyfe_file_read(fd, ips, sizeof(ips)) != sizeof(ips) ||
	    nyfe_file_read(fd, ports, sizeof(ports)) != sizeof(ports)) {
		sanctum_log(LOG_NOTICE,
		    "ignoring malformed cathedral_remembrance file");
		goto cleanup;
	}

	for (i = 0; i < SANCTUM_CATHEDRALS_MAX; i++) {
		if (ips[i] == 0 || ports[i] == 0)
			break;

		sanctum->cathedrals[i].sin_port = ports[i];
		sanctum->cathedrals[i].sin_addr.s_addr = ips[i];
	}

	sanctum_log(LOG_INFO, "%d cathedrals in remembrance", i);

cleanup:
	(void)close(fd);
}

/*
 * Check if based on the given days and the current system clock
 * an ambry would have expired.
 */
int
sanctum_ambry_expired(u_int16_t days)
{
	struct timespec		ts;
	time_t			expires;

	(void)clock_gettime(CLOCK_REALTIME, &ts);

	expires = (time_t)SANCTUM_AMBRY_AGE_EPOCH +
	    ((time_t)days * SANCTUM_AMBRY_AGE_SECONDS_PER_DAY);

	if (expires < ts.tv_sec)
		return (-1);

	return (0);
}

/*
 * Returns the current monotonic timestamp as milliseconds.
 */
u_int64_t
sanctum_ms(void)
{
	struct timespec		ts;

	(void)clock_gettime(CLOCK_MONOTONIC, &ts);

	return ((u_int64_t)(ts.tv_sec * 1000 + (ts.tv_nsec / 1000000)));
}

/*
 * Helper function to log offers rejected for both integrity failures
 * and timestamp failures within the given OFFER_REJECT_LOG_WINDOW.
 */
static void
utils_offer_rejected(u_int32_t *which)
{
	u_int64_t	now;

	PRECOND(which != NULL);

	*which = *which + 1;

	now = sanctum_atomic_read(&shared->uptime);
	if (now - last_reject_log < OFFER_REJECT_LOG_WINDOW)
		return;

	last_reject_log = now;

	if (offers_integrity_rejected > 0) {
		sanctum_log(LOG_NOTICE,
		    "%u offer(s) rejected due to integrity failures",
		    offers_integrity_rejected);
	}

	if (offers_time_rejected > 0) {
		sanctum_log(LOG_NOTICE,
		    "%u offer(s) rejected due to timestamp issues",
		    offers_time_rejected);
	}

	offers_time_rejected = 0;
	offers_integrity_rejected = 0;
}
