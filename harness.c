/*
 * harness.c: test harness for MLKEM_research.
 *
 * One run = one ML-KEM-768 key pair (liboqs):
 *   1. generates a key pair and writes the reference dk and shared secret
 *      to the run directory;
 *   2. performs encapsulation and decapsulation and compares the shared secrets;
 *   3. destroys the secrets: mode zero   = OQS_MEM_secure_free (zeroize + free),
 *                            mode nozero = plain free without zeroization;
 *   4. prints "DESTROYED <pid>" and waits for SIGUSR1 (the "0 s" dump is taken here);
 *   5. after SIGUSR1, simulates ordinary heap activity (allocate, fill and
 *      free buffers of 16 to 8191 bytes) until SIGTERM (the "60 s" dump is
 *      taken here).
 *
 * Reference files are written with write(2), not stdio, so that no extra copy
 * of the key is left in a stdio buffer in process memory.
 *
 * Usage: ./harness zero|nozero <run_dir> [churn 0|1]
 */
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <oqs/oqs.h>

static volatile sig_atomic_t go_churn = 0;
static volatile sig_atomic_t stop_now = 0;

static void on_usr1(int sig) { (void)sig; go_churn = 1; }
static void on_term(int sig) { (void)sig; stop_now = 1; }

static int write_all(int fd, const void *buf, size_t len) {
    const uint8_t *p = buf;
    while (len > 0) {
        ssize_t n = write(fd, p, len);
        if (n < 0) { if (errno == EINTR) continue; return -1; }
        p += n; len -= (size_t)n;
    }
    return 0;
}

static int save_file(const char *dir, const char *name, const void *buf, size_t len) {
    char path[4096];
    if (snprintf(path, sizeof path, "%s/%s", dir, name) >= (int)sizeof path) return -1;
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return -1;
    int rc = write_all(fd, buf, len);
    if (close(fd) != 0) rc = -1;
    return rc;
}

static void say(const char *msg) { (void)write_all(STDOUT_FILENO, msg, strlen(msg)); }

static void sleep_ms(long ms) {
    struct timespec ts = { ms / 1000, (ms % 1000) * 1000000L };
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR && !stop_now) { }
}

/* Simulated ordinary heap activity: a pool of buffers of random sizes. */
#define POOL 64

/* Buffer size between 16 and 8191 bytes, log-uniform: a power-of-two band
   [2^e, 2^(e+1)) is picked uniformly for e = 4..12, then a size inside it.
   Small sizes are therefore as frequent as large ones, so the small heap
   chunks that hold 32-byte secrets are reused as well. */
static size_t churn_size(unsigned *seed) {
    unsigned e = 4 + (unsigned)(rand_r(seed) % 9);   /* 4..12 */
    size_t lo = (size_t)1 << e;
    return lo + (size_t)(rand_r(seed) % lo);          /* lo..2*lo-1, at most 8191 */
}

static void churn_until_term(void) {
    void *pool[POOL] = {0};
    unsigned seed = (unsigned)getpid() ^ (unsigned)time(NULL);
    while (!stop_now) {
        int i = (int)(rand_r(&seed) % POOL);
        free(pool[i]);
        size_t sz = churn_size(&seed);
        pool[i] = malloc(sz);
        if (pool[i] != NULL) memset(pool[i], (int)(rand_r(&seed) & 0xff), sz);
        sleep_ms(100);
    }
    for (int i = 0; i < POOL; i++) free(pool[i]);
}

int main(int argc, char **argv) {
    if (argc < 3 || (strcmp(argv[1], "zero") != 0 && strcmp(argv[1], "nozero") != 0)) {
        fprintf(stderr, "Usage: %s zero|nozero <run_dir> [churn 0|1]\n", argv[0]);
        return 2;
    }
    const int zero = strcmp(argv[1], "zero") == 0;
    const char *dir = argv[2];
    const int churn = (argc >= 4) ? atoi(argv[3]) != 0 : 1;

    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_usr1; sigaction(SIGUSR1, &sa, NULL);
    sa.sa_handler = on_term; sigaction(SIGTERM, &sa, NULL);

    /* SIGUSR1 and SIGTERM are blocked and only accepted inside sigsuspend(),
       so a signal arriving between the flag check and the wait is not lost. */
    sigset_t block, waitmask;
    sigemptyset(&block);
    sigaddset(&block, SIGUSR1);
    sigaddset(&block, SIGTERM);
    sigprocmask(SIG_BLOCK, &block, &waitmask);
    sigdelset(&waitmask, SIGUSR1);
    sigdelset(&waitmask, SIGTERM);

    OQS_init();
    OQS_KEM *kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
    if (kem == NULL) { fprintf(stderr, "ML-KEM-768 is not available\n"); return 1; }

    const size_t lpk = kem->length_public_key, lsk = kem->length_secret_key;
    const size_t lct = kem->length_ciphertext, lss = kem->length_shared_secret;
    uint8_t *pk = malloc(lpk), *sk = malloc(lsk), *ct = malloc(lct);
    uint8_t *ss_e = malloc(lss), *ss_d = malloc(lss);
    if (!pk || !sk || !ct || !ss_e || !ss_d) { fprintf(stderr, "out of memory\n"); return 1; }

    if (OQS_KEM_keypair(kem, pk, sk) != OQS_SUCCESS) { fprintf(stderr, "keypair\n"); return 1; }
    if (save_file(dir, "dk.bin", sk, lsk) != 0) { perror("dk.bin"); return 1; }
    if (OQS_KEM_encaps(kem, ct, ss_e, pk) != OQS_SUCCESS ||
        OQS_KEM_decaps(kem, ss_d, ct, sk) != OQS_SUCCESS) { fprintf(stderr, "KEM\n"); return 1; }
    if (memcmp(ss_e, ss_d, lss) != 0) { fprintf(stderr, "shared secrets do not match\n"); return 1; }
    if (save_file(dir, "ss.bin", ss_d, lss) != 0) { perror("ss.bin"); return 1; }

    /* Destruction of the secret objects (dk and both copies of the shared secret). */
    if (zero) {
        OQS_MEM_secure_free(sk, lsk);
        OQS_MEM_secure_free(ss_d, lss);
        OQS_MEM_secure_free(ss_e, lss);
    } else {
        free(sk); free(ss_d); free(ss_e);
    }
    sk = ss_d = ss_e = NULL;
    free(pk); free(ct);           /* public objects */
    OQS_KEM_free(kem);

    char line[64];
    snprintf(line, sizeof line, "DESTROYED %ld\n", (long)getpid());
    say(line);

    while (!go_churn && !stop_now) sigsuspend(&waitmask);
    if (churn && !stop_now) {
        /* During heap activity, SIGTERM must be able to interrupt the sleep at any time. */
        sigprocmask(SIG_UNBLOCK, &block, NULL);
        say("CHURN\n");
        churn_until_term();
    } else {
        while (!stop_now) sigsuspend(&waitmask);
    }

    OQS_destroy();
    return 0;
}
