// The slim build images lack GNU time. wait4 also works on macOS and keeps
// measurements separate when Cargo links several crates concurrently.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static void fail(const char *reason) {
    perror(reason);
    exit(1);
}

static double seconds(void) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now)) fail("clock_gettime");
    return now.tv_sec + now.tv_nsec / 1e9;
}

int main(int argc, char **argv) {
    char **args = calloc(argc + 2, sizeof(char *));
    if (!args) fail("calloc");
    int n = 0, link = 0, probe = 0;
    args[n++] = "cc";
#ifdef OPTION
    args[n++] = OPTION;
#endif
    for (int i = 1; i < argc; i++) {
        args[n++] = argv[i];
        if (!strcmp(argv[i], "-o")) link = 1;
        if (!strcmp(argv[i], "-###") || !strcmp(argv[i], "-c")) probe = 1;
    }

    // The ownership audit queries the driver plan and the selected backend.
    // Use exactly the same driver options for those probes as for the link.
    if (probe || !link) {
        execvp(args[0], args);
        fail("exec cc");
    }

    double start = seconds();
    pid_t pid = fork();
    if (pid < 0) fail("fork");
    if (!pid) {
        execvp(args[0], args);
        fail("exec cc");
    }
    int status;
    struct rusage usage;
    while (wait4(pid, &status, 0, &usage) < 0)
        if (errno != EINTR) fail("wait4");
    if (!WIFEXITED(status)) return 1;
    if (WEXITSTATUS(status)) return WEXITSTATUS(status);

    long kib = usage.ru_maxrss;
#ifdef __APPLE__
    kib /= 1024;
#endif
    char row[128];
    int len = snprintf(row, sizeof(row), "%.6f %ld\n", seconds() - start, kib);
    int fd = open(LOG_PATH, O_WRONLY | O_APPEND | O_CREAT, 0644);
    if (fd < 0 || write(fd, row, len) != len || close(fd)) fail("link log");
    return 0;
}
