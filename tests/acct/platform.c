/* Compile and link only. Never invoke an account, identity, locking, session
 * or crypt operation here. Volatile typed addresses retain real relocations. */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#if defined(ACCT_PROBE_XSI)
#if defined(_GNU_SOURCE) || defined(ACCT_PROBE_LINUX)
#error "The XSI signature requires its own translation unit without GNU extensions"
#endif
#ifndef _XOPEN_SOURCE
#define _XOPEN_SOURCE 700
#endif
#elif defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE 1
#elif defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE 1
#endif

#if defined(ACCT_PROBE_LINUX) && (!defined(__linux__) || !defined(__ELF__))
#error "ACCT_PROBE_LINUX requires a Linux ELF compiler and target sysroot"
#endif
#if (defined(ACCT_PROBE_GSHADOW) || defined(ACCT_PROBE_IPC) || defined(ACCT_PROBE_UTMP) ||         \
     defined(ACCT_PROBE_CLOSEFROM)) &&                                                             \
    !defined(ACCT_PROBE_LINUX)
#error "Optional Linux capabilities require ACCT_PROBE_LINUX"
#endif

#include <stddef.h>
#include <string.h>

#define PROTOTYPE(name, result, ...)                                                               \
    do {                                                                                           \
        result (*volatile address)(__VA_ARGS__) = &(name);                                         \
        if (address == NULL)                                                                       \
            return 1;                                                                              \
    } while (0)

/* For SDK-specific typedefs (notably resource, socket and logging APIs),
 * require the visible declaration and link symbol without imposing a foreign ABI. */
#define SYMBOL(name)                                                                               \
    do {                                                                                           \
        __typeof__(&(name)) volatile address = &(name);                                            \
        if (address == NULL)                                                                       \
            return 1;                                                                              \
    } while (0)

#if defined(ACCT_PROBE_XSI)
int main(void)
{
    PROTOTYPE(strerror_r, int, int, char *, size_t);
    return 0;
}
#else
#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <ftw.h>
#include <getopt.h>
#include <glob.h>
#include <grp.h>
#include <inttypes.h>
#include <limits.h>
#include <netdb.h>
#include <pthread.h>
#include <pwd.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <strings.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <syslog.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>
#if defined(ACCT_PROBE_LINUX) && defined(__linux__)
#include <crypt.h>
#include <shadow.h>
#include <sys/auxv.h>
#include <sys/prctl.h>
#include <sys/random.h>
#if defined(ACCT_PROBE_GSHADOW)
#include <gshadow.h>
#endif
#if defined(ACCT_PROBE_UTMP)
#include <utmp.h>
#include <utmpx.h>
#endif
#if defined(ACCT_PROBE_IPC)
#include <sys/un.h>
#endif
#endif

#if defined(ACCT_PROBE_TIME64)
typedef char check_time_width[(sizeof(time_t) == 8 && sizeof(off_t) == 8) ? 1 : -1];
#endif

int main(void)
{
    /* BASE, NSS */
    PROTOTYPE(strtol, long, const char *, char **, int);
    PROTOTYPE(strtoul, unsigned long, const char *, char **, int);
    PROTOTYPE(strtoll, long long, const char *, char **, int);
    PROTOTYPE(strtoull, unsigned long long, const char *, char **, int);
#if defined(_GNU_SOURCE) && (defined(__GLIBC__) || defined(ACCT_PROBE_LINUX))
    PROTOTYPE(strerror_r, char *, int, char *, size_t);
#else
    PROTOTYPE(strerror_r, int, int, char *, size_t);
#endif
    PROTOTYPE(getpwnam_r, int, const char *, struct passwd *, char *, size_t, struct passwd **);
    PROTOTYPE(getpwuid_r, int, uid_t, struct passwd *, char *, size_t, struct passwd **);
    PROTOTYPE(getpwnam, struct passwd *, const char *);
    PROTOTYPE(getpwuid, struct passwd *, uid_t);
    PROTOTYPE(setpwent, void, void);
    PROTOTYPE(endpwent, void, void);
    PROTOTYPE(getgrnam_r, int, const char *, struct group *, char *, size_t, struct group **);
    PROTOTYPE(getgrgid_r, int, gid_t, struct group *, char *, size_t, struct group **);
    PROTOTYPE(getgrnam, struct group *, const char *);
    PROTOTYPE(getgrgid, struct group *, gid_t);
    PROTOTYPE(setgrent, void, void);
    PROTOTYPE(endgrent, void, void);
    SYMBOL(getgrouplist);
    SYMBOL(initgroups);
    SYMBOL(setgroups);

    /* DL, FILE, DIR */
    PROTOTYPE(dlopen, void *, const char *, int);
    PROTOTYPE(dlsym, void *, void *, const char *);
    PROTOTYPE(dlclose, int, void *);
    PROTOTYPE(dlerror, char *, void);
    (void)(RTLD_NOW | RTLD_LAZY | RTLD_LOCAL | RTLD_GLOBAL);
    PROTOTYPE(open, int, const char *, int, ...);
    PROTOTYPE(openat, int, int, const char *, int, ...);
    PROTOTYPE(read, ssize_t, int, void *, size_t);
    PROTOTYPE(write, ssize_t, int, const void *, size_t);
    PROTOTYPE(close, int, int);
    PROTOTYPE(lseek, off_t, int, off_t, int);
    PROTOTYPE(fsync, int, int);
    PROTOTYPE(fcntl, int, int, int, ...);
    (void)(F_GETFD | F_SETFD | F_GETFL | F_SETFL | F_SETLK | F_SETLKW | F_GETLK);
    (void)(O_NOFOLLOW | O_CLOEXEC | O_CREAT | O_EXCL | O_DIRECTORY | O_NOCTTY);
    PROTOTYPE(rename, int, const char *, const char *);
    PROTOTYPE(renameat, int, int, const char *, int, const char *);
    PROTOTYPE(unlink, int, const char *);
    PROTOTYPE(unlinkat, int, int, const char *, int);
    PROTOTYPE(link, int, const char *, const char *);
    PROTOTYPE(linkat, int, int, const char *, int, const char *, int);
    PROTOTYPE(stat, int, const char *, struct stat *);
    PROTOTYPE(lstat, int, const char *, struct stat *);
    PROTOTYPE(fstat, int, int, struct stat *);
    PROTOTYPE(fstatat, int, int, const char *, struct stat *, int);
    PROTOTYPE(chmod, int, const char *, mode_t);
    PROTOTYPE(fchmod, int, int, mode_t);
    PROTOTYPE(fchmodat, int, int, const char *, mode_t, int);
    PROTOTYPE(chown, int, const char *, uid_t, gid_t);
    PROTOTYPE(lchown, int, const char *, uid_t, gid_t);
    PROTOTYPE(fchown, int, int, uid_t, gid_t);
    PROTOTYPE(fchownat, int, int, const char *, uid_t, gid_t, int);
    PROTOTYPE(umask, mode_t, mode_t);
    PROTOTYPE(access, int, const char *, int);
    PROTOTYPE(faccessat, int, int, const char *, int, int);
    (void)AT_FDCWD;
    (void)AT_SYMLINK_NOFOLLOW;
    PROTOTYPE(mkstemp, int, char *);
    PROTOTYPE(mkostemp, int, char *, int);
    PROTOTYPE(flock, int, int, int);
    PROTOTYPE(mmap, void *, void *, size_t, int, int, int, off_t);
    PROTOTYPE(munmap, int, void *, size_t);
    PROTOTYPE(madvise, int, void *, size_t, int);
    (void)(PROT_READ | MAP_SHARED);
    PROTOTYPE(opendir, DIR *, const char *);
    PROTOTYPE(fdopendir, DIR *, int);
    PROTOTYPE(readdir, struct dirent *, DIR *);
    PROTOTYPE(closedir, int, DIR *);
    PROTOTYPE(dirfd, int, DIR *);
    SYMBOL(nftw);
    (void)(FTW_PHYS | FTW_DEPTH);
    PROTOTYPE(mkdir, int, const char *, mode_t);
    PROTOTYPE(mkdirat, int, int, const char *, mode_t);
    PROTOTYPE(rmdir, int, const char *);
    PROTOTYPE(symlink, int, const char *, const char *);
    PROTOTYPE(symlinkat, int, const char *, int, const char *);
    PROTOTYPE(readlink, ssize_t, const char *, char *, size_t);
    PROTOTYPE(readlinkat, ssize_t, int, const char *, char *, size_t);
    PROTOTYPE(utimensat, int, int, const char *, const struct timespec *, int);
    PROTOTYPE(futimens, int, int, const struct timespec *);

    /* PROC, TTY, ID, ENV, SIG */
    PROTOTYPE(fork, pid_t, void);
    PROTOTYPE(execve, int, const char *, char *const *, char *const *);
    PROTOTYPE(execv, int, const char *, char *const *);
    PROTOTYPE(execvp, int, const char *, char *const *);
    PROTOTYPE(waitpid, pid_t, pid_t, int *, int);
    SYMBOL(_exit);
    SYMBOL(exit);
    PROTOTYPE(setsid, pid_t, void);
    PROTOTYPE(getpid, pid_t, void);
    PROTOTYPE(getppid, pid_t, void);
    PROTOTYPE(kill, int, pid_t, int);
    PROTOTYPE(alarm, unsigned, unsigned);
    PROTOTYPE(pipe, int, int *);
    PROTOTYPE(dup2, int, int, int);
    PROTOTYPE(chdir, int, const char *);
    PROTOTYPE(fchdir, int, int);
    PROTOTYPE(tcgetattr, int, int, struct termios *);
    PROTOTYPE(tcsetattr, int, int, int, const struct termios *);
    PROTOTYPE(tcflush, int, int, int);
    PROTOTYPE(isatty, int, int);
    PROTOTYPE(ttyname_r, int, int, char *, size_t);
    SYMBOL(ioctl);
    (void)TIOCSCTTY;
    PROTOTYPE(getlogin, char *, void);
    PROTOTYPE(getlogin_r, int, char *, size_t);
    PROTOTYPE(getuid, uid_t, void);
    PROTOTYPE(geteuid, uid_t, void);
    PROTOTYPE(getgid, gid_t, void);
    PROTOTYPE(getegid, gid_t, void);
    PROTOTYPE(setuid, int, uid_t);
    PROTOTYPE(seteuid, int, uid_t);
    PROTOTYPE(setreuid, int, uid_t, uid_t);
    PROTOTYPE(setgid, int, gid_t);
    PROTOTYPE(setegid, int, gid_t);
    PROTOTYPE(setregid, int, gid_t, gid_t);
    PROTOTYPE(getgroups, int, int, gid_t *);
    PROTOTYPE(getenv, char *, const char *);
    PROTOTYPE(setenv, int, const char *, const char *, int);
    PROTOTYPE(unsetenv, int, const char *);
    PROTOTYPE(putenv, int, char *);
    PROTOTYPE(sigaction, int, int, const struct sigaction *, struct sigaction *);
    PROTOTYPE(sigprocmask, int, int, const sigset_t *, sigset_t *);
    PROTOTYPE(sigemptyset, int, sigset_t *);
    PROTOTYPE(sigfillset, int, sigset_t *);
    PROTOTYPE(sigaddset, int, sigset_t *, int);
    PROTOTYPE(sigdelset, int, sigset_t *, int);
    PROTOTYPE(raise, int, int);

    /* STR, MATCH, LOG, RES, TIME, THR, OPT, SYS, NET */
    PROTOTYPE(strnlen, size_t, const char *, size_t);
    PROTOTYPE(strndup, char *, const char *, size_t);
    PROTOTYPE(strtok_r, char *, char *, const char *, char **);
    PROTOTYPE(strsignal, char *, int);
    PROTOTYPE(memchr, void *, const void *, int, size_t);
    PROTOTYPE(memmem, void *, const void *, size_t, const void *, size_t);
    PROTOTYPE(strcasecmp, int, const char *, const char *);
    PROTOTYPE(strncasecmp, int, const char *, const char *, size_t);
    SYMBOL(snprintf);
    SYMBOL(vsnprintf);
    SYMBOL(asprintf);
    PROTOTYPE(getline, ssize_t, char **, size_t *, FILE *);
    PROTOTYPE(getdelim, ssize_t, char **, size_t *, int, FILE *);
    PROTOTYPE(fdopen, FILE *, int, const char *);
    PROTOTYPE(fileno, int, FILE *);
    PROTOTYPE(fnmatch, int, const char *, const char *, int);
    SYMBOL(glob);
    PROTOTYPE(globfree, void, glob_t *);
    SYMBOL(openlog);
    SYMBOL(syslog);
    SYMBOL(vsyslog);
    SYMBOL(closelog);
    SYMBOL(setlogmask);
    (void)(LOG_AUTH | LOG_AUTHPRIV);
    SYMBOL(getrlimit);
    SYMBOL(setrlimit);
    SYMBOL(getpriority);
    SYMBOL(setpriority);
    PROTOTYPE(time, time_t, time_t *);
    PROTOTYPE(clock_gettime, int, clockid_t, struct timespec *);
    (void)CLOCK_REALTIME;
    (void)CLOCK_MONOTONIC;
    PROTOTYPE(nanosleep, int, const struct timespec *, struct timespec *);
    PROTOTYPE(gmtime_r, struct tm *, const time_t *, struct tm *);
    PROTOTYPE(localtime_r, struct tm *, const time_t *, struct tm *);
    PROTOTYPE(mktime, time_t, struct tm *);
    PROTOTYPE(strftime, size_t, char *, size_t, const char *, const struct tm *);
    PROTOTYPE(tzset, void, void);
    SYMBOL(pthread_mutex_init);
    SYMBOL(pthread_mutex_destroy);
    SYMBOL(pthread_mutex_lock);
    SYMBOL(pthread_mutex_trylock);
    SYMBOL(pthread_mutex_unlock);
    SYMBOL(pthread_rwlock_init);
    SYMBOL(pthread_rwlock_destroy);
    SYMBOL(pthread_rwlock_rdlock);
    SYMBOL(pthread_rwlock_wrlock);
    SYMBOL(pthread_rwlock_unlock);
    SYMBOL(pthread_once);
    SYMBOL(pthread_key_create);
    SYMBOL(pthread_getspecific);
    SYMBOL(pthread_setspecific);
    SYMBOL(pthread_atfork);
    SYMBOL(pthread_sigmask);
    SYMBOL(pthread_setcancelstate);
    SYMBOL(getopt);
    SYMBOL(getopt_long);
    PROTOTYPE(sysconf, long, int);
    (void)_SC_GETPW_R_SIZE_MAX;
    (void)_SC_GETGR_R_SIZE_MAX;
    (void)_SC_NGROUPS_MAX;
    (void)_SC_PAGESIZE;
    (void)_SC_OPEN_MAX;
    PROTOTYPE(gethostname, int, char *, size_t);
    SYMBOL(inet_pton);
    SYMBOL(inet_ntop);
    SYMBOL(getaddrinfo);
    SYMBOL(freeaddrinfo);
    SYMBOL(getnameinfo);

#if defined(ACCT_PROBE_LINUX) && defined(__linux__)
    PROTOTYPE(getpwent_r, int, struct passwd *, char *, size_t, struct passwd **);
    PROTOTYPE(fgetpwent_r, int, FILE *, struct passwd *, char *, size_t, struct passwd **);
    PROTOTYPE(putpwent, int, const struct passwd *, FILE *);
    PROTOTYPE(getgrent_r, int, struct group *, char *, size_t, struct group **);
    PROTOTYPE(fgetgrent_r, int, FILE *, struct group *, char *, size_t, struct group **);
    PROTOTYPE(putgrent, int, const struct group *, FILE *);
    PROTOTYPE(getspnam_r, int, const char *, struct spwd *, char *, size_t, struct spwd **);
    PROTOTYPE(getspent_r, int, struct spwd *, char *, size_t, struct spwd **);
    PROTOTYPE(setspent, void, void);
    PROTOTYPE(endspent, void, void);
    PROTOTYPE(fgetspent_r, int, FILE *, struct spwd *, char *, size_t, struct spwd **);
    PROTOTYPE(sgetspent_r, int, const char *, struct spwd *, char *, size_t, struct spwd **);
    PROTOTYPE(putspent, int, const struct spwd *, FILE *);
    PROTOTYPE(getspnam, struct spwd *, const char *);
    PROTOTYPE(lckpwdf, int, void);
    PROTOTYPE(ulckpwdf, int, void);
    PROTOTYPE(crypt, char *, const char *, const char *);
    PROTOTYPE(crypt_r, char *, const char *, const char *, struct crypt_data *);
    (void)sizeof(struct crypt_data);
    PROTOTYPE(fdatasync, int, int);
    PROTOTYPE(chroot, int, const char *);
    PROTOTYPE(pipe2, int, int *, int);
    PROTOTYPE(vhangup, int, void);
    PROTOTYPE(setresuid, int, uid_t, uid_t, uid_t);
    PROTOTYPE(getresuid, int, uid_t *, uid_t *, uid_t *);
    PROTOTYPE(setresgid, int, gid_t, gid_t, gid_t);
    PROTOTYPE(getresgid, int, gid_t *, gid_t *, gid_t *);
    PROTOTYPE(secure_getenv, char *, const char *);
    PROTOTYPE(getauxval, unsigned long, unsigned long);
    PROTOTYPE(prctl, int, int, ...);
    (void)AT_SECURE;
    (void)PR_SET_DUMPABLE;
    (void)PR_SET_NO_NEW_PRIVS;
    PROTOTYPE(clearenv, int, void);
    PROTOTYPE(getrandom, ssize_t, void *, size_t, unsigned int);
    PROTOTYPE(explicit_bzero, void, void *, size_t);
    SYMBOL(prlimit);
    (void)CLOCK_BOOTTIME;
#if defined(ACCT_PROBE_CLOSEFROM)
    PROTOTYPE(closefrom, void, int);
#endif
#if defined(ACCT_PROBE_GSHADOW)
    PROTOTYPE(getsgnam_r, int, const char *, struct sgrp *, char *, size_t, struct sgrp **);
    PROTOTYPE(fgetsgent_r, int, FILE *, struct sgrp *, char *, size_t, struct sgrp **);
    PROTOTYPE(sgetsgent_r, int, const char *, struct sgrp *, char *, size_t, struct sgrp **);
    PROTOTYPE(putsgent, int, const struct sgrp *, FILE *);
#endif
#if defined(ACCT_PROBE_UTMP)
    SYMBOL(setutxent);
    SYMBOL(getutxent);
    SYMBOL(getutxline);
    SYMBOL(pututxline);
    SYMBOL(endutxent);
    SYMBOL(updwtmpx);
#endif
#if defined(ACCT_PROBE_IPC)
    (void)sizeof(struct sockaddr_un);
    (void)sizeof(struct ucred);
    (void)AF_UNIX;
    (void)SO_PEERCRED;
    SYMBOL(socket);
    SYMBOL(bind);
    SYMBOL(listen);
    SYMBOL(accept4);
    SYMBOL(connect);
    SYMBOL(getsockopt);
    SYMBOL(send);
    SYMBOL(recv);
    SYMBOL(shutdown);
#endif
#endif
    return 0;
}
#endif
