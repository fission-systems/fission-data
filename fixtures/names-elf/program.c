/*
 * The program of `cargo xtask names-eval`: it pulls much of a C library into a
 * static binary, and has a few functions of its own that no image may name.
 * It is linked against musl, built two ways, and against glibc, which holds
 * none of musl's code. Built with -DNO_RELAX where relax.c is not linked.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <ftw.h>
#include <getopt.h>
#include <glob.h>
#include <grp.h>
#include <iconv.h>
#include <inttypes.h>
#include <locale.h>
#include <math.h>
#include <netdb.h>
#include <poll.h>
#include <pthread.h>
#include <pwd.h>
#include <regex.h>
#include <search.h>
#include <semaphore.h>
#include <setjmp.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>
#include <wchar.h>
#include <wctype.h>

#define OWN __attribute__((noinline, noclone))

#ifndef NO_RELAX
#define RELAX_DECLARATIONS(p)                                                  \
  int p##_globals(int);                                                        \
  int p##_tls_general(int);                                                    \
  int p##_tls_local(int);                                                      \
  int p##_tls_initial(int);                                                    \
  void *p##_address(int);                                                      \
  void p##_weak(int);                                                          \
  int p##_compare(int (*)(int));
RELAX_DECLARATIONS(relax_one)
RELAX_DECLARATIONS(relax_two)
int relax_helper(int);
#endif

static volatile long sink;
static volatile int input = 3;
static jmp_buf jump;
static sigjmp_buf signal_jump;

/* The program's own functions. None of them may get a library name. */

OWN static unsigned program_checksum(const unsigned char *data, size_t size) {
  unsigned hash = 2166136261u;
  for (size_t i = 0; i < size; i++) {
    hash ^= data[i];
    hash *= 16777619u;
  }
  return hash;
}

OWN static size_t program_length(const char *text) {
  size_t length = 0;
  while (text[length] != 0)
    length++;
  return length;
}

OWN static void program_reverse(char *text, size_t length) {
  for (size_t i = 0; i < length / 2; i++) {
    char byte = text[i];
    text[i] = text[length - 1 - i];
    text[length - 1 - i] = byte;
  }
}

OWN static int program_open(const char *path) { return open(path, O_RDONLY); }

OWN static int program_log(const char *format, ...) {
  va_list arguments;
  va_start(arguments, format);
  int written = vfprintf(stderr, format, arguments);
  va_end(arguments);
  return written;
}

OWN static void *program_allocate(size_t size) {
  void *memory = malloc(size);
  if (memory == NULL)
    abort();
  return memory;
}

static int compare_int(const void *a, const void *b) {
  return *(const int *)a - *(const int *)b;
}

static int visit(const char *path, const struct stat *status, int flag,
                 struct FTW *walk) {
  sink += (long)strlen(path) + status->st_size + flag + walk->level;
  return 0;
}

static void on_signal(int number) {
  sink += number;
  siglongjmp(signal_jump, 1);
}

static pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t condition = PTHREAD_COND_INITIALIZER;
static pthread_rwlock_t rwlock = PTHREAD_RWLOCK_INITIALIZER;
static pthread_once_t once = PTHREAD_ONCE_INIT;
static pthread_barrier_t barrier;
static pthread_spinlock_t spin;
static pthread_key_t key;
static sem_t semaphore;

static void initialize(void) { pthread_key_create(&key, free); }

static void *worker(void *argument) {
  pthread_once(&once, initialize);
  pthread_setspecific(key, strdup("worker"));
  pthread_barrier_wait(&barrier);
  pthread_mutex_lock(&mutex);
  sink += (long)strlen(pthread_getspecific(key));
  pthread_cond_signal(&condition);
  pthread_mutex_unlock(&mutex);
  pthread_rwlock_rdlock(&rwlock);
  pthread_rwlock_unlock(&rwlock);
  pthread_spin_lock(&spin);
  pthread_spin_unlock(&spin);
  sem_post(&semaphore);
  return argument;
}

static void strings(char **argv) {
  char buffer[256], other[256], *state = NULL, *rest;
  strcpy(buffer, argv[0]);
  strncpy(other, buffer, sizeof other - 1);
  strcat(buffer, "-suffix");
  strncat(buffer, "-more", 3);
  sink += strlen(buffer) + strnlen(buffer, 100) + strcmp(buffer, other) +
          strncmp(buffer, other, 4) + strcasecmp(buffer, other) +
          strncasecmp(buffer, other, 3) + strcoll(buffer, other);
  sink += (long)strchr(buffer, 'a') + (long)strrchr(buffer, 'a') +
          (long)strchrnul(buffer, 'z') + (long)strstr(buffer, "suf") +
          (long)strcasestr(buffer, "SUF") + strspn(buffer, "/.") +
          strcspn(buffer, "-") + (long)strpbrk(buffer, "-x");
  rest = strdup(buffer);
  for (char *token = strtok(rest, "-/"); token; token = strtok(NULL, "-/"))
    sink += program_length(token);
  strcpy(rest, buffer);
  for (char *token = strtok_r(rest, "-", &state); token;
       token = strtok_r(NULL, "-", &state))
    sink++;
  strcpy(rest, buffer);
  state = rest;
  while (strsep(&state, "-"))
    sink++;
  free(rest);
  free(strndup(buffer, 5));
  memcpy(other, buffer, strlen(buffer) + 1);
  memmove(other + 1, other, 20);
  memset(other, input, 8);
  sink += memcmp(other, buffer, 16) + (long)memchr(buffer, 'x', 64) +
          (long)memrchr(buffer, 'x', 64) +
          (long)memmem(buffer, 64, "suf", 3) + (long)stpcpy(other, buffer) +
          (long)stpncpy(other, buffer, 9);
  sink += strlen(strsignal(input)) + strlen(strerror(input)) +
          strverscmp("a10", "a9") + ffs(input) + ffsll(input);
  strerror_r(input, other, sizeof other);
  swab(buffer, other, 16);
  program_reverse(buffer, strlen(buffer));
  sink += program_checksum((unsigned char *)buffer, strlen(buffer));
}

static void numbers(const char *text) {
  int values[] = {5, 3, 9, 1, 7};
  qsort(values, 5, sizeof *values, compare_int);
  int wanted = input;
  sink += (long)bsearch(&wanted, values, 5, sizeof *values, compare_int);
  sink += atoi(text) + atol(text) + atoll(text) + (long)atof(text);
  sink += strtol(text, NULL, 0) + strtoul(text, NULL, 0) +
          strtoll(text, NULL, 0) + strtoull(text, NULL, 0) +
          (long)strtod(text, NULL) + (long)strtof(text, NULL) +
          (long)strtold(text, NULL) + strtoimax(text, NULL, 10) +
          strtoumax(text, NULL, 10);
  sink += abs(input) + labs(input) + llabs(input) + div(17, input).quot +
          ldiv(17, input).rem + imaxdiv(17, input).quot;
  srand(input);
  srandom(input);
  srand48(input);
  unsigned seed = input;
  sink += rand() + rand_r(&seed) + random() + lrand48() + mrand48() +
          (long)drand48();
  double x = input + 0.5, whole, part;
  int exponent;
  sink += (long)(sin(x) + cos(x) + tan(x) + asin(x / 9) + acos(x / 9) +
                 atan(x) + atan2(x, 2) + sinh(x) + cosh(x) + tanh(x));
  sink += (long)(exp(x) + exp2(x) + expm1(x) + log(x) + log2(x) + log10(x) +
                 log1p(x) + pow(x, x) + sqrt(x) + cbrt(x) + hypot(x, x));
  sink += (long)(fmod(x, 2) + remainder(x, 2) + floor(x) + ceil(x) + round(x) +
                 trunc(x) + frexp(x, &exponent) + ldexp(x, 2) + modf(x, &whole) +
                 nearbyint(x) + rint(x) + scalbn(x, 3) + fabs(x) +
                 copysign(x, -1) + nextafter(x, 0) + tgamma(x) + lgamma(x) +
                 erf(x) + erfc(x) + fma(x, x, x) + fmin(x, 1) + fmax(x, 1) +
                 remquo(x, 2, &exponent) + logb(x) + asinh(x) + acosh(x + 1) +
                 atanh(x / 9) + j0(x) + y0(x));
  sink += lrint(x) + lround(x) + ilogb(x);
  part = sinf((float)x) + powf((float)x, 2) + sqrtf((float)x) +
         expf((float)x) + logf((float)x) + sinl(x) + powl(x, 2) + sqrtl(x);
  sink += (long)part;
}

static void streams(const char *path) {
  char line[128], *grown = NULL, *memory = NULL;
  size_t capacity = 0, length = 0;
  FILE *file = fopen(path, "r");
  if (file) {
    sink += fread(line, 1, sizeof line, file) + fgetc(file) + getc(file);
    ungetc('x', file);
    sink += fgets(line, sizeof line, file) != NULL;
    sink += getline(&grown, &capacity, file) + fseek(file, 0, SEEK_SET) +
            ftell(file) + fseeko(file, 0, SEEK_SET) + ftello(file);
    fpos_t position;
    fgetpos(file, &position);
    fsetpos(file, &position);
    rewind(file);
    sink += getdelim(&grown, &capacity, ':', file);
    int number;
    sink += fscanf(file, "%d %127s", &number, line) + feof(file) +
            ferror(file) + fileno(file);
    clearerr(file);
    setvbuf(file, NULL, _IOLBF, 512);
    file = freopen(path, "r", file);
    if (file)
      fclose(file);
  }
  free(grown);
  file = tmpfile();
  if (file) {
    fprintf(file, "%d %s %5.2f %lld %zu %x %o %c %p %a %g %e\n", input, path,
            2.5, 7LL, strlen(path), 255, 8, 'c', (void *)path, 1.5, 0.25, 4e9);
    fputs("line\n", file);
    fputc('x', file);
    putc('y', file);
    fwrite(path, 1, 4, file);
    fflush(file);
    fclose(file);
  }
  file = fmemopen(line, sizeof line, "w+");
  if (file) {
    fputs("memory", file);
    fclose(file);
  }
  file = open_memstream(&memory, &length);
  if (file) {
    fprintf(file, "%s", path);
    fclose(file);
    free(memory);
  }
  file = fdopen(dup(1), "w");
  if (file)
    fclose(file);
  char *formatted = NULL;
  sink += asprintf(&formatted, "%s:%d", path, input);
  free(formatted);
  sink += snprintf(line, sizeof line, "%08.3f|%-6d|%+i", 3.25, input, input);
  sink += sprintf(line, "%s", path);
  int a, b;
  sink += sscanf("12 34", "%d %d", &a, &b);
  dprintf(1, "%s\n", line);
  printf("%ld\n", sink);
  puts(path);
  putchar('\n');
  perror("perror");
  sink += remove("/nonexistent") + rename("/nonexistent", "/nonexistent2");
  if (input > 100) {
    FILE *pipe = popen("true", "r");
    if (pipe)
      pclose(pipe);
    sink += system("true") + scanf("%d", &a);
  }
  char name[] = "/tmp/programXXXXXX";
  int descriptor = mkstemp(name);
  if (descriptor >= 0) {
    close(descriptor);
    unlink(name);
  }
  char directory[] = "/tmp/programXXXXXX";
  if (mkdtemp(directory))
    rmdir(directory);
}

static void times(void) {
  time_t now = time(NULL);
  struct timeval tv;
  struct timespec ts = {0, 1};
  gettimeofday(&tv, NULL);
  clock_gettime(CLOCK_MONOTONIC, &ts);
  clock_getres(CLOCK_MONOTONIC, &ts);
  sink += clock() + tv.tv_usec + ts.tv_nsec;
  struct tm local, utc, parsed = {0};
  localtime_r(&now, &local);
  gmtime_r(&now, &utc);
  sink += localtime(&now)->tm_year + gmtime(&now)->tm_yday + mktime(&local) +
          timegm(&utc) + (long)difftime(now, 0);
  char text[64];
  sink += strftime(text, sizeof text, "%Y-%m-%d %H:%M:%S %a %b %Z", &local);
  sink += (long)strptime("2026-01-02", "%Y-%m-%d", &parsed);
  sink += strlen(asctime(&utc)) + strlen(ctime(&now));
  ts.tv_sec = 0;
  ts.tv_nsec = 1;
  nanosleep(&ts, NULL);
  usleep(1);
  tzset();
}

static void characters(const char *text) {
  int c = text[0];
  sink += isalpha(c) + isdigit(c) + isalnum(c) + isspace(c) + isupper(c) +
          islower(c) + ispunct(c) + iscntrl(c) + isprint(c) + isxdigit(c) +
          isgraph(c) + isblank(c) + toupper(c) + tolower(c);
  wchar_t wide[64], copy[64];
  char narrow[64];
  mbstate_t state = {0};
  sink += mbstowcs(wide, text, 63) + wcstombs(narrow, wide, 63) +
          mbrtowc(wide, text, strlen(text), &state) +
          wcrtomb(narrow, L'x', &state) + mbtowc(wide, text, 4) +
          wctomb(narrow, L'y') + mblen(text, 4);
  wcscpy(copy, L"wide text");
  sink += wcslen(copy) + wcscmp(copy, wide) + (long)wcschr(copy, L't') +
          (long)wcsstr(copy, L"text") + wcstol(L"42", NULL, 10) +
          (long)wcstod(L"1.5", NULL) + wcwidth(L'x') + wcswidth(copy, 4) +
          iswalpha(c) + iswdigit(c) + towupper(c) + towlower(c);
  sink += swprintf(copy, 64, L"%d %ls", input, L"x");
  setlocale(LC_ALL, "");
  sink += strlen(localeconv()->decimal_point);
  locale_t locale = newlocale(LC_ALL_MASK, "C", (locale_t)0);
  if (locale) {
    uselocale(locale);
    uselocale(LC_GLOBAL_LOCALE);
    freelocale(locale);
  }
  iconv_t conversion = iconv_open("UTF-16LE", "UTF-8");
  if (conversion != (iconv_t)-1) {
    char *from = (char *)text, out[128], *to = out;
    size_t left = strlen(text), room = sizeof out;
    sink += iconv(conversion, &from, &left, &to, &room);
    iconv_close(conversion);
  }
}

static void patterns(const char *text) {
  regex_t pattern;
  regmatch_t matches[4];
  if (regcomp(&pattern, "([a-z]+)[0-9]*", REG_EXTENDED) == 0) {
    sink += regexec(&pattern, text, 4, matches, 0);
    char message[64];
    regerror(REG_NOMATCH, &pattern, message, sizeof message);
    regfree(&pattern);
  }
  sink += fnmatch("*.c", text, FNM_PATHNAME);
  glob_t found;
  if (glob("/tmp/*", 0, NULL, &found) == 0)
    globfree(&found);
  if (hcreate(16)) {
    ENTRY entry = {(char *)text, NULL};
    hsearch(entry, ENTER);
    sink += (long)hsearch(entry, FIND);
    hdestroy();
  }
  static int values[] = {1, 2, 3, 4};
  void *tree = NULL;
  for (int i = 0; i < 4; i++)
    tsearch(&values[i], &tree, compare_int);
  sink += (long)tfind(&values[1], &tree, compare_int);
  tdelete(&values[1], &tree, compare_int);
  size_t count = 2;
  int table[8] = {1, 2};
  lsearch(&values[2], table, &count, sizeof *table, compare_int);
  sink += (long)lfind(&values[3], table, &count, sizeof *table, compare_int);
}

static void files(const char *path, int argc, char **argv) {
  struct stat status;
  sink += stat(path, &status) + lstat(path, &status) + access(path, R_OK);
  int descriptor = program_open(path);
  if (descriptor >= 0) {
    char bytes[16];
    sink += read(descriptor, bytes, sizeof bytes) +
            pread(descriptor, bytes, 4, 0) + lseek(descriptor, 0, SEEK_SET) +
            fstat(descriptor, &status) + fcntl(descriptor, F_GETFL) +
            isatty(descriptor);
    void *map = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, descriptor, 0);
    if (map != MAP_FAILED) {
      mprotect(map, 4096, PROT_READ);
      msync(map, 4096, MS_SYNC);
      munmap(map, 4096);
    }
    close(descriptor);
  }
  DIR *directory = opendir("/tmp");
  if (directory) {
    struct dirent *entry;
    while ((entry = readdir(directory)) != NULL)
      sink += entry->d_name[0];
    rewinddir(directory);
    closedir(directory);
  }
  struct dirent **list = NULL;
  int count = scandir("/tmp", &list, NULL, alphasort);
  for (int i = 0; i < count; i++)
    free(list[i]);
  free(list);
  nftw("/tmp/nonexistent", visit, 4, FTW_PHYS);
  char cwd[256];
  if (getcwd(cwd, sizeof cwd))
    sink += chdir(cwd);
  char resolved[4096];
  sink += (long)realpath(path, resolved) + readlink(path, resolved, 100) +
          mkdir("/nonexistent/x", 0700) + chmod("/nonexistent", 0600) +
          umask(022) + truncate("/nonexistent", 0);
  sink += sysconf(_SC_PAGESIZE) + pathconf(path, _PC_NAME_MAX) + getpid() +
          getppid() + getuid() + geteuid() + getgid() + getegid();
  char host[64];
  sink += gethostname(host, sizeof host) + (ttyname(0) != NULL);
  struct utsname uts;
  struct rlimit limit;
  struct rusage usage;
  uname(&uts);
  getrlimit(RLIMIT_NOFILE, &limit);
  setrlimit(RLIMIT_NOFILE, &limit);
  getrusage(RUSAGE_SELF, &usage);
  static const struct option options[] = {{"verbose", 0, NULL, 'v'},
                                          {NULL, 0, NULL, 0}};
  while (getopt_long(argc, argv, "v", options, NULL) != -1)
    sink++;
  optind = 1;
  while (getopt(argc, argv, "v") != -1)
    sink++;
  struct passwd *user = getpwnam("root");
  struct group *group = getgrgid(0);
  sink += (long)user + (long)group + (long)getpwuid(0) + (long)getlogin();
  setenv("PROGRAM", path, 1);
  putenv("OTHER=1");
  sink += (long)getenv("PROGRAM") + unsetenv("PROGRAM");
  openlog("program", LOG_PID, LOG_USER);
  syslog(LOG_DEBUG, "%s", path);
  closelog();
}

static void processes(char **argv) {
  int descriptors[2];
  if (pipe(descriptors) == 0) {
    sink += write(descriptors[1], "x", 1) + dup2(descriptors[0], 100);
    struct pollfd poll_set = {descriptors[0], POLLIN, 0};
    sink += poll(&poll_set, 1, 0);
    fd_set set;
    FD_ZERO(&set);
    FD_SET(descriptors[0], &set);
    struct timeval wait_time = {0, 0};
    sink += select(descriptors[0] + 1, &set, NULL, NULL, &wait_time);
    close(descriptors[0]);
    close(descriptors[1]);
  }
  if (input > 100) {
    pid_t child = fork();
    if (child == 0) {
      execvp(argv[0], argv);
      execv(argv[0], argv);
      execl(argv[0], argv[0], (char *)NULL);
      _exit(1);
    }
    int status;
    sink += waitpid(child, &status, 0) + wait(&status) + daemon(0, 0);
  }
  if (sigsetjmp(signal_jump, 1) == 0) {
    struct sigaction action;
    memset(&action, 0, sizeof action);
    action.sa_handler = on_signal;
    sigemptyset(&action.sa_mask);
    sigaddset(&action.sa_mask, SIGINT);
    sigfillset(&action.sa_mask);
    sigdelset(&action.sa_mask, SIGTERM);
    sink += sigismember(&action.sa_mask, SIGINT);
    sigaction(SIGUSR1, &action, NULL);
    signal(SIGUSR2, on_signal);
    sigset_t blocked;
    sigemptyset(&blocked);
    sigprocmask(SIG_BLOCK, &blocked, NULL);
    pthread_sigmask(SIG_BLOCK, &blocked, NULL);
    alarm(0);
    raise(SIGUSR1);
  }
  if (setjmp(jump) == 0)
    longjmp(jump, 1);
  if (input > 100)
    sink += kill(getpid(), 0) + pause();
  sleep(0);
}

static void threads(void) {
  pthread_t thread;
  pthread_attr_t attributes;
  pthread_barrier_init(&barrier, NULL, 2);
  pthread_spin_init(&spin, PTHREAD_PROCESS_PRIVATE);
  sem_init(&semaphore, 0, 0);
  pthread_attr_init(&attributes);
  pthread_attr_setstacksize(&attributes, 1 << 17);
  if (pthread_create(&thread, &attributes, worker, NULL) == 0) {
    pthread_barrier_wait(&barrier);
    pthread_mutex_lock(&mutex);
    struct timespec until;
    clock_gettime(CLOCK_REALTIME, &until);
    pthread_cond_timedwait(&condition, &mutex, &until);
    pthread_cond_broadcast(&condition);
    pthread_mutex_unlock(&mutex);
    sem_wait(&semaphore);
    sink += sem_trywait(&semaphore) + pthread_equal(thread, pthread_self());
    pthread_join(thread, NULL);
  }
  if (input > 100) {
    pthread_cancel(thread);
    pthread_detach(thread);
    pthread_cond_wait(&condition, &mutex);
    pthread_exit(NULL);
  }
  pthread_rwlock_wrlock(&rwlock);
  pthread_rwlock_unlock(&rwlock);
  sink += pthread_mutex_trylock(&mutex);
  pthread_mutex_unlock(&mutex);
  pthread_attr_destroy(&attributes);
  pthread_barrier_destroy(&barrier);
  sem_destroy(&semaphore);
}

static void network(const char *text) {
  struct addrinfo hints = {0}, *found = NULL;
  hints.ai_socktype = SOCK_STREAM;
  if (getaddrinfo("127.0.0.1", "80", &hints, &found) == 0) {
    char host[64], service[32];
    getnameinfo(found->ai_addr, found->ai_addrlen, host, sizeof host, service,
                sizeof service, NI_NUMERICHOST);
    freeaddrinfo(found);
  }
  sink += strlen(gai_strerror(EAI_FAIL));
  unsigned char address[16];
  char printed[64];
  sink += inet_pton(AF_INET6, "::1", address);
  inet_ntop(AF_INET6, address, printed, sizeof printed);
  sink += inet_addr(text) + htons(input) + htonl(input) + ntohs(input);
  if (input > 100) {
    sink += (long)gethostbyname(text) + (long)getservbyname("http", "tcp");
    int server = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in name = {0};
    socklen_t size = sizeof name;
    int yes = 1;
    setsockopt(server, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);
    bind(server, (struct sockaddr *)&name, size);
    listen(server, 1);
    int client = accept(server, (struct sockaddr *)&name, &size);
    connect(client, (struct sockaddr *)&name, size);
    getsockname(client, (struct sockaddr *)&name, &size);
    sink += send(client, "x", 1, 0) + recv(client, printed, 1, 0) +
            sendto(client, "x", 1, 0, (struct sockaddr *)&name, size) +
            recvfrom(client, printed, 1, 0, NULL, NULL);
    shutdown(client, SHUT_RDWR);
  }
}

static void relaxed(void) {
#ifndef NO_RELAX
  sink += relax_one_globals(input) + relax_one_tls_general(input) +
          relax_one_tls_local(input) + relax_one_tls_initial(input) +
          (long)relax_one_address(input) + relax_one_compare(relax_helper);
  relax_one_weak(input);
  sink += relax_two_globals(input) + relax_two_tls_general(input) +
          relax_two_tls_local(input) + relax_two_tls_initial(input) +
          (long)relax_two_address(input) + relax_two_compare(relax_helper);
  relax_two_weak(input);
#endif
}

int main(int argc, char **argv) {
  const char *text = argc > 1 ? argv[1] : "/etc/hostname";
  char *scratch = program_allocate(64);
  scratch = realloc(scratch, 128);
  free(scratch);
  free(calloc(4, 16));
  void *aligned = NULL;
  if (posix_memalign(&aligned, 64, 64) == 0)
    free(aligned);
  free(aligned_alloc(32, 64));
  strings(argv);
  numbers(text);
  streams(text);
  times();
  characters(text);
  patterns(text);
  files(text, argc, argv);
  processes(argv);
  threads();
  network(text);
  relaxed();
  program_log("%ld %d\n", sink, errno);
  atexit(relaxed);
  exit((int)sink & 1);
}
