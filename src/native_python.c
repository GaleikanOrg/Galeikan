#define _GNU_SOURCE
#include <errno.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wchar.h>
#else
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#endif

#define GAK_PY_LIMIT 1048576
#define GAK_PY_ARGS 64
#define GAK_PY_TIMEOUT_MS 10000
#define GAK_PY_MEMORY_LIMIT (64u * 1024u * 1024u)

/* The compiler replaces this marker with the bounded Python runner bytes. */
static const char gak_python_runner[] = { __GAK_PYTHON_RUNNER_BYTES__, 0 };

#ifdef _WIN32
extern wchar_t *gak_python_executable;
static HANDLE gak_py_input;
static HANDLE gak_py_output;
static PROCESS_INFORMATION gak_py_process;
#else
extern char *gak_python_executable;
static int gak_py_input = -1;
static int gak_py_output = -1;
static pid_t gak_py_pid = -1;
#endif

typedef struct {
    uint64_t kind;
    uint64_t value;
} GakPythonArgument;

typedef struct {
    char operation;
    const uint8_t *module;
    const uint8_t *digest;
    const uint8_t *function;
    uint64_t expected;
    size_t count;
    GakPythonArgument args[GAK_PY_ARGS];
} GakPythonRequest;

typedef struct {
    uint64_t kind;
    uint64_t value;
} GakPythonResult;

extern int64_t gak_native_text_length(const uint8_t *box);
extern int gak_native_text_slice_bounds(const uint8_t *box, int64_t start,
                                        int64_t count, uint64_t bounds[2]);

uint8_t *gak_python_error;
static int gak_py_started;
static size_t gak_py_allocated;
/* Typed calls read this immediately; dynamically typed bindings retain a snapshot. */
static GakPythonResult gak_py_result;

static uint8_t *gak_py_box(const char *data, size_t size) {
    if (size > GAK_PY_LIMIT || gak_py_allocated > GAK_PY_MEMORY_LIMIT - 8 ||
        size > GAK_PY_MEMORY_LIMIT - 8 - gak_py_allocated) return NULL;
    uint8_t *box = malloc(size + 8);
    if (!box) return NULL;
    gak_py_allocated += size + 8;
    uint64_t length = (uint64_t)size;
    memcpy(box, &length, 8);
    memcpy(box + 8, data, size);
    return box;
}

static void gak_py_fail(const char *format, ...) {
    char message[4096];
    va_list args;
    va_start(args, format);
    int size = vsnprintf(message, sizeof(message), format, args);
    va_end(args);
    if (size < 0) size = 0;
    if ((size_t)size >= sizeof(message)) size = (int)sizeof(message) - 1;
    gak_python_error = gak_py_box(message, (size_t)size);
    if (!gak_python_error) {
        static const struct { uint64_t size; char text[25]; } oom = {24, "native allocation failed"};
        gak_python_error = (uint8_t *)&oom;
    }
}

static GakPythonResult *gak_py_snapshot(const GakPythonResult *result) {
    if (gak_py_allocated > GAK_PY_MEMORY_LIMIT - sizeof(GakPythonResult)) {
        gak_py_fail("native Python result memory exceeds 64 MiB");
        return NULL;
    }
    GakPythonResult *snapshot = malloc(sizeof(GakPythonResult));
    if (!snapshot) {
        gak_py_fail("native allocation failed");
        return NULL;
    }
    gak_py_allocated += sizeof(GakPythonResult);
    *snapshot = *result;
    return snapshot;
}

static int gak_py_hex(char *target, size_t available, const uint8_t *source, size_t size) {
    static const char digits[] = "0123456789abcdef";
    if (size > available / 2) return -1;
    for (size_t index = 0; index < size; index++) {
        target[index * 2] = digits[source[index] >> 4];
        target[index * 2 + 1] = digits[source[index] & 15];
    }
    return (int)(size * 2);
}

static int gak_py_nibble(char value) {
    if (value >= '0' && value <= '9') return value - '0';
    if (value >= 'a' && value <= 'f') return value - 'a' + 10;
    return -1;
}

static int gak_py_unhex(uint8_t *target, const char *source, size_t length) {
    if (length & 1) return -1;
    for (size_t index = 0; index < length; index += 2) {
        int high = gak_py_nibble(source[index]);
        int low = gak_py_nibble(source[index + 1]);
        if (high < 0 || low < 0) return -1;
        target[index / 2] = (uint8_t)((high << 4) | low);
    }
    return 0;
}

static int gak_py_append(char *buffer, size_t *used, const char *value, size_t length) {
    if (length > GAK_PY_LIMIT - *used) return -1;
    memcpy(buffer + *used, value, length);
    *used += length;
    return 0;
}

static int gak_py_append_hex(char *buffer, size_t *used, const uint8_t *value, size_t length) {
    if (length > (GAK_PY_LIMIT - *used) / 2) return -1;
    int size = gak_py_hex(buffer + *used, GAK_PY_LIMIT - *used, value, length);
    if (size < 0) return -1;
    *used += (size_t)size;
    return 0;
}

static uint64_t gak_py_length(const uint8_t *box) {
    uint64_t size;
    memcpy(&size, box, 8);
    return size;
}

void *gak_python_request_new(const uint8_t *module, const uint8_t *digest,
                             const uint8_t *function, uint64_t expected) {
    gak_python_error = NULL;
    if (expected < 1 || expected > 12) {
        gak_py_fail("invalid native Python result type");
        return NULL;
    }
    GakPythonRequest *request = calloc(1, sizeof(*request));
    if (!request) {
        gak_py_fail("native allocation failed");
        return NULL;
    }
    request->module = module;
    request->digest = digest;
    request->function = function;
    request->expected = expected;
    request->operation = expected == 11 ? 'V' : 'C';
    return request;
}

void *gak_python_request_get(const uint8_t *module, const uint8_t *digest,
                             const uint8_t *name, uint64_t expected) {
    GakPythonRequest *request = gak_python_request_new(module, digest, name, expected);
    if (request) request->operation = 'G';
    return request;
}

void *gak_python_request_arg(void *pointer, uint64_t kind, uint64_t value) {
    GakPythonRequest *request = pointer;
    if (!request || request->count >= GAK_PY_ARGS || kind < 1 || kind > 10) {
        gak_py_fail("invalid native Python argument");
        return NULL;
    }
    request->args[request->count++] = (GakPythonArgument){kind, value};
    return request;
}

static char gak_py_kind(uint64_t kind) {
    switch (kind) {
        case 1: return 'i';
        case 2: return 'u';
        case 3: return 'b';
        case 4: return 's';
        case 5: return 'x';
        case 6: return 'I';
        case 7: return 'U';
        case 8: return 'B';
        case 9: return 'S';
        case 10: return 'X';
        case 11: return 'v';
        case 12: return 'a';
        default: return 0;
    }
}

static uint64_t gak_py_type_from_kind(char kind) {
    for (uint64_t type = 1; type <= 10; type++) {
        if (gak_py_kind(type) == kind) return type;
    }
    return 0;
}

static int gak_py_append_u32(char *buffer, size_t *used, uint32_t value) {
    uint8_t little[4];
    for (size_t byte = 0; byte < 4; byte++) little[byte] = (uint8_t)(value >> (byte * 8));
    return gak_py_append_hex(buffer, used, little, sizeof(little));
}

static int gak_py_append_u64(char *buffer, size_t *used, uint64_t value) {
    uint8_t little[8];
    for (size_t byte = 0; byte < 8; byte++) little[byte] = (uint8_t)(value >> (byte * 8));
    return gak_py_append_hex(buffer, used, little, sizeof(little));
}

static int gak_py_append_list(char *buffer, size_t *used, uint64_t kind, uint64_t value) {
    const uint64_t *list = (const uint64_t *)(uintptr_t)value;
    if (!list || list[0] > 100000 || gak_py_append_u32(buffer, used, (uint32_t)list[0]) < 0)
        return -1;
    for (uint64_t index = 0; index < list[0]; index++) {
        uint64_t item = list[index + 1];
        if (kind == 6 || kind == 7) {
            if (gak_py_append_u64(buffer, used, item) < 0) return -1;
        } else if (kind == 8) {
            if (item > 1) return -1;
            uint8_t flag = (uint8_t)item;
            if (gak_py_append_hex(buffer, used, &flag, 1) < 0) return -1;
        } else {
            const uint8_t *box = (const uint8_t *)(uintptr_t)item;
            if (!box) return -1;
            uint64_t length = gak_py_length(box);
            if (length > 500000 || gak_py_append_u32(buffer, used, (uint32_t)length) < 0 ||
                gak_py_append_hex(buffer, used, box + 8, (size_t)length) < 0) return -1;
        }
    }
    return 0;
}

static char *gak_py_encode(const GakPythonRequest *request, size_t *length) {
    char *buffer = malloc(GAK_PY_LIMIT + 1);
    if (!buffer) return NULL;
    size_t used = 0;
    char operation[2] = {request->operation, '\t'};
    if ((request->operation != 'C' && request->operation != 'G' && request->operation != 'V') ||
        (request->operation == 'G' && request->count != 0) ||
        gak_py_append(buffer, &used, operation, sizeof(operation)) < 0 ||
        gak_py_append_hex(buffer, &used, request->module + 8, (size_t)gak_py_length(request->module)) < 0 ||
        gak_py_append(buffer, &used, "\t", 1) < 0 ||
        gak_py_append(buffer, &used, (const char *)request->digest + 8,
                      (size_t)gak_py_length(request->digest)) < 0 ||
        gak_py_append(buffer, &used, "\t", 1) < 0 ||
        gak_py_append_hex(buffer, &used, request->function + 8,
                          (size_t)gak_py_length(request->function)) < 0) goto failed;
    char count[32];
    int count_length = snprintf(count, sizeof(count), "\t%c\t%zu", gak_py_kind(request->expected), request->count);
    if (count_length < 0 || (size_t)count_length >= sizeof(count) ||
        gak_py_append(buffer, &used, count, (size_t)count_length) < 0) goto failed;
    for (size_t index = 0; index < request->count; index++) {
        GakPythonArgument arg = request->args[index];
        char prefix[3] = {'\t', gak_py_kind(arg.kind), ':'};
        if (gak_py_append(buffer, &used, prefix, 3) < 0) goto failed;
        if (arg.kind >= 6) {
            if (gak_py_append_list(buffer, &used, arg.kind, arg.value) < 0) goto failed;
        } else if (arg.kind == 4 || arg.kind == 5) {
            const uint8_t *box = (const uint8_t *)(uintptr_t)arg.value;
            if (!box || gak_py_append_hex(buffer, &used, box + 8,
                                           (size_t)gak_py_length(box)) < 0) goto failed;
        } else if (arg.kind == 3) {
            uint8_t flag = (uint8_t)arg.value;
            if (gak_py_append_hex(buffer, &used, &flag, 1) < 0) goto failed;
        } else {
            if (gak_py_append_u64(buffer, &used, arg.value) < 0) goto failed;
        }
    }
    if (gak_py_append(buffer, &used, "\n", 1) < 0) goto failed;
    buffer[used] = 0;
    *length = used;
    return buffer;
failed:
    free(buffer);
    gak_py_fail("Python request exceeds 1 MiB");
    return NULL;
}

#ifdef _WIN32
static wchar_t *gak_py_wide(const char *utf8) {
    int length = (int)strlen(utf8);
    int count = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8, length, NULL, 0);
    if (!count) return NULL;
    wchar_t *wide = calloc((size_t)count + 1, sizeof(wchar_t));
    if (!wide) return NULL;
    if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8, length, wide, count)) {
        free(wide);
        return NULL;
    }
    return wide;
}

static wchar_t *gak_py_command(void) {
    wchar_t *runner = gak_py_wide(gak_python_runner);
    if (!runner) return NULL;
    wchar_t program[4096];
    DWORD program_length = GetModuleFileNameW(NULL, program, 4096);
    if (!program_length || program_length >= 4096) {
        free(runner);
        return NULL;
    }
    size_t exe = wcslen(gak_python_executable);
    size_t script = wcslen(runner);
    size_t capacity = (exe + script + program_length) * 2 + 32;
    wchar_t *command = calloc(capacity, sizeof(wchar_t));
    if (!command) {
        free(runner);
        return NULL;
    }
    size_t used = 0;
    const wchar_t *parts[] = {gak_python_executable, L"-I", L"-B", L"-c", runner, program};
    for (size_t part = 0; part < 6; part++) {
        if (part) command[used++] = L' ';
        command[used++] = L'"';
        const wchar_t *text = parts[part];
        for (size_t index = 0; text[index]; ) {
            size_t slashes = 0;
            while (text[index] == L'\\') { slashes++; index++; }
            if (text[index] == L'"') {
                for (size_t n = 0; n < slashes * 2 + 1; n++) command[used++] = L'\\';
                command[used++] = L'"';
                index++;
            } else {
                for (size_t n = 0; n < slashes * (text[index] ? 1 : 2); n++) command[used++] = L'\\';
                if (text[index]) command[used++] = text[index++];
            }
        }
        command[used++] = L'"';
    }
    free(runner);
    return command;
}

static void gak_py_stop(void) {
    if (!gak_py_started) return;
    TerminateProcess(gak_py_process.hProcess, 1);
    WaitForSingleObject(gak_py_process.hProcess, 1000);
    CloseHandle(gak_py_input);
    CloseHandle(gak_py_output);
    CloseHandle(gak_py_process.hThread);
    CloseHandle(gak_py_process.hProcess);
    gak_py_started = 0;
}

static int gak_py_start(void) {
    SECURITY_ATTRIBUTES inherit = {sizeof(inherit), NULL, TRUE};
    HANDLE child_input = NULL, parent_input = NULL;
    HANDLE parent_output = NULL, child_output = NULL;
    if (!CreatePipe(&child_input, &parent_input, &inherit, 0) ||
        !CreatePipe(&parent_output, &child_output, &inherit, 0)) goto failed;
    if (!SetHandleInformation(parent_input, HANDLE_FLAG_INHERIT, 0) ||
        !SetHandleInformation(parent_output, HANDLE_FLAG_INHERIT, 0)) goto failed;
    wchar_t *command = gak_py_command();
    if (!command) goto failed;
    STARTUPINFOW startup = {0};
    startup.cb = sizeof(startup);
    startup.dwFlags = STARTF_USESTDHANDLES;
    startup.hStdInput = child_input;
    startup.hStdOutput = child_output;
    startup.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    memset(&gak_py_process, 0, sizeof(gak_py_process));
    BOOL started = CreateProcessW(NULL, command, NULL, NULL, TRUE,
                                  CREATE_NO_WINDOW, NULL, NULL, &startup, &gak_py_process);
    free(command);
    CloseHandle(child_input);
    CloseHandle(child_output);
    if (!started) {
        CloseHandle(parent_input);
        CloseHandle(parent_output);
        gak_py_fail("cannot start Python worker");
        return -1;
    }
    gak_py_input = parent_input;
    gak_py_output = parent_output;
    gak_py_started = 1;
    atexit(gak_py_stop);
    return 0;
failed:
    if (child_input) CloseHandle(child_input);
    if (parent_input) CloseHandle(parent_input);
    if (parent_output) CloseHandle(parent_output);
    if (child_output) CloseHandle(child_output);
    gak_py_fail("cannot create Python worker pipes");
    return -1;
}

typedef struct {
    const char *request;
    size_t length;
    char *response;
    size_t used;
    int failed;
} GakPythonIo;

static DWORD WINAPI gak_py_io(void *opaque) {
    GakPythonIo *io = opaque;
    size_t sent = 0;
    while (sent < io->length) {
        DWORD count = 0;
        DWORD portion = (DWORD)((io->length - sent) > 65536 ? 65536 : io->length - sent);
        if (!WriteFile(gak_py_input, io->request + sent, portion, &count, NULL) || !count) {
            io->failed = 1;
            return 1;
        }
        sent += count;
    }
    while (io->used < GAK_PY_LIMIT) {
        DWORD count = 0;
        DWORD portion = (DWORD)((GAK_PY_LIMIT - io->used) > 4096 ? 4096 : GAK_PY_LIMIT - io->used);
        if (!ReadFile(gak_py_output, io->response + io->used, portion, &count, NULL) || !count) {
            io->failed = 1;
            return 1;
        }
        if (memchr(io->response + io->used, '\n', count)) {
            io->used += count;
            return 0;
        }
        io->used += count;
    }
    io->failed = 1;
    return 1;
}

static int gak_py_exchange(const char *request, size_t length, char *response, size_t *used) {
    GakPythonIo io = {request, length, response, 0, 0};
    HANDLE thread = CreateThread(NULL, 0, gak_py_io, &io, 0, NULL);
    if (!thread) { gak_py_fail("cannot start Python I/O"); return -1; }
    DWORD status = WaitForSingleObject(thread, GAK_PY_TIMEOUT_MS);
    if (status != WAIT_OBJECT_0) {
        gak_py_stop();
        if (WaitForSingleObject(thread, 1000) != WAIT_OBJECT_0) {
            TerminateThread(thread, 1);
            WaitForSingleObject(thread, INFINITE);
        }
        CloseHandle(thread);
        gak_py_fail("Python call timed out after 10 seconds");
        return -1;
    }
    CloseHandle(thread);
    if (io.failed) {
        gak_py_stop();
        gak_py_fail("Python worker communication failed");
        return -1;
    }
    *used = io.used;
    return 0;
}

#else
static void gak_py_stop(void) {
    if (!gak_py_started) return;
    kill(gak_py_pid, SIGKILL);
    waitpid(gak_py_pid, NULL, 0);
    close(gak_py_input);
    close(gak_py_output);
    gak_py_started = 0;
}

static int gak_py_start(void) {
    char program[4096];
    ssize_t program_length = readlink("/proc/self/exe", program, sizeof(program) - 1);
    if (program_length <= 0 || (size_t)program_length >= sizeof(program) - 1) {
        gak_py_fail("cannot locate native executable for Python imports");
        return -1;
    }
    program[program_length] = 0;
    int input[2], output[2];
    if (pipe2(input, O_CLOEXEC) != 0) {
        gak_py_fail("cannot create Python worker pipes");
        return -1;
    }
    if (pipe2(output, O_CLOEXEC) != 0) {
        close(input[0]); close(input[1]);
        gak_py_fail("cannot create Python worker pipes");
        return -1;
    }
    pid_t pid = fork();
    if (pid < 0) {
        close(input[0]); close(input[1]); close(output[0]); close(output[1]);
        gak_py_fail("cannot start Python worker");
        return -1;
    }
    if (pid == 0) {
        dup2(input[0], STDIN_FILENO);
        dup2(output[1], STDOUT_FILENO);
        close(input[0]); close(input[1]); close(output[0]); close(output[1]);
        char *const args[] = {gak_python_executable, "-I", "-B", "-c", (char *)gak_python_runner, program, NULL};
        execvp(gak_python_executable, args);
        _exit(127);
    }
    close(input[0]); close(output[1]);
    gak_py_input = input[1];
    gak_py_output = output[0];
    fcntl(gak_py_input, F_SETFL, fcntl(gak_py_input, F_GETFL) | O_NONBLOCK);
    fcntl(gak_py_output, F_SETFL, fcntl(gak_py_output, F_GETFL) | O_NONBLOCK);
    gak_py_pid = pid;
    gak_py_started = 1;
    atexit(gak_py_stop);
    return 0;
}

static int gak_py_wait(int fd, short events, int64_t deadline) {
    for (;;) {
        struct timespec now;
        clock_gettime(CLOCK_MONOTONIC, &now);
        int64_t elapsed = (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
        int64_t remaining = deadline - elapsed;
        if (remaining <= 0) return 0;
        struct pollfd item = {fd, events, 0};
        int result = poll(&item, 1, (int)remaining);
        if (result < 0 && errno == EINTR) continue;
        if (result <= 0) return result;
        if (item.revents & events) return 1;
        if (item.revents & (POLLERR | POLLHUP | POLLNVAL)) return -1;
    }
}

static int gak_py_exchange(const char *request, size_t length, char *response, size_t *used) {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    int64_t deadline = (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000 + GAK_PY_TIMEOUT_MS;
    struct sigaction old, ignore = {0};
    ignore.sa_handler = SIG_IGN;
    sigaction(SIGPIPE, &ignore, &old);
    size_t sent = 0;
    while (sent < length) {
        int ready = gak_py_wait(gak_py_input, POLLOUT, deadline);
        if (ready <= 0) goto failed;
        ssize_t count = write(gak_py_input, request + sent, length - sent);
        if (count < 0 && (errno == EINTR || errno == EAGAIN)) continue;
        if (count <= 0) goto failed;
        sent += (size_t)count;
    }
    sigaction(SIGPIPE, &old, NULL);
    *used = 0;
    while (*used < GAK_PY_LIMIT) {
        int ready = gak_py_wait(gak_py_output, POLLIN, deadline);
        if (ready <= 0) goto failed_read;
        ssize_t count = read(gak_py_output, response + *used, GAK_PY_LIMIT - *used);
        if (count < 0 && (errno == EINTR || errno == EAGAIN)) continue;
        if (count <= 0) goto failed_read;
        if (memchr(response + *used, '\n', (size_t)count)) {
            *used += (size_t)count;
            return 0;
        }
        *used += (size_t)count;
    }
failed_read:
    gak_py_stop();
    gak_py_fail("Python worker communication failed or timed out");
    return -1;
failed:
    sigaction(SIGPIPE, &old, NULL);
    goto failed_read;
}
#endif

static uint32_t gak_py_u32(const uint8_t *bytes) {
    return (uint32_t)bytes[0] | ((uint32_t)bytes[1] << 8) |
           ((uint32_t)bytes[2] << 16) | ((uint32_t)bytes[3] << 24);
}

static int gak_py_list_items(const uint8_t *bytes, size_t size, uint64_t expected,
                             uint64_t *list) {
    if (size < 4) return -1;
    uint32_t count = gak_py_u32(bytes);
    if (count > 100000) return -1;
    size_t offset = 4;
    for (uint32_t index = 0; index < count; index++) {
        size_t length;
        if (expected == 6 || expected == 7) {
            length = 8;
        } else if (expected == 8) {
            length = 1;
        } else {
            if (size - offset < 4) return -1;
            length = gak_py_u32(bytes + offset);
            offset += 4;
            if (length > 500000) return -1;
        }
        if (length > size - offset) return -1;
        if (expected == 8 && bytes[offset] > 1) return -1;
        if (list) {
            if (expected == 9 || expected == 10) {
                uint8_t *box = gak_py_box((const char *)bytes + offset, length);
                if (!box) return -1;
                list[index + 1] = (uint64_t)(uintptr_t)box;
            } else {
                uint64_t value = 0;
                for (size_t byte = 0; byte < length; byte++)
                    value |= (uint64_t)bytes[offset + byte] << (byte * 8);
                list[index + 1] = value;
            }
        }
        offset += length;
    }
    return offset == size ? (int)count : -1;
}

static uint64_t *gak_py_decode_list(const uint8_t *bytes, size_t size, uint64_t expected) {
    int count = gak_py_list_items(bytes, size, expected, NULL);
    if (count < 0) {
        gak_py_fail("invalid Python worker list");
        return NULL;
    }
    size_t allocation = ((size_t)count + 1) * sizeof(uint64_t);
    if (allocation > GAK_PY_MEMORY_LIMIT - gak_py_allocated) {
        gak_py_fail("native Python result memory exceeds 64 MiB");
        return NULL;
    }
    uint64_t *list = calloc((size_t)count + 1, sizeof(uint64_t));
    if (!list) {
        gak_py_fail("native allocation failed");
        return NULL;
    }
    gak_py_allocated += allocation;
    list[0] = (uint64_t)count;
    if (gak_py_list_items(bytes, size, expected, list) < 0) {
        if (expected == 9 || expected == 10) {
            for (int index = 0; index < count; index++) {
                uint8_t *box = (uint8_t *)(uintptr_t)list[index + 1];
                if (box) {
                    gak_py_allocated -= (size_t)gak_py_length(box) + 8;
                    free(box);
                }
            }
        }
        gak_py_allocated -= allocation;
        free(list);
        gak_py_fail("native Python result memory exceeds 64 MiB");
        return NULL;
    }
    return list;
}

static GakPythonResult *gak_py_decode(char *response, size_t size, uint64_t expected) {
    int dynamic = expected == 12;
    char *newline = memchr(response, '\n', size);
    if (!newline || newline != response + size - 1) {
        gak_py_fail("invalid Python worker response");
        return NULL;
    }
    *newline = 0;
    if (size >= 2 && response[0] == 'E' && response[1] == '\t') {
        size_t hex_size = size - 3;
        char *message = malloc(hex_size / 2 + 1);
        if (!message) { gak_py_fail("native allocation failed"); return NULL; }
        if (gak_py_unhex((uint8_t *)message, response + 2, hex_size) != 0) {
            free(message);
            gak_py_fail("invalid Python worker error");
            return NULL;
        }
        message[hex_size / 2] = 0;
        gak_py_fail("Python call failed: %s", message);
        free(message);
        return NULL;
    }
    if (size < 5 || response[0] != 'O' || response[1] != '\t' || response[3] != '\t') {
        gak_py_fail("invalid Python worker response");
        return NULL;
    }
    char kind = response[2];
    if (expected == 12) {
        expected = gak_py_type_from_kind(kind);
        if (!expected) {
            gak_py_fail("unsupported dynamic Python result type");
            return NULL;
        }
    }
    if (kind != gak_py_kind(expected) && !(expected == 2 && kind == 'i')) {
        gak_py_fail("Python result does not match the declared Galeikan type");
        return NULL;
    }
    size_t hex_size = size - 5;
    if (expected == 11) {
        if (hex_size != 0) {
            gak_py_fail("invalid Python worker value");
            return NULL;
        }
        return &gak_py_result;
    }
    if (hex_size & 1 || hex_size > GAK_PY_LIMIT - 5) {
        gak_py_fail("invalid Python worker value");
        return NULL;
    }
    size_t length = hex_size / 2;
    if (((expected == 1 || expected == 2) && length != 8) ||
        (expected == 3 && length != 1)) {
        gak_py_fail("invalid Python worker scalar");
        return NULL;
    }
    uint8_t *bytes = malloc(length ? length : 1);
    if (!bytes) { gak_py_fail("native allocation failed"); return NULL; }
    if (gak_py_unhex(bytes, response + 4, hex_size) != 0) {
        free(bytes);
        gak_py_fail("invalid Python worker value");
        return NULL;
    }
    if (expected == 2 && kind == 'i' && (length != 8 || (bytes[7] & 0x80))) {
        free(bytes);
        gak_py_fail("Python result does not match the declared Galeikan type");
        return NULL;
    }
    if (expected >= 6) {
        uint64_t *list = gak_py_decode_list(bytes, length, expected);
        if (!list) {
            free(bytes);
            return NULL;
        }
        gak_py_result.value = (uint64_t)(uintptr_t)list;
    } else if (expected == 4 || expected == 5) {
        uint8_t *box = gak_py_box((char *)bytes, length);
        if (!box) {
            free(bytes);
            gak_py_fail("native allocation failed");
            return NULL;
        }
        gak_py_result.value = (uint64_t)(uintptr_t)box;
    } else {
        if (expected == 3 && bytes[0] > 1) {
            free(bytes);
            gak_py_fail("invalid Python worker boolean");
            return NULL;
        }
        uint64_t value = 0;
        for (size_t index = 0; index < length; index++) value |= (uint64_t)bytes[index] << (index * 8);
        gak_py_result.value = value;
    }
    gak_py_result.kind = expected;
    free(bytes);
    if (dynamic) {
        return gak_py_snapshot(&gak_py_result);
    }
    return &gak_py_result;
}

void *gak_python_box_value(uint64_t kind, uint64_t value) {
    gak_python_error = NULL;
    if (kind < 1 || (kind > 10 && kind != 13)) {
        gak_py_fail("unsupported Galeikan value for Python binding");
        return NULL;
    }
    GakPythonResult result = {kind, value};
    return gak_py_snapshot(&result);
}

void *gak_python_dynamic_list(uint64_t *list) {
    gak_python_error = NULL;
    if (!list || list[0] == 0 || list[0] > 100000) {
        gak_py_fail("invalid dynamic Python list");
        return NULL;
    }
    static const char *names[] = {"", "i64", "u64", "bool", "str", "bytes"};
    uint64_t kind = 0;
    for (uint64_t index = 0; index < list[0]; index++) {
        const GakPythonResult *item = (const GakPythonResult *)(uintptr_t)list[index + 1];
        if (!item || item->kind < 1 || item->kind > 5) {
            gak_py_fail("nested lists and Result values are not supported as list elements");
            return NULL;
        }
        if (kind && kind != item->kind) {
            gak_py_fail("list elements must have one type, got %s and %s",
                        names[kind], names[item->kind]);
            return NULL;
        }
        kind = item->kind;
        list[index + 1] = item->value;
    }
    GakPythonResult result = {kind + 5, (uint64_t)(uintptr_t)list};
    return gak_py_snapshot(&result);
}

/* std.list operations use the same flat, homogeneous list layout as the worker. */
void *gak_python_dynamic_list_op(const GakPythonResult *left,
                                 const GakPythonResult *right, uint64_t operation) {
    gak_python_error = NULL;
    if (!left || left->kind < 6 || left->kind > 10 || !left->value) {
        gak_py_fail("list operation needs a List value");
        return NULL;
    }
    const uint64_t *items = (const uint64_t *)(uintptr_t)left->value;
    uint64_t count = items[0];
    if (count > 100000) {
        gak_py_fail("list exceeds 100000 items");
        return NULL;
    }
    if (operation == 1) { /* count */
        GakPythonResult result = {1, count};
        return gak_py_snapshot(&result);
    }
    if (!right) {
        gak_py_fail("list operation needs a second value");
        return NULL;
    }
    if (operation == 4 || operation == 5) { /* contains, index_of */
        const char *name = operation == 4 ? "contains" : "index_of";
        if (right->kind < 1 || right->kind > 5) {
            gak_py_fail("list.%s needs an i64, u64, bool, str, or bytes value", name);
            return NULL;
        }
        for (uint64_t index = 0; index < count; index++) {
            if (left->kind != right->kind + 5) {
                gak_py_fail("equality needs two values of the same scalar type");
                return NULL;
            }
            int equal = 0;
            if (right->kind == 4 || right->kind == 5) {
                const uint8_t *one = (const uint8_t *)(uintptr_t)items[index + 1];
                const uint8_t *two = (const uint8_t *)(uintptr_t)right->value;
                if (!one || !two) {
                    gak_py_fail("invalid dynamic Python operand");
                    return NULL;
                }
                uint64_t one_size, two_size;
                memcpy(&one_size, one, 8);
                memcpy(&two_size, two, 8);
                equal = one_size == two_size && memcmp(one + 8, two + 8, (size_t)one_size) == 0;
            } else {
                equal = items[index + 1] == right->value;
            }
            if (equal) {
                GakPythonResult result = {operation == 4 ? 3 : 1,
                                          operation == 4 ? 1 : index};
                return gak_py_snapshot(&result);
            }
        }
        GakPythonResult result = {operation == 4 ? 3 : 1,
                                  operation == 4 ? 0 : UINT64_MAX};
        return gak_py_snapshot(&result);
    }
    uint64_t added = 0;
    uint64_t kind = left->kind;
    const uint64_t *other = NULL;
    if (operation == 2) { /* append */
        if (right->kind < 1 || right->kind > 5) {
            gak_py_fail("list.append cannot add nested List or Result");
            return NULL;
        }
        if (count && kind != right->kind + 5) {
            gak_py_fail("list.append element type mismatch");
            return NULL;
        }
        kind = count ? kind : right->kind + 5;
        added = 1;
    } else if (operation == 3) { /* concat */
        if (right->kind < 6 || right->kind > 10 || !right->value) {
            gak_py_fail("list.concat needs List values");
            return NULL;
        }
        other = (const uint64_t *)(uintptr_t)right->value;
        added = other[0];
        if (added > 100000) {
            gak_py_fail("list exceeds 100000 items");
            return NULL;
        }
        if (count && added && kind != right->kind) {
            gak_py_fail("list.concat element type mismatch");
            return NULL;
        }
        if (!count) kind = right->kind;
    } else {
        gak_py_fail("invalid list operation");
        return NULL;
    }
    if (added > 100000 - count) {
        gak_py_fail("list exceeds 100000 items");
        return NULL;
    }
    size_t bytes = (size_t)(count + added + 1) * sizeof(uint64_t);
    if (bytes > GAK_PY_MEMORY_LIMIT - gak_py_allocated) {
        gak_py_fail("native Python result memory exceeds 64 MiB");
        return NULL;
    }
    uint64_t *result_items = malloc(bytes);
    if (!result_items) {
        gak_py_fail("native allocation failed");
        return NULL;
    }
    gak_py_allocated += bytes;
    result_items[0] = count + added;
    memcpy(result_items + 1, items + 1, (size_t)count * sizeof(uint64_t));
    if (operation == 2) {
        result_items[count + 1] = right->value;
    } else {
        memcpy(result_items + count + 1, other + 1, (size_t)added * sizeof(uint64_t));
    }
    GakPythonResult result = {kind, (uint64_t)(uintptr_t)result_items};
    return gak_py_snapshot(&result);
}

void *gak_python_dynamic_length(const GakPythonResult *value) {
    gak_python_error = NULL;
    if (!value) {
        gak_py_fail("invalid dynamic Python value");
        return NULL;
    }
    if (value->kind != 4 && value->kind != 5 && value->kind != 13 &&
        (value->kind < 6 || value->kind > 10)) {
        gak_py_fail("len expects List, Offsets, Regions, bytes, Source, or str");
        return NULL;
    }
    const uint64_t *box = (const uint64_t *)(uintptr_t)value->value;
    if (!box) {
        gak_py_fail("invalid dynamic Python value");
        return NULL;
    }
    GakPythonResult result = {1, 0};
    if (value->kind == 4) {
        result.value = (uint64_t)gak_native_text_length((const uint8_t *)box);
    } else if (value->kind == 5 || (value->kind >= 6 && value->kind <= 10)) {
        result.value = box[0];
    } else if (value->kind == 13) {
        if (box[3] < box[2]) {
            gak_py_fail("invalid dynamic Source");
            return NULL;
        }
        result.value = box[3] - box[2];
    }
    return gak_py_snapshot(&result);
}

void *gak_python_dynamic_iter_length(const GakPythonResult *value) {
    gak_python_error = NULL;
    if (!value || (value->kind != 4 && value->kind != 5 && value->kind != 13 &&
                   (value->kind < 6 || value->kind > 10))) {
        gak_py_fail("for expects a List, Offsets, bytes, Source, str, Disassembly, or Regions");
        return NULL;
    }
    return gak_python_dynamic_length(value);
}

void *gak_python_dynamic_integer_convert(const GakPythonResult *value,
                                         uint64_t target_kind) {
    gak_python_error = NULL;
    if (target_kind != 1 && target_kind != 2) {
        gak_py_fail("invalid integer conversion target");
        return NULL;
    }
    const char *name = target_kind == 1 ? "i64" : "u64";
    if (!value || (value->kind != 1 && value->kind != 2)) {
        gak_py_fail("%s expects i64 or u64", name);
        return NULL;
    }
    if (target_kind == 1 && value->kind == 2 && value->value > INT64_MAX) {
        gak_py_fail("i64 conversion out of range");
        return NULL;
    }
    if (target_kind == 2 && value->kind == 1 && (int64_t)value->value < 0) {
        gak_py_fail("u64 conversion out of range");
        return NULL;
    }
    GakPythonResult result = {target_kind, value->value};
    return gak_py_snapshot(&result);
}

void *gak_python_dynamic_index(const GakPythonResult *value, int64_t index) {
    gak_python_error = NULL;
    if (!value) {
        gak_py_fail("invalid dynamic Python value");
        return NULL;
    }
    if (value->kind != 4 && value->kind != 5 && value->kind != 13 &&
        (value->kind < 6 || value->kind > 10)) {
        gak_py_fail("indexing expects List, Offsets, Regions, bytes, Source, or str");
        return NULL;
    }
    const uint64_t *box = (const uint64_t *)(uintptr_t)value->value;
    if (!box) {
        gak_py_fail("invalid dynamic Python value");
        return NULL;
    }
    GakPythonResult result = {0, 0};
    if (value->kind >= 6 && value->kind <= 10) {
        if (index < 0 || (uint64_t)index >= box[0]) {
            gak_py_fail("list index out of range");
            return NULL;
        }
        result.kind = value->kind - 5;
        result.value = box[(uint64_t)index + 1];
    } else if (value->kind == 5) {
        if (index < 0 || (uint64_t)index >= box[0]) {
            gak_py_fail("byte index out of range");
            return NULL;
        }
        result.kind = 1;
        result.value = ((const uint8_t *)box)[(uint64_t)index + 8];
    } else if (value->kind == 13) {
        if (box[3] < box[2] || index < 0 || (uint64_t)index >= box[3] - box[2] || !box[0]) {
            gak_py_fail("Source index out of range");
            return NULL;
        }
        const uint64_t *backing = (const uint64_t *)(uintptr_t)box[0];
        if (box[2] > backing[0] || (uint64_t)index >= backing[0] - box[2]) {
            gak_py_fail("Source index out of range");
            return NULL;
        }
        result.kind = 1;
        result.value = ((const uint8_t *)backing)[8 + box[2] + (uint64_t)index];
    } else if (value->kind == 4) {
        uint64_t bounds[2];
        if (!gak_native_text_slice_bounds((const uint8_t *)box, index, 1, bounds)) {
            gak_py_fail("text index out of range");
            return NULL;
        }
        uint8_t *character = gak_py_box(
            (const char *)box + 8 + bounds[0], (size_t)bounds[1]);
        if (!character) {
            gak_py_fail("native Python result memory exceeds 64 MiB");
            return NULL;
        }
        result.kind = 4;
        result.value = (uint64_t)(uintptr_t)character;
    }
    return gak_py_snapshot(&result);
}

void *gak_python_dynamic_slice(const GakPythonResult *value, int64_t start,
                               int64_t end) {
    gak_python_error = NULL;
    if (start < 0) {
        gak_py_fail("slice start must not be negative");
        return NULL;
    }
    if (!value || (value->kind != 4 && value->kind != 5 &&
                   (value->kind < 6 || value->kind > 10))) {
        gak_py_fail("slicing expects List, Offsets, Regions, bytes, Source, or str");
        return NULL;
    }
    const uint64_t *box = (const uint64_t *)(uintptr_t)value->value;
    if (!box) {
        gak_py_fail("invalid dynamic Python value");
        return NULL;
    }
    int64_t length = value->kind == 4 ?
        gak_native_text_length((const uint8_t *)box) : (int64_t)box[0];
    if (end == -1) end = length;
    if (end < 0 || start > end || end > length) {
        gak_py_fail("slice out of range");
        return NULL;
    }
    GakPythonResult result = {value->kind, 0};
    uint64_t first = (uint64_t)start;
    uint64_t count = (uint64_t)(end - start);
    if (value->kind >= 6 && value->kind <= 10) {
        size_t bytes = ((size_t)count + 1) * sizeof(uint64_t);
        if (bytes > GAK_PY_MEMORY_LIMIT - gak_py_allocated) {
            gak_py_fail("native Python result memory exceeds 64 MiB");
            return NULL;
        }
        uint64_t *section = malloc(bytes);
        if (!section) {
            gak_py_fail("native allocation failed");
            return NULL;
        }
        gak_py_allocated += bytes;
        section[0] = count;
        memcpy(section + 1, box + first + 1, (size_t)count * sizeof(uint64_t));
        result.value = (uint64_t)(uintptr_t)section;
    } else if (value->kind == 5) {
        uint8_t *section = gak_py_box(
            (const char *)box + 8 + first, (size_t)count);
        if (!section) {
            gak_py_fail("native Python result memory exceeds 64 MiB");
            return NULL;
        }
        result.value = (uint64_t)(uintptr_t)section;
    } else {
        uint64_t bounds[2];
        if (!gak_native_text_slice_bounds((const uint8_t *)box, start,
                                          end - start, bounds)) {
            gak_py_fail("slice out of range");
            return NULL;
        }
        uint8_t *section = gak_py_box(
            (const char *)box + 8 + bounds[0], (size_t)bounds[1]);
        if (!section) {
            gak_py_fail("native Python result memory exceeds 64 MiB");
            return NULL;
        }
        result.value = (uint64_t)(uintptr_t)section;
    }
    return gak_py_snapshot(&result);
}

/* Unary operation numbers are emitted explicitly by Codegen::python_unary. */
void *gak_python_dynamic_unary(const GakPythonResult *value, uint64_t operation) {
    gak_python_error = NULL;
    if (!value) {
        gak_py_fail("invalid dynamic Python operand");
        return NULL;
    }
    GakPythonResult result = *value;
    switch (operation) {
        case 1: /* signed negation */
            if (value->kind != 1) {
                gak_py_fail("integer expected");
                return NULL;
            }
            if ((int64_t)value->value == INT64_MIN) {
                gak_py_fail("integer overflow");
                return NULL;
            }
            result.value = (uint64_t)(-(int64_t)value->value);
            break;
        case 2: /* bitwise not */
            if (value->kind != 1 && value->kind != 2) {
                gak_py_fail("bitwise not expects i64 or u64");
                return NULL;
            }
            result.value = ~value->value;
            break;
        case 3: /* boolean not */
            if (value->kind != 3) {
                gak_py_fail("boolean expected");
                return NULL;
            }
            result.value = !value->value;
            break;
        case 4: /* boolean condition */
            if (value->kind != 3) {
                gak_py_fail("boolean expected");
                return NULL;
            }
            break;
        default:
            gak_py_fail("invalid dynamic Python unary operator");
            return NULL;
    }
    return gak_py_snapshot(&result);
}

/* Binary operation numbers are emitted explicitly by Codegen::python_binary_op. */
enum {
    GAK_PY_ADD = 1, GAK_PY_SUB, GAK_PY_MUL, GAK_PY_DIV, GAK_PY_REM,
    GAK_PY_BIT_AND, GAK_PY_BIT_OR, GAK_PY_BIT_XOR,
    GAK_PY_SHL, GAK_PY_SHR, GAK_PY_USHR,
    GAK_PY_EQ, GAK_PY_NE, GAK_PY_LT, GAK_PY_LE, GAK_PY_GT, GAK_PY_GE
};

void *gak_python_dynamic_binary(const GakPythonResult *left,
                                const GakPythonResult *right, uint64_t operation) {
    gak_python_error = NULL;
    if (!left || !right) {
        gak_py_fail("invalid dynamic Python operand");
        return NULL;
    }
    uint64_t kind = left->kind;
    uint64_t a = left->value;
    uint64_t b = right->value;
    GakPythonResult result = {kind, 0};
    if (operation == GAK_PY_EQ || operation == GAK_PY_NE) {
        if (kind != right->kind || kind < 1 || kind > 5) {
            gak_py_fail("equality needs two values of the same scalar type");
            return NULL;
        }
        int equal;
        if (kind == 4 || kind == 5) {
            const uint8_t *one = (const uint8_t *)(uintptr_t)a;
            const uint8_t *two = (const uint8_t *)(uintptr_t)b;
            if (!one || !two) {
                gak_py_fail("invalid dynamic Python operand");
                return NULL;
            }
            uint64_t one_size, two_size;
            memcpy(&one_size, one, 8);
            memcpy(&two_size, two, 8);
            equal = one_size == two_size && memcmp(one + 8, two + 8, (size_t)one_size) == 0;
        } else {
            equal = a == b;
        }
        result.kind = 3;
        result.value = (uint64_t)(operation == GAK_PY_EQ ? equal : !equal);
        return gak_py_snapshot(&result);
    }
    if (operation == GAK_PY_ADD && kind == 4 && right->kind == 4) {
        const uint8_t *one = (const uint8_t *)(uintptr_t)a;
        const uint8_t *two = (const uint8_t *)(uintptr_t)b;
        if (!one || !two) {
            gak_py_fail("invalid dynamic Python operand");
            return NULL;
        }
        uint64_t one_size, two_size;
        memcpy(&one_size, one, 8);
        memcpy(&two_size, two, 8);
        if (one_size > GAK_PY_MEMORY_LIMIT - 8 ||
            two_size > GAK_PY_MEMORY_LIMIT - 8 - one_size) {
            gak_py_fail("string memory exceeds 64 MiB");
            return NULL;
        }
        size_t bytes = (size_t)(one_size + two_size + 8);
        if (bytes > GAK_PY_MEMORY_LIMIT - gak_py_allocated) {
            gak_py_fail("string memory exceeds 64 MiB");
            return NULL;
        }
        uint8_t *joined = malloc(bytes);
        if (!joined) {
            gak_py_fail("string allocation failed");
            return NULL;
        }
        uint64_t length = one_size + two_size;
        memcpy(joined, &length, 8);
        memcpy(joined + 8, one + 8, (size_t)one_size);
        memcpy(joined + 8 + one_size, two + 8, (size_t)two_size);
        gak_py_allocated += bytes;
        result.value = (uint64_t)(uintptr_t)joined;
        return gak_py_snapshot(&result);
    }
    if (kind != right->kind || (kind != 1 && kind != 2)) {
        gak_py_fail("numeric operands must both be i64 or u64");
        return NULL;
    }
    if (operation >= GAK_PY_SHL && operation <= GAK_PY_USHR) {
        if ((kind == 1 && (int64_t)b < 0) || b > 63) {
            gak_py_fail("shift count must be in 0..63");
            return NULL;
        }
        result.value = operation == GAK_PY_SHL ? a << b :
            operation == GAK_PY_USHR || kind == 2 ? a >> b :
            (uint64_t)((int64_t)a >> b);
        return gak_py_snapshot(&result);
    }
    if (operation >= GAK_PY_LT && operation <= GAK_PY_GE) {
        int comparison = kind == 1 ?
            ((int64_t)a < (int64_t)b ? -1 : (int64_t)a > (int64_t)b ? 1 : 0) :
            (a < b ? -1 : a > b ? 1 : 0);
        result.kind = 3;
        result.value = (uint64_t)(operation == GAK_PY_LT ? comparison < 0 :
            operation == GAK_PY_LE ? comparison <= 0 :
            operation == GAK_PY_GT ? comparison > 0 : comparison >= 0);
        return gak_py_snapshot(&result);
    }
    switch (operation) {
        case GAK_PY_BIT_AND: result.value = a & b; break;
        case GAK_PY_BIT_OR: result.value = a | b; break;
        case GAK_PY_BIT_XOR: result.value = a ^ b; break;
        case GAK_PY_ADD:
        case GAK_PY_SUB:
        case GAK_PY_MUL: {
            int overflow;
            if (kind == 1) {
                int64_t value = 0;
                overflow = operation == GAK_PY_ADD ?
                    __builtin_add_overflow((int64_t)a, (int64_t)b, &value) :
                    operation == GAK_PY_SUB ?
                    __builtin_sub_overflow((int64_t)a, (int64_t)b, &value) :
                    __builtin_mul_overflow((int64_t)a, (int64_t)b, &value);
                result.value = (uint64_t)value;
            } else {
                overflow = operation == GAK_PY_ADD ?
                    __builtin_add_overflow(a, b, &result.value) :
                    operation == GAK_PY_SUB ?
                    __builtin_sub_overflow(a, b, &result.value) :
                    __builtin_mul_overflow(a, b, &result.value);
            }
            if (overflow) {
                gak_py_fail("integer overflow");
                return NULL;
            }
            break;
        }
        case GAK_PY_DIV:
        case GAK_PY_REM:
            if (b == 0) {
                gak_py_fail("division by zero");
                return NULL;
            }
            if (kind == 1) {
                if ((int64_t)a == INT64_MIN && (int64_t)b == -1) {
                    gak_py_fail("integer overflow");
                    return NULL;
                }
                result.value = (uint64_t)(operation == GAK_PY_DIV ?
                    (int64_t)a / (int64_t)b : (int64_t)a % (int64_t)b);
            } else {
                result.value = operation == GAK_PY_DIV ? a / b : a % b;
            }
            break;
        default:
            gak_py_fail("invalid dynamic Python operator");
            return NULL;
    }
    return gak_py_snapshot(&result);
}

void *gak_native_python_call(void *pointer) {
    GakPythonRequest *request = pointer;
    gak_python_error = NULL;
    if (!request || !gak_python_executable) {
        free(request);
        gak_py_fail("Python execution not allowed; pass --allow-python");
        return NULL;
    }
    size_t length = 0;
    char *encoded = gak_py_encode(request, &length);
    uint64_t expected = request->expected;
    free(request);
    if (!encoded) return NULL;
    if (!gak_py_started && gak_py_start() != 0) { free(encoded); return NULL; }
    char *response = malloc(GAK_PY_LIMIT + 1);
    if (!response) { free(encoded); gak_py_fail("native allocation failed"); return NULL; }
    size_t used = 0;
    int status = gak_py_exchange(encoded, length, response, &used);
    free(encoded);
    if (status != 0) { free(response); return NULL; }
    GakPythonResult *result = gak_py_decode(response, used, expected);
    free(response);
    return result;
}
