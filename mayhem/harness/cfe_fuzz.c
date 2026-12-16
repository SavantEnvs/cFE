/*
 * In-process libFuzzer harnesses for the cFE core.
 *
 * LLVMFuzzerInitialize boots the whole cFE once, the way core-cpu1 does (OSAL BSP main ->
 * PSP OS_Application_Startup -> CFE_ES_Main), on a helper thread, with an empty startup script
 * in ./cf (OSAL maps the /cf volume to ./cf in the working directory). It then waits until ES
 * reports OPERATIONAL. Each input then goes through a public cFE entry point, chosen at compile
 * time by FUZZ_MODE:
 *
 *   FUZZ_MODE_STARTUP  the input is an ES startup script: CFE_ES_StartApplications() reads it
 *                      from /cf, exactly as CFE_ES_Main does at boot (line reader, tokenizer,
 *                      CFE_ES_ParseFileEntry, app/library creation).
 *   FUZZ_MODE_TBL      the input is a table image file: a cFE app registers two tables (single
 *                      and double buffered), CFE_TBL_Load()s the file into each, then
 *                      CFE_TBL_Manage/GetAddress/ReleaseAddress, and unregisters them again.
 *   FUZZ_MODE_CMD      the input is a command packet: a cFE app sends it over the Software Bus
 *                      to FUZZ_CMD_MID (MsgId forced, CCSDS length = input size), followed by
 *                      the module's housekeeping request, and waits for the housekeeping
 *                      reply so the core task has finished with the command before the next
 *                      input.
 *
 * Table and command APIs must be called from a registered cFE application task, so the harness
 * starts one (FUZZ_APP) with ES's own app-creation routine and hands it each input through a pair
 * of semaphores.
 *
 * Signals: the PSP installs process-wide handlers for SIGINT/SIGTERM (they start cFE's own
 * "processor reset" shutdown instead of exiting) and, on every app start, for SIGFPE (it
 * suspends the faulting thread). Those replace libFuzzer's and the sanitizers' handlers, so a
 * SIGTERM from the fuzzing engine left a half-shut-down cFE that libFuzzer kept fuzzing until it
 * was killed, and a SIGFPE would hang instead of crash. The harness puts the pre-boot handlers
 * back after boot, so libFuzzer can install its own, then saves those on the first input and
 * restores them after every input.
 *
 * Per-input state:
 *   - files an input creates under /cf (./cf) or the /ram volume are deleted after the input
 *     (except fuzz-<pid>.*, the harness's own input files, one per fuzzer process);
 *   - command targets wait, after the housekeeping reply, until the ES background task has
 *     finished every file dump the command queued (CFE_FS_BackgroundFileDumpRequest: SB routing/
 *     pipe/map info, TBL dumps and registry, ES/EVS logs) and any perf-log dump, so no work of one
 *     input runs during the next;
 *   - tables are registered and unregistered per input.
 * Console and exit: cFE's console output (boot log, syslog, EVS event messages) goes to stdout
 * through OSAL's console thread. The harness points stdout at /dev/null before boot, like
 * libFuzzer's -close_fd_mask=1, so every replay prints only libFuzzer's own lines and any
 * sanitizer report (both on stderr); set CFE_FUZZ_CONSOLE=1 to keep it. When the process exits
 * outside an input (libFuzzer returning from main after the inputs), an on_exit hook ends it with
 * _exit() and the same status, so atexit handlers, static destructors and the sanitizer teardown
 * never run under cFE's still-running task threads. An exit() during an input is left alone, so
 * libFuzzer still reports it.
 *
 * State kept on purpose: the booted core and, for the command targets, the settings earlier
 * commands changed in the core task (counters, EVS filters/ports/log mode, TIME state/STCF/leap
 * seconds, SB routes, TBL load state). Resetting them would mean rebooting cFE per input (about
 * 1.5 s), and a ground station sends commands in sequence to the same running core, so these are
 * reachable states; none of them is a pointer or buffer an input can leave dangling.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE /* on_exit */
#endif
#include <pthread.h>
#include <semaphore.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/shm.h>
#include <dirent.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "cfe.h"
#include "cfe_es_module_all.h" /* ES internals: CFE_ES_Global, CFE_ES_AppCreate */
#include "cfe_es_startupscript.h"
#include "cfe_fs_priv.h" /* CFE_FS_Global: background file dump counters */
#include "cfe_msgids.h"
#include "cfe_psp.h"

/* osal/src/bsp/generic-linux/src/bsp_start.c main(), renamed by mayhem/build.sh */
int cfe_fuzz_bsp_main(int argc, char *argv[]);

static char  arg0[] = "cfe-fuzz", arg1[] = "--reset", arg2[] = "PO";
static char *boot_argv[] = {arg0, arg1, arg2, NULL};

static void *boot_thread(void *arg)
{
    (void)arg;
    cfe_fuzz_bsp_main(3, boot_argv); /* never returns: OS_Application_Run idles */
    return NULL;
}

static void write_file(const char *path, const uint8_t *data, size_t size)
{
    FILE *f = fopen(path, "wb");
    if (f == NULL)
    {
        perror(path);
        abort();
    }
    if (size > 0 && fwrite(data, 1, size, f) != size)
    {
        perror(path);
        abort();
    }
    fclose(f);
}

/* Per-process input file names: several fuzzer processes may share one working directory. */
static char input_path[64], input_vpath[64];

static void set_input_path(const char *ext)
{
    snprintf(input_path, sizeof(input_path), "cf/fuzz-%ld.%s", (long)getpid(), ext);
    snprintf(input_vpath, sizeof(input_vpath), "/%s", input_path);
}

/*
 * The pc-linux PSP keeps its reset area, CDS and reserved memory in SysV shared memory, keyed by
 * ftok() of .cdskeyfile/.resetkeyfile/.reservedkeyfile in the working directory
 * (psp/fsw/pc-linux/src/cfe_psp_memory.c). Every fuzzer process in one directory would get the
 * same keys, so one process's segments are another's, and removing them races with a process
 * that is still booting. Mock the environment instead: for those three files this ftok() returns
 * IPC_PRIVATE, so the PSP's shmget(key, size, IPC_CREAT) always creates fresh segments that only
 * this process knows. Any other path goes to libc's ftok. After boot, the harness marks exactly
 * those segments (the PSP's own ids) for removal; they stay attached until the process exits and
 * nothing is left behind.
 */
static int is_psp_keyfile(const char *path)
{
    static const char *const keyfiles[] = {".cdskeyfile", ".resetkeyfile", ".reservedkeyfile"};
    const char              *base       = strrchr(path, '/');

    base = (base != NULL) ? base + 1 : path;
    for (size_t i = 0; i < sizeof(keyfiles) / sizeof(keyfiles[0]); i++)
    {
        if (strcmp(base, keyfiles[i]) == 0)
        {
            return 1;
        }
    }
    return 0;
}

key_t ftok(const char *path, int proj_id)
{
    static key_t (*libc_ftok)(const char *, int);

    if (path != NULL && is_psp_keyfile(path))
    {
        return IPC_PRIVATE;
    }
    if (libc_ftok == NULL)
    {
        libc_ftok = (key_t(*)(const char *, int))dlsym(RTLD_NEXT, "ftok");
    }
    return libc_ftok(path, proj_id);
}

/* psp/fsw/pc-linux/src/cfe_psp_memory.c: the segments this process's PSP created */
extern int ResetAreaShmId, CDSShmId, UserShmId;

static void release_psp_shm(void)
{
    shmctl(ResetAreaShmId, IPC_RMID, NULL);
    shmctl(CDSShmId, IPC_RMID, NULL);
    shmctl(UserShmId, IPC_RMID, NULL);
}

static void note_ram_dir(const char *path);

/*
 * OSAL's posix RAM disk is the directory <tmp>/osal:RAM, where <tmp> is the first writable one of
 * /dev/shm, $TMPDIR, /var/tmp, /tmp. OSAL creates it with stat() then mkdir(), so two fuzzer
 * processes booting at the same moment race and the loser panics at boot. Create it first,
 * accepting EEXIST, so OSAL finds it in place.
 */
static void precreate_ram_volume(void)
{
    const char *cands[] = {"/dev/shm", getenv("TMPDIR"), "/var/tmp", "/tmp"};
    char        path[256];

    for (size_t i = 0; i < sizeof(cands) / sizeof(cands[0]); i++)
    {
        if (cands[i] != NULL && access(cands[i], W_OK) == 0)
        {
            snprintf(path, sizeof(path), "%s/osal:RAM", cands[i]);
            mkdir(path, 0700);
            note_ram_dir(path);
            return;
        }
    }
}

/* The signals the PSP takes over (see the comment at the top) and the engine's own handlers. */
static const int        engine_signals[] = {SIGINT, SIGTERM, SIGFPE, SIGSEGV, SIGBUS, SIGILL, SIGABRT};
static struct sigaction engine_handlers[sizeof(engine_signals) / sizeof(engine_signals[0])];

static void save_engine_signals(void)
{
    for (size_t i = 0; i < sizeof(engine_signals) / sizeof(engine_signals[0]); i++)
    {
        sigaction(engine_signals[i], NULL, &engine_handlers[i]);
    }
}

static void restore_engine_signals(void)
{
    for (size_t i = 0; i < sizeof(engine_signals) / sizeof(engine_signals[0]); i++)
    {
        sigaction(engine_signals[i], &engine_handlers[i], NULL);
    }
}

/* ---- files inputs leave behind: anything in ./cf or the RAM volume not there after boot ---- */
#define MAX_KEEP 32
struct keep_dir
{
    char path[256];
    int  n;
    char names[MAX_KEEP][256];
};
static struct keep_dir cf_dir, ram_dir;

static void snapshot_dir(struct keep_dir *d)
{
    DIR           *dir = opendir(d->path);
    struct dirent *e;

    d->n = 0;
    if (dir == NULL)
    {
        return;
    }
    while ((e = readdir(dir)) != NULL && d->n < MAX_KEEP)
    {
        snprintf(d->names[d->n++], sizeof(d->names[0]), "%s", e->d_name);
    }
    closedir(dir);
}

/* fuzz-<pid>.scr / fuzz-<pid>.tbl: the input files of this and any other fuzzer process sharing ./cf
 * (see set_input_path) */
static int is_harness_input(const char *name)
{
    const char *p = name + 5;

    if (strncmp(name, "fuzz-", 5) != 0 || *p < '0' || *p > '9')
    {
        return 0;
    }
    while (*p >= '0' && *p <= '9')
    {
        p++;
    }
    return strcmp(p, ".scr") == 0 || strcmp(p, ".tbl") == 0;
}

static void remove_new_files(const struct keep_dir *d)
{
    DIR           *dir = opendir(d->path);
    struct dirent *e;
    char           p[600];

    if (dir == NULL)
    {
        return;
    }
    while ((e = readdir(dir)) != NULL)
    {
        int keep = 0;
        for (int i = 0; i < d->n && !keep; i++)
        {
            keep = (strcmp(d->names[i], e->d_name) == 0);
        }
        if (!keep && !is_harness_input(e->d_name))
        {
            snprintf(p, sizeof(p), "%s/%s", d->path, e->d_name);
            if (unlink(p) != 0)
            {
                rmdir(p);
            }
        }
    }
    closedir(dir);
}

static void note_ram_dir(const char *path)
{
    snprintf(ram_dir.path, sizeof(ram_dir.path), "%s", path);
}

static void after_input(void)
{
    restore_engine_signals();
    remove_new_files(&cf_dir);
    if (ram_dir.path[0] != 0)
    {
        remove_new_files(&ram_dir);
    }
}

static void boot_cfe(void)
{
    pthread_t thr;
    sigset_t  rt;
    int       sig;

    /* OSAL's timebases signal the process with real-time signals and expect every thread but
     * their own to block them; OS_API_Init only blocks them in the thread that calls it (the
     * boot thread). Block them here too, before any thread is created, as core-cpu1's single
     * main thread effectively does. */
    sigemptyset(&rt);
    for (sig = SIGRTMIN; sig <= SIGRTMAX; ++sig)
    {
        sigaddset(&rt, sig);
    }
    pthread_sigmask(SIG_BLOCK, &rt, NULL);

    save_engine_signals();
    precreate_ram_volume();
    mkdir("cf", 0755);
    write_file("cf/cfe_es_startup.scr", (const uint8_t *)"!\n", 2);
    if (pthread_create(&thr, NULL, boot_thread, NULL) != 0)
    {
        abort();
    }
    while (CFE_ES_Global.SystemState < CFE_ES_SystemState_OPERATIONAL)
    {
        usleep(10000);
    }
    release_psp_shm();
    restore_engine_signals();
}

static void snapshot_dirs(void)
{
    snprintf(cf_dir.path, sizeof(cf_dir.path), "cf");
    snapshot_dir(&cf_dir);
    if (ram_dir.path[0] != 0)
    {
        snapshot_dir(&ram_dir);
    }
}

#if defined(FUZZ_MODE_TBL) || defined(FUZZ_MODE_CMD)
/* ---- the fuzz app: runs each input in a registered cFE app task ---- */
static sem_t          req_sem, done_sem;
static const uint8_t *cur_data;
static size_t         cur_size;

static void app_init(void);
static void app_work(const uint8_t *data, size_t size);

void CFE_Fuzz_AppMain(void)
{
    app_init();
    sem_post(&done_sem);
    for (;;)
    {
        while (sem_wait(&req_sem) != 0)
        {
        }
        app_work(cur_data, cur_size);
        sem_post(&done_sem);
    }
}

/* core-cpu1's generated cfe_static_symbol_list.c holds this table for statically linked apps
 * (cpu1_STATIC_APPLIST); the harness provides it instead, naming its own app, so OSAL's static
 * loader resolves FUZZ_APP's entry point without a module file. */
OS_static_symbol_record_t OS_STATIC_SYMBOL_TABLE[] = {
    {"CFE_Fuzz_AppMain", CFE_Fuzz_AppMain, "FUZZ_APP"},
    {NULL, NULL, NULL}
};

static void start_fuzz_app(void)
{
    CFE_ES_AppStartParams_t params;
    CFE_ES_AppId_t          app_id;

    sem_init(&req_sem, 0, 0);
    sem_init(&done_sem, 0, 0);
    memset(&params, 0, sizeof(params));
    /* FUZZ_APP is a static module (see OS_STATIC_SYMBOL_TABLE): the file name is not opened. */
    strncpy(params.BasicInfo.FileName, "/cf/fuzz_app.so", sizeof(params.BasicInfo.FileName) - 1);
    strncpy(params.BasicInfo.InitSymbolName, "CFE_Fuzz_AppMain", sizeof(params.BasicInfo.InitSymbolName) - 1);
    params.MainTaskInfo.Priority  = 100;
    params.MainTaskInfo.StackSize = 1024 * 1024;
    params.ExceptionAction        = CFE_ES_ExceptionAction_RESTART_APP;
    if (CFE_ES_AppCreate(&app_id, "FUZZ_APP", &params) != CFE_SUCCESS)
    {
        fprintf(stderr, "cfe-fuzz: could not start FUZZ_APP\n");
        abort();
    }
    while (sem_wait(&done_sem) != 0)
    {
    }
}

static void run_in_app(const uint8_t *data, size_t size)
{
    cur_data = data;
    cur_size = size;
    sem_post(&req_sem);
    while (sem_wait(&done_sem) != 0)
    {
    }
}
#endif

#if defined(FUZZ_MODE_TBL)
/* ---- table load ---- */
#define FUZZ_TBL_SIZE 64

static void app_init(void) {}

static int32 validate_tbl(void *TblPtr)
{
    /* a validation function as apps write them: reject a table whose first byte is 0xFF */
    return (((const uint8 *)TblPtr)[0] == 0xFF) ? -1 : CFE_SUCCESS;
}

static void exercise(CFE_TBL_Handle_t h)
{
    void *addr = NULL;

    CFE_TBL_Load(h, CFE_TBL_SRC_FILE, input_vpath);
    CFE_TBL_Manage(h);
    if (CFE_TBL_GetAddress(&addr, h) >= CFE_SUCCESS && addr != NULL)
    {
        volatile uint8 sum = 0;
        for (size_t i = 0; i < FUZZ_TBL_SIZE; i++)
        {
            sum += ((const uint8 *)addr)[i];
        }
        CFE_TBL_ReleaseAddress(h);
    }
}

static void app_work(const uint8_t *data, size_t size)
{
    CFE_TBL_Handle_t h1, h2;
    int32            s1, s2;

    write_file(input_path, data, size);
    s1 = CFE_TBL_Register(&h1, "FuzzTbl", FUZZ_TBL_SIZE, CFE_TBL_OPT_DEFAULT, validate_tbl);
    s2 = CFE_TBL_Register(&h2, "FuzzDbl", FUZZ_TBL_SIZE, CFE_TBL_OPT_DBL_BUFFER, validate_tbl);
    if (s1 < CFE_SUCCESS || s2 < CFE_SUCCESS)
    {
        fprintf(stderr, "cfe-fuzz: CFE_TBL_Register failed: %lx %lx\n", (long)s1, (long)s2);
        abort();
    }
    exercise(h1);
    exercise(h2);
    CFE_TBL_Unregister(h1);
    CFE_TBL_Unregister(h2);
}
#endif

#if defined(FUZZ_MODE_CMD)
/* ---- command packets over the Software Bus ---- */
static CFE_SB_PipeId_t hk_pipe;

static void app_init(void)
{
    if (CFE_SB_CreatePipe(&hk_pipe, 4, "FUZZ_HK_PIPE") != CFE_SUCCESS ||
        CFE_SB_Subscribe(CFE_SB_ValueToMsgId(FUZZ_HK_TLM_MID), hk_pipe) != CFE_SUCCESS)
    {
        fprintf(stderr, "cfe-fuzz: could not subscribe to housekeeping\n");
        abort();
    }
}

static void app_work(const uint8_t *data, size_t size)
{
    static union
    {
        CFE_MSG_Message_t       Msg;
        CFE_MSG_CommandHeader_t Hdr;
        uint8                   Bytes[CFE_MISSION_SB_MAX_SB_MSG_SIZE];
        long double             Align;
    } cmd, hk;
    CFE_SB_Buffer_t *buf;
    CFE_SB_MsgId_t   mid;

    memset(&cmd, 0, sizeof(cmd));
    memcpy(cmd.Bytes, data, size);
    CFE_MSG_SetMsgId(&cmd.Msg, CFE_SB_ValueToMsgId(FUZZ_CMD_MID));
    CFE_MSG_SetSize(&cmd.Msg, size);
    CFE_SB_TransmitMsg(&cmd.Msg, true);

    /* The core task drains its pipe in order: its housekeeping reply means it is done. */
    memset(&hk, 0, sizeof(hk));
    CFE_MSG_Init(&hk.Msg, CFE_SB_ValueToMsgId(FUZZ_SEND_HK_MID), sizeof(hk.Hdr));
    if (CFE_SB_TransmitMsg(&hk.Msg, true) != CFE_SUCCESS)
    {
        abort();
    }
    do
    {
        if (CFE_SB_ReceiveBuffer(&buf, hk_pipe, CFE_SB_PEND_FOREVER) != CFE_SUCCESS)
        {
            abort();
        }
        CFE_MSG_GetMsgId(&buf->Msg, &mid);
    } while (CFE_SB_MsgIdToValue(mid) != FUZZ_HK_TLM_MID);

    /* The command may have queued work for the ES background task (file dumps, a perf-log dump)
     * that runs after the reply; wait for it to finish so it cannot overlap the next input. */
    while (CFE_FS_Global.FileDump.CompleteCount != CFE_FS_Global.FileDump.RequestCount ||
           CFE_ES_Global.BackgroundPerfDumpState.CurrentState != CFE_ES_PerfDumpState_IDLE ||
           CFE_ES_Global.BackgroundPerfDumpState.PendingState != CFE_ES_PerfDumpState_IDLE)
    {
        CFE_ES_BackgroundWakeup();
        OS_TaskDelay(1);
    }
}

static const int excluded_cc[] = {FUZZ_EXCLUDED_CC};
#endif

/* see "Console and exit" at the top */
static volatile int in_input = 0;

static void exit_before_teardown(int status, void *arg)
{
    (void)arg;
    if (in_input)
    {
        return; /* the fuzzed code called exit(): let libFuzzer's handler report it */
    }
    fflush(stdout);
    fflush(stderr);
    _exit(status);
}

static void quiet_console(void)
{
    const char *keep = getenv("CFE_FUZZ_CONSOLE");
    int         fd;

    if (keep != NULL && keep[0] != 0 && keep[0] != '0')
    {
        return;
    }
    fflush(stdout);
    fd = open("/dev/null", O_WRONLY);
    if (fd >= 0)
    {
        dup2(fd, STDOUT_FILENO);
        close(fd);
    }
}

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;
    quiet_console();
    on_exit(exit_before_teardown, NULL);
#if defined(FUZZ_MODE_STARTUP)
    set_input_path("scr");
#elif defined(FUZZ_MODE_TBL)
    set_input_path("tbl");
#endif
    boot_cfe();
#if defined(FUZZ_MODE_TBL) || defined(FUZZ_MODE_CMD)
    start_fuzz_app();
    restore_engine_signals(); /* starting FUZZ_APP re-installed the PSP's SIGFPE handler */
#endif
    snapshot_dirs();
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* libFuzzer installs its SIGINT/SIGTERM/SIGFPE/... handlers after LLVMFuzzerInitialize returns
     * (and skips a signal that already has a handler, which is how the PSP's used to win): save
     * them once here, so after_input() puts back the engine's handlers, not the defaults. */
    static int engine_handlers_final = 0;
    if (!engine_handlers_final)
    {
        save_engine_signals();
        engine_handlers_final = 1;
    }
    in_input = 1;
#if defined(FUZZ_MODE_STARTUP)
    write_file(input_path, data, size);
    CFE_ES_StartApplications(CFE_PSP_RST_TYPE_POWERON, input_vpath);
#elif defined(FUZZ_MODE_TBL)
    run_in_app(data, size);
#elif defined(FUZZ_MODE_CMD)
    CFE_MSG_FcnCode_t cc = 0;

    /* CFE_SB_TransmitMsg takes a whole command message: at least its header, at most the
     * mission's maximum SB message size. */
    if (size < sizeof(CFE_MSG_CommandHeader_t) || size > CFE_MISSION_SB_MAX_SB_MSG_SIZE)
    {
        in_input = 0;
        return -1;
    }
    /* Allow-list: drop the commands that end the process or stop/restart the harness's app
     * (FUZZ_EXCLUDED_CC, set per target in mayhem/build.sh), reading the function code the way
     * the dispatcher will once the MsgId is forced. */
    {
        CFE_MSG_CommandHeader_t hdr;
        memcpy(&hdr, data, sizeof(hdr));
        CFE_MSG_SetMsgId(&hdr.Msg, CFE_SB_ValueToMsgId(FUZZ_CMD_MID));
        CFE_MSG_GetFcnCode(&hdr.Msg, &cc);
    }
    for (size_t i = 0; i < sizeof(excluded_cc) / sizeof(excluded_cc[0]); i++)
    {
        if (excluded_cc[i] >= 0 && cc == (CFE_MSG_FcnCode_t)excluded_cc[i])
        {
            in_input = 0;
            return -1;
        }
    }
    run_in_app(data, size);
#endif
    after_input();
    in_input = 0;
    return 0;
}
