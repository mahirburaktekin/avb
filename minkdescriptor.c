#include "minkdescriptor.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define MINK_DEFAULT_DEVICE "/dev/smcinvoke"
#define DMA_BUF_BASE 'b'
#define DMA_BUF_IOCTL_SYNC _IOW(DMA_BUF_BASE, 0, struct dma_buf_sync)
#define MINK_INVALID_DMA_SYNC_FLAGS ((uint64_t)-8)

struct dma_buf_sync {
    uint64_t flags;
};

struct FdWrapper {
    struct FdWrapper *next;
    struct FdWrapper **prev;
    volatile int refcnt;
    int padding;
    int fd;
    int reserved;
};

struct LogNode {
    struct LogNode *next;
    char *text;
};

struct MinkCBContext {
    volatile int refcnt;
    int server_fd;
    size_t cb_buf_size;

    struct Object *local_objects;
    size_t local_count;
    size_t local_cap;
    int local_use_count;

    struct FdWrapper *mem_objects;

    pthread_t *threads;
    size_t thread_count;
    size_t thread_cap;

    pthread_mutex_t local_lock;
    pthread_mutex_t shutdown_lock;
    pthread_mutex_t start_lock;
    pthread_mutex_t mem_lock;
    pthread_cond_t start_cond;

    int accept_threads_ready;
    int shutdown_done;
};

struct InvokeContext {
    int fd;
    volatile int refcnt;
    struct MinkCBContext *cb_ctx;
    int log_enabled;
    pthread_mutex_t log_lock;
    struct LogNode *log_head;
    struct LogNode *log_tail;
};

struct CIOBuffer {
    volatile int refcnt;
    uint8_t *data;
    size_t len;
};

struct TimedRetryForwarder {
    volatile int refcnt;
    pthread_mutex_t lock;
    size_t timeout_ms;
    size_t sleep_ms;
    struct Object inner;
};

static __thread sigjmp_buf g_thread_exit_point;

static int32_t invoke_over_ioctl(void *ctx, uint32_t op, union ObjectArg *args, uint32_t counts);
static int32_t cio_invoke(void *ctx, uint32_t op, union ObjectArg *args, uint32_t counts);
static int32_t timed_retry_forwarder_invoke(void *ctx, uint32_t op, union ObjectArg *args, uint32_t counts);

static size_t count_total_args(uint32_t counts)
{
    return OBJECT_COUNTS_TOTAL(counts);
}

static int ref_get(volatile int *value)
{
    return __sync_add_and_fetch(value, 1);
}

static int ref_put(volatile int *value)
{
    return __sync_sub_and_fetch(value, 1);
}

static void fdwrapper_unlink(struct FdWrapper *wrapper)
{
    if (!wrapper || !wrapper->prev) {
        return;
    }
    *wrapper->prev = wrapper->next;
    if (wrapper->next) {
        wrapper->next->prev = &wrapper->next;
    }
    wrapper->next = NULL;
    wrapper->prev = NULL;
}

static void fdwrapper_link_front(struct FdWrapper **head, struct FdWrapper *wrapper)
{
    if (!head || !wrapper) {
        return;
    }
    fdwrapper_unlink(wrapper);
    wrapper->next = *head;
    wrapper->prev = head;
    if (*head) {
        (*head)->prev = &wrapper->next;
    }
    *head = wrapper;
}

static bool check_dma_buf_fd(int fd)
{
    struct dma_buf_sync sync;

    memset(&sync, 0, sizeof(sync));
    sync.flags = MINK_INVALID_DMA_SYNC_FLAGS;
    if (ioctl(fd, DMA_BUF_IOCTL_SYNC, &sync) < 0 && errno == EINVAL) {
        return true;
    }
    return false;
}

static int map_ioctl_errno(void)
{
    if (errno == EBUSY) {
        return OBJECT_ERROR_BUSY;
    }
    if (errno == ENOMEM) {
        return OBJECT_ERROR_KMEM;
    }
    return OBJECT_ERROR_UNAVAIL;
}

static void object_assign_null(struct Object *obj)
{
    if (obj) {
        obj->invoke = NULL;
        obj->context = NULL;
    }
}

static void log_queue_clear(struct InvokeContext *ctx)
{
    struct LogNode *node;

    if (!ctx) {
        return;
    }
    while ((node = ctx->log_head) != NULL) {
        ctx->log_head = node->next;
        free(node->text);
        free(node);
    }
    ctx->log_tail = NULL;
}

static int log_queue_push(struct InvokeContext *ctx, const void *data, size_t len)
{
    struct LogNode *node;
    char *copy;

    if (!ctx || !data) {
        return OBJECT_ERROR_BADOBJ;
    }

    copy = (char *)malloc(len + 1);
    if (!copy) {
        return OBJECT_ERROR_KMEM;
    }
    memcpy(copy, data, len);
    copy[len] = '\0';

    node = (struct LogNode *)calloc(1, sizeof(*node));
    if (!node) {
        free(copy);
        return OBJECT_ERROR_KMEM;
    }

    node->text = copy;

    pthread_mutex_lock(&ctx->log_lock);
    if (ctx->log_tail) {
        ctx->log_tail->next = node;
    } else {
        ctx->log_head = node;
    }
    ctx->log_tail = node;
    pthread_mutex_unlock(&ctx->log_lock);
    return OBJECT_OK;
}

static char *log_queue_pop(struct InvokeContext *ctx)
{
    struct LogNode *node;
    char *text;

    if (!ctx) {
        return NULL;
    }

    pthread_mutex_lock(&ctx->log_lock);
    node = ctx->log_head;
    if (!node) {
        pthread_mutex_unlock(&ctx->log_lock);
        return NULL;
    }
    ctx->log_head = node->next;
    if (!ctx->log_head) {
        ctx->log_tail = NULL;
    }
    pthread_mutex_unlock(&ctx->log_lock);

    text = node->text;
    free(node);
    return text;
}

static void invoke_context_flush_log(struct InvokeContext *ctx, uint32_t op, uint32_t counts)
{
    char *text;
    char buffer[SMCINVOKE_LOG_BUF_SIZE];

    if (!ctx || !ctx->log_enabled) {
        return;
    }

    text = log_queue_pop(ctx);
    if (!text) {
        return;
    }

    (void)snprintf(buffer, sizeof(buffer), "HLOS fd=%d op=0x%x counts=0x%x %s",
                   ctx->fd, op, counts, text);
    if (ioctl(ctx->fd, SMCINVOKE_IOCTL_LOG, buffer) < 0) {
        ctx->log_enabled = 0;
    }
    free(text);
}

static void MinkCBContext_shutdown(struct MinkCBContext *ctx);
static void MinkCBContext_destroy(struct MinkCBContext *ctx);
static void MinkCBContext_release(struct MinkCBContext *ctx);

static struct InvokeContext *invoke_context_new(int fd, struct MinkCBContext *cb_ctx)
{
    struct InvokeContext *ctx = (struct InvokeContext *)calloc(1, sizeof(*ctx));
    if (!ctx) {
        return NULL;
    }

    ctx->fd = fd;
    ctx->refcnt = 1;
    ctx->cb_ctx = cb_ctx;
    ctx->log_enabled = 1;
    pthread_mutex_init(&ctx->log_lock, NULL);
    if (cb_ctx) {
        ref_get(&cb_ctx->refcnt);
    }
    return ctx;
}

static void invoke_context_destroy(struct InvokeContext *ctx)
{
    if (!ctx) {
        return;
    }
    log_queue_clear(ctx);
    pthread_mutex_destroy(&ctx->log_lock);
    if (ctx->fd >= 0) {
        close(ctx->fd);
        ctx->fd = -1;
    }
    if (ctx->cb_ctx) {
        MinkCBContext_release(ctx->cb_ctx);
        ctx->cb_ctx = NULL;
    }
    free(ctx);
}

static struct Object invoke_object_make(int fd, struct MinkCBContext *cb_ctx)
{
    struct Object obj = Object_NULL();
    struct InvokeContext *ctx = invoke_context_new(fd, cb_ctx);
    if (!ctx) {
        return obj;
    }
    obj.invoke = invoke_over_ioctl;
    obj.context = ctx;
    return obj;
}

static int MinkCBContext_getLocObjHandle(struct MinkCBContext *ctx, struct Object obj, int *handle_out)
{
    size_t i;
    struct Object *grown;

    if (!ctx || !handle_out) {
        return OBJECT_ERROR_BADOBJ;
    }

    pthread_mutex_lock(&ctx->local_lock);
    for (i = 0; i < ctx->local_count; ++i) {
        if (Object_isNull(ctx->local_objects[i])) {
            break;
        }
    }

    if (i == ctx->local_count) {
        if (ctx->local_count == ctx->local_cap) {
            size_t new_cap = ctx->local_cap ? ctx->local_cap * 2 : 8;
            grown = (struct Object *)realloc(ctx->local_objects, new_cap * sizeof(*grown));
            if (!grown) {
                pthread_mutex_unlock(&ctx->local_lock);
                return OBJECT_ERROR_KMEM;
            }
            memset(grown + ctx->local_cap, 0, (new_cap - ctx->local_cap) * sizeof(*grown));
            ctx->local_objects = grown;
            ctx->local_cap = new_cap;
        }
        ctx->local_count++;
    }

    if (!Object_isNull(ctx->local_objects[i])) {
        (void)Object_release(ctx->local_objects[i]);
    }
    if (!Object_isNull(obj)) {
        (void)Object_retain(obj);
    }
    ctx->local_objects[i] = obj;
    ctx->local_use_count++;
    *handle_out = -2 - (int)i;
    pthread_mutex_unlock(&ctx->local_lock);
    return OBJECT_OK;
}

static int MinkCBContext_getLocalObj(struct MinkCBContext *ctx, int handle, struct Object *out)
{
    size_t index;
    struct Object obj;

    if (!ctx || !out || handle > -2) {
        return OBJECT_ERROR_BADOBJ;
    }

    index = (size_t)(-2 - handle);
    pthread_mutex_lock(&ctx->local_lock);
    if (index >= ctx->local_count || Object_isNull(ctx->local_objects[index])) {
        pthread_mutex_unlock(&ctx->local_lock);
        return OBJECT_ERROR_BADOBJ;
    }
    obj = ctx->local_objects[index];
    (void)Object_retain(obj);
    pthread_mutex_unlock(&ctx->local_lock);

    if (!Object_isNull(*out)) {
        (void)Object_release(*out);
    }
    *out = obj;
    return OBJECT_OK;
}

static int MinkCBContext_clearLocalObj(struct MinkCBContext *ctx, int handle)
{
    size_t index;
    struct Object obj;

    if (!ctx || handle > -2) {
        return OBJECT_ERROR_BADOBJ;
    }

    index = (size_t)(-2 - handle);
    pthread_mutex_lock(&ctx->local_lock);
    if (index >= ctx->local_count || Object_isNull(ctx->local_objects[index])) {
        pthread_mutex_unlock(&ctx->local_lock);
        return OBJECT_ERROR_BADOBJ;
    }
    obj = ctx->local_objects[index];
    object_assign_null(&ctx->local_objects[index]);
    pthread_mutex_unlock(&ctx->local_lock);
    return Object_release(obj);
}

static int MinkCBContext_addMemObjToList(struct MinkCBContext *ctx, struct Object obj)
{
    struct FdWrapper *wrapper;

    if (!ctx || obj.invoke != FdWrapper_invoke || !obj.context) {
        return OBJECT_ERROR_BADOBJ;
    }

    wrapper = (struct FdWrapper *)obj.context;
    pthread_mutex_lock(&ctx->mem_lock);
    fdwrapper_link_front(&ctx->mem_objects, wrapper);
    pthread_mutex_unlock(&ctx->mem_lock);
    return OBJECT_OK;
}

static int MinkCBContext_clearLocalMemObj(struct MinkCBContext *ctx, int fd)
{
    struct FdWrapper *wrapper;
    int ret;

    if (!ctx) {
        return OBJECT_ERROR_BADOBJ;
    }

    pthread_mutex_lock(&ctx->mem_lock);
    for (wrapper = ctx->mem_objects; wrapper; wrapper = wrapper->next) {
        if (wrapper->fd == fd) {
            ret = FdWrapper_release(wrapper);
            pthread_mutex_unlock(&ctx->mem_lock);
            return ret;
        }
    }
    pthread_mutex_unlock(&ctx->mem_lock);
    return OBJECT_ERROR;
}

static int MinkCBContext_getHandleFromObject(struct MinkCBContext *ctx, struct Object obj, int *handle_out)
{
    union ObjectArg fd_arg[1];
    int fd = -1;
    int ret;

    if (!handle_out) {
        return OBJECT_ERROR_BADOBJ;
    }
    if (Object_isNull(obj)) {
        *handle_out = SMCINVOKE_USERSPACE_OBJ_NULL;
        return OBJECT_OK;
    }
    if (obj.invoke == invoke_over_ioctl) {
        *handle_out = ((struct InvokeContext *)obj.context)->fd;
        return OBJECT_OK;
    }

    memset(fd_arg, 0, sizeof(fd_arg));
    fd_arg[0].b.ptr = &fd;
    fd_arg[0].b.size = sizeof(fd);
    ret = Object_invoke(obj, MINK_OP_GET_FD, fd_arg, OBJECT_COUNTS_PACK(0, 1, 0, 0));
    if (ret == OBJECT_OK) {
        if (fd >= 0) {
            if (check_dma_buf_fd(fd)) {
                *handle_out = fd;
                return OBJECT_OK;
            }
            return OBJECT_ERROR_BADOBJ;
        }
    }

    return MinkCBContext_getLocObjHandle(ctx, obj, handle_out);
}

static int MinkCBContext_getObjectFromHandle(struct MinkCBContext *ctx, int handle, struct Object *out)
{
    struct Object obj = Object_NULL();

    if (!out) {
        return OBJECT_ERROR_BADOBJ;
    }

    if (handle == SMCINVOKE_USERSPACE_OBJ_NULL) {
        if (!Object_isNull(*out)) {
            (void)Object_release(*out);
        }
        object_assign_null(out);
        return OBJECT_OK;
    }

    if (handle < 0) {
        return MinkCBContext_getLocalObj(ctx, handle, out);
    }

    if (!ctx) {
        return OBJECT_ERROR_BADOBJ;
    }

    obj = invoke_object_make(handle, ctx);
    if (Object_isNull(obj)) {
        return OBJECT_ERROR_BADOBJ;
    }
    if (!Object_isNull(*out)) {
        (void)Object_release(*out);
    }
    *out = obj;
    return OBJECT_OK;
}

static int MinkCBContext_marshalRequestIn(struct MinkCBContext *ctx, struct smcinvoke_accept *accept, union ObjectArg *args)
{
    union smcinvoke_arg *wire_args;
    size_t i;
    size_t obj_begin;
    size_t total;
    int ret;

    if (!ctx || !accept || !args) {
        return OBJECT_ERROR_BADOBJ;
    }

    wire_args = (union smcinvoke_arg *)(uintptr_t)accept->buf_addr;
    total = count_total_args(accept->counts);

    for (i = 0; i < OBJECT_COUNTS_NUM_BUFFERS(accept->counts); ++i) {
        args[i].b.ptr = (void *)(uintptr_t)wire_args[i].b.addr;
        args[i].b.size = (size_t)wire_args[i].b.size;
    }

    obj_begin = OBJECT_COUNTS_INDEX_OI(accept->counts);
    for (i = obj_begin; i < obj_begin + OBJECT_COUNTS_NUM_OI(accept->counts); ++i) {
        object_assign_null(&args[i].o);
        ret = MinkCBContext_getObjectFromHandle(ctx, (int)wire_args[i].o.fd, &args[i].o);
        if (ret != OBJECT_OK) {
            size_t j;
            for (j = obj_begin; j < i; ++j) {
                if (!Object_isNull(args[j].o)) {
                    (void)Object_release(args[j].o);
                    object_assign_null(&args[j].o);
                }
            }
            for (j = i; j < total; ++j) {
                object_assign_null(&args[j].o);
            }
            return OBJECT_ERROR_BADOBJ;
        }
    }

    return OBJECT_OK;
}

static int MinkCBContext_marshalResponseOut(struct MinkCBContext *ctx, struct smcinvoke_accept *accept, union ObjectArg *args)
{
    union smcinvoke_arg *wire_args;
    size_t i;
    size_t oo_begin;
    int combined = OBJECT_OK;

    if (!ctx || !accept || !args) {
        return OBJECT_ERROR_BADOBJ;
    }

    wire_args = (union smcinvoke_arg *)(uintptr_t)accept->buf_addr;

    for (i = OBJECT_COUNTS_INDEX_BO(accept->counts);
         i < OBJECT_COUNTS_INDEX_BO(accept->counts) + OBJECT_COUNTS_NUM_BO(accept->counts);
         ++i) {
        wire_args[i].b.size = args[i].b.size;
    }

    oo_begin = OBJECT_COUNTS_INDEX_OO(accept->counts);
    for (i = oo_begin; i < oo_begin + OBJECT_COUNTS_NUM_OO(accept->counts); ++i) {
        int handle = SMCINVOKE_USERSPACE_OBJ_NULL;
        int ret = MinkCBContext_getHandleFromObject(ctx, args[i].o, &handle);

        wire_args[i].o.fd = handle;
        wire_args[i].o.cb_server_fd = ctx->server_fd;
        wire_args[i].o.reserved = 0;

        if (ret != OBJECT_OK) {
            combined |= ret;
            continue;
        }

        if (handle >= 0 && check_dma_buf_fd(handle)) {
            (void)MinkCBContext_addMemObjToList(ctx, args[i].o);
        }
    }

    if (combined != OBJECT_OK) {
        for (i = oo_begin; i < oo_begin + OBJECT_COUNTS_NUM_OO(accept->counts); ++i) {
            if (wire_args[i].o.fd <= -2) {
                (void)MinkCBContext_clearLocalObj(ctx, (int)wire_args[i].o.fd);
            }
        }
    }
    return combined;
}

static void minkcbserver_signal_handler(int signo)
{
    (void)signo;
    siglongjmp(g_thread_exit_point, 1);
}

static void *MinkCBContext_worker(void *arg)
{
    struct MinkCBContext *ctx = (struct MinkCBContext *)arg;
    uint8_t *buffer;
    struct smcinvoke_accept accept;
    sigset_t set;

    buffer = (uint8_t *)calloc(1, ctx->cb_buf_size);
    if (!buffer) {
        return NULL;
    }

    if (sigsetjmp(g_thread_exit_point, 1) == 1) {
        free(buffer);
        pthread_exit(NULL);
    }

    sigemptyset(&set);
    sigaddset(&set, SIGUSR1);
    (void)pthread_sigmask(SIG_UNBLOCK, &set, NULL);

    memset(&accept, 0, sizeof(accept));
    accept.argsize = sizeof(union smcinvoke_arg);
    accept.buf_len = ctx->cb_buf_size;
    accept.buf_addr = (uint64_t)(uintptr_t)buffer;

    for (;;) {
        union ObjectArg *args = NULL;
        struct Object target = Object_NULL();
        size_t total_args;
        int ret;
        size_t i;

        if (ioctl(ctx->server_fd, SMCINVOKE_IOCTL_ACCEPT_REQ, &accept) < 0) {
            if (errno == EINTR || errno == EAGAIN) {
                continue;
            }
            if (errno == ESHUTDOWN) {
                close(ctx->server_fd);
                ctx->server_fd = -1;
            }
            break;
        }

        accept.has_resp = 1;
        accept.result = OBJECT_OK;

        if (accept.op == OBJECT_OP_RELEASE) {
            if (accept.cbobj_id >= 0 && check_dma_buf_fd((int)accept.cbobj_id)) {
                accept.result = MinkCBContext_clearLocalMemObj(ctx, (int)accept.cbobj_id);
            } else {
                accept.result = MinkCBContext_clearLocalObj(ctx, (int)accept.cbobj_id);
            }
            continue;
        }

        ret = MinkCBContext_getLocalObj(ctx, (int)accept.cbobj_id, &target);
        if (ret != OBJECT_OK) {
            accept.result = ret;
            continue;
        }

        total_args = count_total_args(accept.counts);
        args = (union ObjectArg *)calloc(total_args ? total_args : 1, sizeof(*args));
        if (!args) {
            accept.result = OBJECT_ERROR_KMEM;
            (void)Object_release(target);
            continue;
        }

        ret = MinkCBContext_marshalRequestIn(ctx, &accept, args);
        if (ret == OBJECT_OK) {
            accept.result = Object_invoke(target, accept.op, args, accept.counts);
        } else {
            accept.result = ret;
        }

        for (i = OBJECT_COUNTS_INDEX_OI(accept.counts);
             i < OBJECT_COUNTS_INDEX_OI(accept.counts) + OBJECT_COUNTS_NUM_OI(accept.counts);
             ++i) {
            if (!Object_isNull(args[i].o)) {
                (void)Object_release(args[i].o);
                object_assign_null(&args[i].o);
            }
        }

        if (accept.result == OBJECT_OK) {
            accept.result = MinkCBContext_marshalResponseOut(ctx, &accept, args);
        }

        (void)Object_release(target);
        free(args);
    }

    free(buffer);
    return NULL;
}

static struct MinkCBContext *MinkCBContext_new(size_t thread_count, size_t cb_buf_size, int server_fd)
{
    struct MinkCBContext *ctx;
    pthread_attr_t attr;
    size_t i;
    struct sigaction sa;
    sigset_t block_set;

    ctx = (struct MinkCBContext *)calloc(1, sizeof(*ctx));
    if (!ctx) {
        return NULL;
    }

    ctx->refcnt = 1;
    ctx->server_fd = server_fd;
    ctx->cb_buf_size = cb_buf_size;

    pthread_mutex_init(&ctx->local_lock, NULL);
    pthread_mutex_init(&ctx->shutdown_lock, NULL);
    pthread_mutex_init(&ctx->start_lock, NULL);
    pthread_mutex_init(&ctx->mem_lock, NULL);
    pthread_cond_init(&ctx->start_cond, NULL);

    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = minkcbserver_signal_handler;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGUSR1, &sa, NULL);

    sigemptyset(&block_set);
    sigaddset(&block_set, SIGUSR1);
    sigprocmask(SIG_BLOCK, &block_set, NULL);

    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_JOINABLE);

    for (i = 0; i < thread_count; ++i) {
        pthread_t tid;
        pthread_t *grown;

        if (pthread_create(&tid, &attr, MinkCBContext_worker, ctx) != 0) {
            pthread_attr_destroy(&attr);
            ctx->server_fd = -1;
            MinkCBContext_destroy(ctx);
            return NULL;
        }

        if (ctx->thread_count == ctx->thread_cap) {
            size_t new_cap = ctx->thread_cap ? ctx->thread_cap * 2 : 4;
            grown = (pthread_t *)realloc(ctx->threads, new_cap * sizeof(*grown));
            if (!grown) {
                pthread_kill(tid, SIGUSR1);
                pthread_join(tid, NULL);
                pthread_attr_destroy(&attr);
                ctx->server_fd = -1;
                MinkCBContext_destroy(ctx);
                return NULL;
            }
            ctx->threads = grown;
            ctx->thread_cap = new_cap;
        }

        ctx->threads[ctx->thread_count++] = tid;
    }
    pthread_attr_destroy(&attr);

    pthread_mutex_lock(&ctx->start_lock);
    ctx->accept_threads_ready = 1;
    pthread_mutex_unlock(&ctx->start_lock);
    pthread_cond_signal(&ctx->start_cond);
    return ctx;
}

static void MinkCBContext_wait_threads_created(struct MinkCBContext *ctx)
{
    if (!ctx) {
        return;
    }
    pthread_mutex_lock(&ctx->start_lock);
    while (!ctx->accept_threads_ready) {
        pthread_cond_wait(&ctx->start_cond, &ctx->start_lock);
    }
    pthread_mutex_unlock(&ctx->start_lock);
}

static void MinkCBContext_shutdown(struct MinkCBContext *ctx)
{
    size_t i;

    if (!ctx) {
        return;
    }

    pthread_mutex_lock(&ctx->shutdown_lock);
    if (ctx->shutdown_done) {
        pthread_mutex_unlock(&ctx->shutdown_lock);
        return;
    }
    ctx->shutdown_done = 1;

    pthread_mutex_lock(&ctx->local_lock);
    for (i = 0; i < ctx->local_count; ++i) {
        if (!Object_isNull(ctx->local_objects[i])) {
            (void)Object_release(ctx->local_objects[i]);
            object_assign_null(&ctx->local_objects[i]);
        }
    }
    pthread_mutex_unlock(&ctx->local_lock);

    for (i = 0; i < ctx->thread_count; ++i) {
        pthread_kill(ctx->threads[i], SIGUSR1);
        pthread_join(ctx->threads[i], NULL);
    }
    ctx->thread_count = 0;

    if (ctx->server_fd >= 0) {
        close(ctx->server_fd);
        ctx->server_fd = -1;
    }
    pthread_mutex_unlock(&ctx->shutdown_lock);
}

static void MinkCBContext_destroy(struct MinkCBContext *ctx)
{
    struct FdWrapper *wrapper;

    if (!ctx) {
        return;
    }

    MinkCBContext_shutdown(ctx);

    pthread_mutex_lock(&ctx->mem_lock);
    while ((wrapper = ctx->mem_objects) != NULL) {
        fdwrapper_unlink(wrapper);
        close(wrapper->fd);
        free(wrapper);
    }
    pthread_mutex_unlock(&ctx->mem_lock);

    free(ctx->threads);
    free(ctx->local_objects);
    pthread_cond_destroy(&ctx->start_cond);
    pthread_mutex_destroy(&ctx->local_lock);
    pthread_mutex_destroy(&ctx->shutdown_lock);
    pthread_mutex_destroy(&ctx->start_lock);
    pthread_mutex_destroy(&ctx->mem_lock);
    free(ctx);
}

static void MinkCBContext_release(struct MinkCBContext *ctx)
{
    if (!ctx) {
        return;
    }
    if (ref_put(&ctx->refcnt) == 0) {
        MinkCBContext_destroy(ctx);
    }
}

static uint64_t cbor_put_u64(uint8_t *dst, uint64_t value)
{
    if (value < 24) {
        dst[0] = (uint8_t)value;
        return 1;
    }
    if (value <= 0xFFu) {
        dst[0] = 0x18;
        dst[1] = (uint8_t)value;
        return 2;
    }
    if (value <= 0xFFFFu) {
        dst[0] = 0x19;
        dst[1] = (uint8_t)(value >> 8);
        dst[2] = (uint8_t)value;
        return 3;
    }
    if (value <= 0xFFFFFFFFu) {
        dst[0] = 0x1a;
        dst[1] = (uint8_t)(value >> 24);
        dst[2] = (uint8_t)(value >> 16);
        dst[3] = (uint8_t)(value >> 8);
        dst[4] = (uint8_t)value;
        return 5;
    }

    dst[0] = 0x1b;
    dst[1] = (uint8_t)(value >> 56);
    dst[2] = (uint8_t)(value >> 48);
    dst[3] = (uint8_t)(value >> 40);
    dst[4] = (uint8_t)(value >> 32);
    dst[5] = (uint8_t)(value >> 24);
    dst[6] = (uint8_t)(value >> 16);
    dst[7] = (uint8_t)(value >> 8);
    dst[8] = (uint8_t)value;
    return 9;
}

static int build_client_credentials(uint8_t **blob_out, size_t *len_out)
{
    uint8_t *blob;
    size_t off = 0;
    uint64_t now_ms;
    struct timespec ts;

    if (!blob_out || !len_out) {
        return OBJECT_ERROR_BADOBJ;
    }

    blob = (uint8_t *)calloc(1, 32);
    if (!blob) {
        return OBJECT_ERROR_KMEM;
    }

    clock_gettime(CLOCK_REALTIME, &ts);
    now_ms = (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000ULL);

    blob[off++] = 0xA2;
    off += cbor_put_u64(blob + off, 1);
    off += cbor_put_u64(blob + off, (uint64_t)getuid());
    off += cbor_put_u64(blob + off, 6);
    off += cbor_put_u64(blob + off, now_ms);

    *blob_out = blob;
    *len_out = off;
    return OBJECT_OK;
}

struct Object FdWrapper_new(int fd)
{
    struct Object obj = Object_NULL();
    struct FdWrapper *wrapper;

    wrapper = (struct FdWrapper *)calloc(1, sizeof(*wrapper));
    if (!wrapper) {
        return obj;
    }
    wrapper->refcnt = 1;
    wrapper->fd = fd;
    obj.invoke = FdWrapper_invoke;
    obj.context = wrapper;
    return obj;
}

void *FdWrapperFromObject(struct Object obj)
{
    return obj.invoke == FdWrapper_invoke ? obj.context : NULL;
}

void FdWrapper_delete(void *ctx)
{
    struct FdWrapper *wrapper = (struct FdWrapper *)ctx;

    if (!wrapper) {
        return;
    }
    fdwrapper_unlink(wrapper);
    if (wrapper->fd >= 0) {
        close(wrapper->fd);
    }
    free(wrapper);
}

int32_t FdWrapper_release(void *ctx)
{
    struct FdWrapper *wrapper = (struct FdWrapper *)ctx;

    if (!wrapper) {
        return OBJECT_OK;
    }
    if (ref_put(&wrapper->refcnt) == 0) {
        FdWrapper_delete(wrapper);
    }
    return OBJECT_OK;
}

int32_t FdWrapper_invoke(void *ctx, uint32_t op, union ObjectArg *args, uint32_t counts)
{
    struct FdWrapper *wrapper = (struct FdWrapper *)ctx;

    if (!wrapper) {
        return OBJECT_ERROR_BADOBJ;
    }

    if (op == MINK_OP_GET_FD) {
        size_t size;
        if (counts != OBJECT_COUNTS_PACK(0, 1, 0, 0) || !args || !args[0].b.ptr) {
            return OBJECT_ERROR;
        }
        size = args[0].b.size < sizeof(wrapper->fd) ? args[0].b.size : sizeof(wrapper->fd);
        memcpy(args[0].b.ptr, &wrapper->fd, size);
        return OBJECT_OK;
    }

    if (op == OBJECT_OP_RELEASE) {
        return FdWrapper_release(wrapper);
    }
    if (op == OBJECT_OP_RETAIN) {
        ref_get(&wrapper->refcnt);
        return OBJECT_OK;
    }
    return OBJECT_ERROR;
}

static int32_t cio_invoke(void *ctx, uint32_t op, union ObjectArg *args, uint32_t counts)
{
    struct CIOBuffer *buffer = (struct CIOBuffer *)ctx;
    uint64_t offset;
    size_t to_copy;

    if (!buffer) {
        return OBJECT_ERROR_BADOBJ;
    }

    switch (op) {
    case 0:
        if (counts != OBJECT_COUNTS_PACK(0, 1, 0, 0) || !args || !args[0].b.ptr ||
            args[0].b.size != sizeof(uint64_t)) {
            return OBJECT_ERROR_INVALID;
        }
        *(uint64_t *)args[0].b.ptr = (uint64_t)buffer->len;
        return OBJECT_OK;
    case 1:
        if (counts != OBJECT_COUNTS_PACK(1, 1, 0, 0) || !args || !args[0].bi.ptr || !args[1].b.ptr ||
            args[0].bi.size != sizeof(uint64_t)) {
            return OBJECT_ERROR_INVALID;
        }
        offset = *(const uint64_t *)args[0].bi.ptr;
        if (offset >= buffer->len) {
            return OBJECT_ERROR_USERBASE;
        }
        to_copy = args[1].b.size;
        if (to_copy > buffer->len - (size_t)offset) {
            to_copy = buffer->len - (size_t)offset;
        }
        memcpy(args[1].b.ptr, buffer->data + offset, to_copy);
        args[1].b.size = to_copy;
        return OBJECT_OK;
    case OBJECT_OP_RETAIN:
        ref_get(&buffer->refcnt);
        return OBJECT_OK;
    case OBJECT_OP_RELEASE:
        if (ref_put(&buffer->refcnt) == 0) {
            free(buffer->data);
            free(buffer);
        }
        return OBJECT_OK;
    default:
        return OBJECT_ERROR_INVALID;
    }
}

int CIO_open(const void *buf, size_t len, struct Object *out)
{
    struct CIOBuffer *buffer;

    if (!out) {
        return OBJECT_ERROR_BADOBJ;
    }

    buffer = (struct CIOBuffer *)calloc(1, sizeof(*buffer));
    if (!buffer) {
        return OBJECT_ERROR_KMEM;
    }

    buffer->data = (uint8_t *)malloc(len);
    if (!buffer->data) {
        free(buffer);
        return OBJECT_ERROR_KMEM;
    }
    memcpy(buffer->data, buf, len);
    buffer->len = len;
    buffer->refcnt = 1;

    out->invoke = cio_invoke;
    out->context = buffer;
    return OBJECT_OK;
}

int TimedRetryForwarder_new(size_t timeout_ms, size_t sleep_ms, struct Object inner, struct Object *out)
{
    struct TimedRetryForwarder *wrapper;

    if (!out) {
        return OBJECT_ERROR_BADOBJ;
    }

    wrapper = (struct TimedRetryForwarder *)calloc(1, sizeof(*wrapper));
    if (!wrapper) {
        return OBJECT_ERROR_KMEM;
    }

    wrapper->refcnt = 1;
    wrapper->timeout_ms = timeout_ms;
    wrapper->sleep_ms = sleep_ms;
    wrapper->inner = inner;
    pthread_mutex_init(&wrapper->lock, NULL);

    out->invoke = timed_retry_forwarder_invoke;
    out->context = wrapper;
    return OBJECT_OK;
}

static int32_t timed_retry_forwarder_invoke(void *ctx, uint32_t op, union ObjectArg *args, uint32_t counts)
{
    struct TimedRetryForwarder *wrapper = (struct TimedRetryForwarder *)ctx;
    int ret = OBJECT_OK;

    if (!wrapper) {
        return OBJECT_ERROR_BADOBJ;
    }

    if (op == OBJECT_OP_RETAIN) {
        pthread_mutex_lock(&wrapper->lock);
        ref_get(&wrapper->refcnt);
        pthread_mutex_unlock(&wrapper->lock);
        return OBJECT_OK;
    }

    if (op == OBJECT_OP_RELEASE) {
        pthread_mutex_lock(&wrapper->lock);
        if (ref_put(&wrapper->refcnt) == 0) {
            struct Object inner = wrapper->inner;
            object_assign_null(&wrapper->inner);
            pthread_mutex_unlock(&wrapper->lock);
            pthread_mutex_destroy(&wrapper->lock);
            if (!Object_isNull(inner)) {
                (void)Object_release(inner);
            }
            free(wrapper);
        } else {
            pthread_mutex_unlock(&wrapper->lock);
        }
        return OBJECT_OK;
    }

    pthread_mutex_lock(&wrapper->lock);
    if (wrapper->timeout_ms == 0) {
        ret = Object_invoke(wrapper->inner, op, args, counts);
    } else {
        uint64_t deadline_ms;
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        deadline_ms = (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000ULL) + wrapper->timeout_ms;

        do {
            ret = Object_invoke(wrapper->inner, op, args, counts);
            if (ret != OBJECT_ERROR_BUSY) {
                break;
            }
            if (wrapper->sleep_ms) {
                struct timespec req;
                req.tv_sec = (time_t)(wrapper->sleep_ms / 1000U);
                req.tv_nsec = (long)((wrapper->sleep_ms % 1000U) * 1000000U);
                nanosleep(&req, NULL);
            }
            clock_gettime(CLOCK_REALTIME, &ts);
        } while (((uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000ULL)) < deadline_ms);
    }

    if (ret == OBJECT_OK && OBJECT_COUNTS_NUM_OO(counts) != 0) {
        size_t i;
        size_t start = OBJECT_COUNTS_INDEX_OO(counts);
        for (i = start; i < start + OBJECT_COUNTS_NUM_OO(counts); ++i) {
            if (args[i].o.invoke == wrapper->inner.invoke && args[i].o.context == wrapper->inner.context) {
                struct Object wrapped = Object_NULL();
                ret = TimedRetryForwarder_new(wrapper->timeout_ms, wrapper->sleep_ms, args[i].o, &wrapped);
                if (ret != OBJECT_OK) {
                    if (!Object_isNull(args[i].o)) {
                        (void)Object_release(args[i].o);
                    }
                    object_assign_null(&args[i].o);
                    break;
                }
                args[i].o = wrapped;
            }
        }
    }
    pthread_mutex_unlock(&wrapper->lock);
    return ret;
}

static int marshal_wire_objects_to_args(struct InvokeContext *ctx, union smcinvoke_arg *wire_args,
                                        union ObjectArg *args, uint32_t counts)
{
    size_t i;
    size_t start = OBJECT_COUNTS_INDEX_OO(counts);

    for (i = start; i < start + OBJECT_COUNTS_NUM_OO(counts); ++i) {
        int handle = (int)wire_args[i].o.fd;
        int ret = MinkCBContext_getObjectFromHandle(ctx->cb_ctx, handle, &args[i].o);
        if (ret != OBJECT_OK) {
            size_t j;
            for (j = start; j < i; ++j) {
                if (!Object_isNull(args[j].o)) {
                    (void)Object_release(args[j].o);
                    object_assign_null(&args[j].o);
                }
            }
            return ret;
        }

        if (handle <= -2 && ctx->cb_ctx) {
            int64_t ack = handle;
            if (ioctl(ctx->cb_ctx->server_fd, SMCINVOKE_IOCTL_ACK_LOCAL_OBJ, &ack) < 0) {
                size_t j;
                for (j = start; j <= i; ++j) {
                    if (!Object_isNull(args[j].o)) {
                        (void)Object_release(args[j].o);
                        object_assign_null(&args[j].o);
                    }
                }
                return map_ioctl_errno();
            }
        }
    }
    return OBJECT_OK;
}

static int32_t invoke_over_ioctl(void *ctx_ptr, uint32_t op, union ObjectArg *args, uint32_t counts)
{
    struct InvokeContext *ctx = (struct InvokeContext *)ctx_ptr;
    union smcinvoke_arg *wire_args = NULL;
    struct smcinvoke_cmd_req req;
    size_t total;
    size_t i;
    int ret = OBJECT_OK;

    if (!ctx) {
        return OBJECT_ERROR_BADOBJ;
    }

    if ((op & 0x8000u) == 0) {
        total = count_total_args(counts);
        wire_args = (union smcinvoke_arg *)calloc(total ? total : 1, sizeof(*wire_args));
        if (!wire_args) {
            return OBJECT_ERROR_KMEM;
        }

        memset(&req, 0, sizeof(req));
        req.op = op;
        req.counts = counts;
        req.argsize = sizeof(*wire_args);
        req.args = (uint64_t)(uintptr_t)wire_args;

        for (i = 0; i < OBJECT_COUNTS_NUM_BUFFERS(counts); ++i) {
            wire_args[i].b.addr = (uint64_t)(uintptr_t)args[i].b.ptr;
            wire_args[i].b.size = (uint64_t)args[i].b.size;
        }

        for (i = OBJECT_COUNTS_INDEX_OI(counts);
             i < OBJECT_COUNTS_INDEX_OI(counts) + OBJECT_COUNTS_NUM_OI(counts);
             ++i) {
            int handle = SMCINVOKE_USERSPACE_OBJ_NULL;
            ret = MinkCBContext_getHandleFromObject(ctx->cb_ctx, args[i].o, &handle);
            if (ret != OBJECT_OK) {
                free(wire_args);
                return ret;
            }
            wire_args[i].o.fd = handle;
            wire_args[i].o.cb_server_fd = 0;
            if ((handle < -1 || (handle >= 0 && check_dma_buf_fd(handle))) && ctx->cb_ctx) {
                wire_args[i].o.cb_server_fd = ctx->cb_ctx->server_fd;
            }
        }

        for (i = OBJECT_COUNTS_INDEX_OO(counts);
             i < OBJECT_COUNTS_INDEX_OO(counts) + OBJECT_COUNTS_NUM_OO(counts);
             ++i) {
            wire_args[i].o.fd = SMCINVOKE_USERSPACE_OBJ_NULL;
            wire_args[i].o.cb_server_fd = 0;
            wire_args[i].o.reserved = 0;
            object_assign_null(&args[i].o);
        }

        invoke_context_flush_log(ctx, op, counts);

        if (ioctl(ctx->fd, SMCINVOKE_IOCTL_INVOKE_REQ, &req) < 0) {
            for (i = OBJECT_COUNTS_INDEX_OO(counts);
                 i < OBJECT_COUNTS_INDEX_OO(counts) + OBJECT_COUNTS_NUM_OO(counts);
                 ++i) {
                if (wire_args[i].o.fd >= 0) {
                    close((int)wire_args[i].o.fd);
                }
            }
            ret = map_ioctl_errno();
            free(wire_args);
            return ret;
        }

        ret = req.result;
        if (ret == OBJECT_OK) {
            for (i = OBJECT_COUNTS_INDEX_BO(counts);
                 i < OBJECT_COUNTS_INDEX_BO(counts) + OBJECT_COUNTS_NUM_BO(counts);
                 ++i) {
                args[i].b.size = (size_t)wire_args[i].b.size;
            }

            ret |= marshal_wire_objects_to_args(ctx, wire_args, args, counts);
        }

        free(wire_args);
        return ret;
    }

    if (op == MINK_OP_LOG) {
        if (!ctx->log_enabled) {
            return OBJECT_ERROR_REMOTE;
        }
        if (counts != OBJECT_COUNTS_PACK(1, 0, 0, 0) || !args || !args[0].bi.ptr) {
            return OBJECT_ERROR_REMOTE;
        }
        return log_queue_push(ctx, args[0].bi.ptr, args[0].bi.size);
    }

    if (op == OBJECT_OP_RELEASE) {
        if (ctx->refcnt < 1) {
            return OBJECT_ERROR_MAXDATA;
        }
        if (ref_put(&ctx->refcnt) == 0) {
            invoke_context_destroy(ctx);
        }
        return OBJECT_OK;
    }

    if (op == OBJECT_OP_RETAIN) {
        if (ctx->refcnt == 0x7fffffff) {
            return OBJECT_ERROR_MAXDATA;
        }
        ref_get(&ctx->refcnt);
        return OBJECT_OK;
    }

    return OBJECT_ERROR_REMOTE;
}

int TZCom_getFdObject(int fd, struct Object *out)
{
    if (fd < 0 || !out) {
        return OBJECT_ERROR;
    }
    *out = FdWrapper_new(fd);
    return Object_isNull(*out) ? OBJECT_ERROR_KMEM : OBJECT_OK;
}

int MinkDescriptor_shutdownCBService(struct Object obj)
{
    struct InvokeContext *ctx;

    if (obj.invoke != invoke_over_ioctl || !obj.context) {
        return OBJECT_ERROR;
    }

    ctx = (struct InvokeContext *)obj.context;
    if (ctx->cb_ctx) {
        struct MinkCBContext *cb = ctx->cb_ctx;
        ctx->cb_ctx = NULL;
        MinkCBContext_shutdown(cb);
        MinkCBContext_release(cb);
    }
    return OBJECT_OK;
}

int MinkDescriptor_getRootEnv(size_t cb_thread_count, size_t cb_buf_size, struct Object *out)
{
    int root_fd;
    int server_fd;
    struct smcinvoke_server server_req;
    struct MinkCBContext *cb_ctx;
    struct Object obj;

    if (!out) {
        return OBJECT_ERROR;
    }

    root_fd = open(MINK_DEFAULT_DEVICE, O_RDWR);
    if (root_fd < 0) {
        return OBJECT_ERROR;
    }

    memset(&server_req, 0, sizeof(server_req));
    server_req.cb_buf_size = cb_buf_size;
    server_fd = ioctl(root_fd, SMCINVOKE_IOCTL_SERVER_REQ, &server_req);
    if (server_fd < 0) {
        close(root_fd);
        return OBJECT_ERROR;
    }

    cb_ctx = MinkCBContext_new(cb_thread_count, cb_buf_size, server_fd);
    if (!cb_ctx) {
        close(server_fd);
        close(root_fd);
        return OBJECT_ERROR_KMEM;
    }

    MinkCBContext_wait_threads_created(cb_ctx);
    obj = invoke_object_make(root_fd, cb_ctx);
    MinkCBContext_release(cb_ctx);
    if (Object_isNull(obj)) {
        close(root_fd);
        return OBJECT_ERROR_KMEM;
    }

    *out = obj;
    return OBJECT_OK;
}

int TZCom_getRootEnvObject(struct Object *out)
{
    return MinkDescriptor_getRootEnv(DEFAULT_CB_OBJ_THREAD_CNT, SMCINVOKE_TZ_MIN_BUF_SIZE, out);
}

int TZCom_getRootEnvObjectWithCB(size_t cb_thread_count, size_t cb_buf_size, struct Object *out)
{
    return MinkDescriptor_getRootEnv(cb_thread_count, cb_buf_size, out);
}

int TZCom_getClientEnvObject(struct Object *out)
{
    struct Object root = Object_NULL();
    struct Object reader = Object_NULL();
    union ObjectArg args[2];
    uint8_t *blob = NULL;
    size_t blob_len = 0;
    int ret;

    if (!out) {
        return OBJECT_ERROR;
    }

    ret = TZCom_getRootEnvObject(&root);
    if (ret != OBJECT_OK) {
        return ret;
    }

    ret = build_client_credentials(&blob, &blob_len);
    if (ret != OBJECT_OK) {
        (void)Object_release(root);
        return ret;
    }

    ret = CIO_open(blob, blob_len, &reader);
    if (ret == OBJECT_OK) {
        memset(args, 0, sizeof(args));
        args[0].o = reader;
        object_assign_null(&args[1].o);
        ret = Object_invoke(root, 2, args, OBJECT_COUNTS_PACK(0, 0, 1, 1));
        *out = args[1].o;
    }

    if (ret == OBJECT_ERROR_INVALID || ret == OBJECT_ERROR_BADOBJ) {
        memset(args, 0, sizeof(args));
        args[0].bi.ptr = blob;
        args[0].bi.size = blob_len;
        object_assign_null(&args[1].o);
        ret = Object_invoke(root, 1, args, OBJECT_COUNTS_PACK(1, 0, 0, 1));
        *out = args[1].o;
    }

    if (!Object_isNull(reader)) {
        (void)Object_release(reader);
    }
    if (!Object_isNull(root)) {
        (void)Object_release(root);
    }
    free(blob);
    return ret;
}
