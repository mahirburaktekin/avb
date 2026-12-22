#ifndef RECONSTRUCTED_MINKDESCRIPTOR_H
#define RECONSTRUCTED_MINKDESCRIPTOR_H

#include <stddef.h>
#include <stdint.h>
#include <sys/ioctl.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SMCINVOKE_USERSPACE_OBJ_NULL (-1)
#define DEFAULT_CB_OBJ_THREAD_CNT 4
#define SMCINVOKE_TZ_MIN_BUF_SIZE 4096

struct smcinvoke_buf {
    uint64_t addr;
    uint64_t size;
};

struct smcinvoke_obj {
    int64_t fd;
    int64_t cb_server_fd;
    int64_t reserved;
};

union smcinvoke_arg {
    struct smcinvoke_buf b;
    struct smcinvoke_obj o;
};

struct smcinvoke_cmd_req {
    uint32_t op;
    uint32_t counts;
    int32_t result;
    uint32_t argsize;
    uint64_t args;
    int64_t reserved;
};

struct smcinvoke_accept {
    uint32_t has_resp;
    int32_t result;
    uint32_t op;
    uint32_t counts;
    int32_t reserved;
    uint32_t argsize;
    uint64_t txn_id;
    int64_t cbobj_id;
    uint64_t buf_len;
    uint64_t buf_addr;
};

struct smcinvoke_server {
    uint64_t cb_buf_size;
    int64_t reserved;
};

#define SMCINVOKE_IOC_MAGIC 0x98

#define SMCINVOKE_IOCTL_INVOKE_REQ \
    _IOWR(SMCINVOKE_IOC_MAGIC, 1, struct smcinvoke_cmd_req)
#define SMCINVOKE_IOCTL_ACCEPT_REQ \
    _IOWR(SMCINVOKE_IOC_MAGIC, 2, struct smcinvoke_accept)
#define SMCINVOKE_IOCTL_SERVER_REQ \
    _IOWR(SMCINVOKE_IOC_MAGIC, 3, struct smcinvoke_server)
#define SMCINVOKE_IOCTL_ACK_LOCAL_OBJ \
    _IOWR(SMCINVOKE_IOC_MAGIC, 4, int64_t)
#define SMCINVOKE_LOG_BUF_SIZE 100
#define SMCINVOKE_IOCTL_LOG \
    _IOC(_IOC_READ | _IOC_WRITE, SMCINVOKE_IOC_MAGIC, 255, SMCINVOKE_LOG_BUF_SIZE)

#define OBJECT_OP_METHOD_MASK 0x0000FFFFu
#define OBJECT_OP_RELEASE (OBJECT_OP_METHOD_MASK - 0u)
#define OBJECT_OP_RETAIN (OBJECT_OP_METHOD_MASK - 1u)

#define OBJECT_COUNTS_MAX_BI 0xF
#define OBJECT_COUNTS_MAX_BO 0xF
#define OBJECT_COUNTS_MAX_OI 0xF
#define OBJECT_COUNTS_MAX_OO 0xF

#define OBJECT_COUNTS_NUM_BI(k) ((size_t)(((k) >> 0) & OBJECT_COUNTS_MAX_BI))
#define OBJECT_COUNTS_NUM_BO(k) ((size_t)(((k) >> 4) & OBJECT_COUNTS_MAX_BO))
#define OBJECT_COUNTS_NUM_OI(k) ((size_t)(((k) >> 8) & OBJECT_COUNTS_MAX_OI))
#define OBJECT_COUNTS_NUM_OO(k) ((size_t)(((k) >> 12) & OBJECT_COUNTS_MAX_OO))
#define OBJECT_COUNTS_NUM_BUFFERS(k) (OBJECT_COUNTS_NUM_BI(k) + OBJECT_COUNTS_NUM_BO(k))
#define OBJECT_COUNTS_NUM_OBJECTS(k) (OBJECT_COUNTS_NUM_OI(k) + OBJECT_COUNTS_NUM_OO(k))

#define OBJECT_COUNTS_INDEX_BI(k) 0
#define OBJECT_COUNTS_INDEX_BO(k) (OBJECT_COUNTS_INDEX_BI(k) + OBJECT_COUNTS_NUM_BI(k))
#define OBJECT_COUNTS_INDEX_OI(k) (OBJECT_COUNTS_INDEX_BO(k) + OBJECT_COUNTS_NUM_BO(k))
#define OBJECT_COUNTS_INDEX_OO(k) (OBJECT_COUNTS_INDEX_OI(k) + OBJECT_COUNTS_NUM_OI(k))
#define OBJECT_COUNTS_TOTAL(k) (OBJECT_COUNTS_INDEX_OO(k) + OBJECT_COUNTS_NUM_OO(k))

#define OBJECT_COUNTS_PACK(in_bufs, out_bufs, in_objs, out_objs) \
    ((uint32_t)((in_bufs) | ((out_bufs) << 4) | ((in_objs) << 8) | ((out_objs) << 12)))

#define OBJECT_OK 0
#define OBJECT_ERROR 1
#define OBJECT_ERROR_INVALID 2
#define OBJECT_ERROR_SIZE_IN 3
#define OBJECT_ERROR_SIZE_OUT 4
#define OBJECT_ERROR_USERBASE 10

#define OBJECT_ERROR_DEFUNCT (-90)
#define OBJECT_ERROR_ABORT (-91)
#define OBJECT_ERROR_BADOBJ (-92)
#define OBJECT_ERROR_NOSLOTS (-93)
#define OBJECT_ERROR_MAXARGS (-94)
#define OBJECT_ERROR_MAXDATA (-95)
#define OBJECT_ERROR_UNAVAIL (-96)
#define OBJECT_ERROR_KMEM (-97)
#define OBJECT_ERROR_REMOTE (-98)
#define OBJECT_ERROR_BUSY (-99)
#define OBJECT_ERROR_TIMEOUT (-103)

/*
 * Inferred local-only helper ops used by libminkdescriptor.so.
 * 0xFFFC: queue a log string that will be piggybacked on the next invoke.
 * 0xFFFD: ask a local object to expose its backing fd.
 */
#define MINK_OP_LOG 0xFFFCu
#define MINK_OP_GET_FD 0xFFFDu

struct Object;
union ObjectArg;

typedef int32_t (*ObjectInvoke)(void *ctx, uint32_t op, union ObjectArg *args, uint32_t counts);

struct Object {
    ObjectInvoke invoke;
    void *context;
};

struct ObjectBuf {
    void *ptr;
    size_t size;
};

struct ObjectBufIn {
    const void *ptr;
    size_t size;
};

union ObjectArg {
    struct ObjectBuf b;
    struct ObjectBufIn bi;
    struct Object o;
};

static inline int32_t Object_invoke(struct Object o, uint32_t op, union ObjectArg *args, uint32_t counts)
{
    return o.invoke ? o.invoke(o.context, op, args, counts) : OBJECT_ERROR_BADOBJ;
}

static inline int Object_isNull(struct Object o)
{
    return o.invoke == NULL;
}

static inline struct Object Object_NULL(void)
{
    struct Object obj = {0, 0};
    return obj;
}

static inline int32_t Object_release(struct Object o)
{
    return Object_invoke(o, OBJECT_OP_RELEASE, NULL, 0);
}

static inline int32_t Object_retain(struct Object o)
{
    return Object_invoke(o, OBJECT_OP_RETAIN, NULL, 0);
}

static inline void Object_replace(struct Object *dst, struct Object src)
{
    if (!dst) {
        return;
    }
    if (!Object_isNull(*dst)) {
        (void)Object_release(*dst);
    }
    if (!Object_isNull(src)) {
        (void)Object_retain(src);
    }
    *dst = src;
}

/*
 * Important ABI notes inferred from the userspace library + kernel driver:
 *
 * 1. smcinvoke_cmd_req.args is a user virtual address that points to an array
 *    of union smcinvoke_arg. The kernel first copies that array from userspace.
 *
 * 2. For BI/BO entries, arg.b.addr is also a user virtual address. The kernel
 *    uses copy_from_user()/copy_to_user() on that address. It is not an fd slot.
 *
 * 3. If you want fd-backed shared memory, pass it as an OI Object
 *    (arg.o.fd / TZCom_getFdObject / FdWrapper_new). The driver only accepts
 *    dma-buf style fds there; memfd/ashmem/plain file descriptors do not match
 *    the kernel's dma_buf_get() path.
 */

int MinkDescriptor_getRootEnv(size_t cb_thread_count, size_t cb_buf_size, struct Object *out);
int TZCom_getRootEnvObject(struct Object *out);
int TZCom_getRootEnvObjectWithCB(size_t cb_thread_count, size_t cb_buf_size, struct Object *out);
int TZCom_getClientEnvObject(struct Object *out);
int TZCom_getFdObject(int fd, struct Object *out);
int MinkDescriptor_shutdownCBService(struct Object obj);
int TimedRetryForwarder_new(size_t timeout_ms, size_t sleep_ms, struct Object inner, struct Object *out);
int CIO_open(const void *buf, size_t len, struct Object *out);

struct Object FdWrapper_new(int fd);
void *FdWrapperFromObject(struct Object obj);
void FdWrapper_delete(void *ctx);
int32_t FdWrapper_release(void *ctx);
int32_t FdWrapper_invoke(void *ctx, uint32_t op, union ObjectArg *args, uint32_t counts);

#ifdef __cplusplus
}
#endif

#endif
