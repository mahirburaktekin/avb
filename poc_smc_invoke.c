#define _GNU_SOURCE

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <stdint.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h> 
#include <sys/types.h>
#include <unistd.h>

#if defined(__has_include) && __has_include(<linux/qseecom_dma_heap_phys.h>)
#include <linux/qseecom_dma_heap_phys.h>
#endif

#ifndef QSEECOM_TA_SHM_IOCTL_ALLOC
#define QSEECOM_TA_SHM_IOC_MAGIC 'Q'
#define QSEECOM_TA_SHM_FLAG_REQUIRE_32BIT (1U << 0)
#define QSEECOM_TA_SHM_SYNC_CLEAN (1U << 0)
#define QSEECOM_TA_SHM_SYNC_INVALIDATE (1U << 1)
struct qseecom_ta_shm_alloc
{
    uint64_t size;
    uint64_t phys;
    uint32_t flags;
    uint32_t reserved[3];
};
struct qseecom_ta_shm_sync
{
    uint32_t flags;
    uint32_t reserved;
};
#define QSEECOM_TA_SHM_IOCTL_ALLOC \
    _IOWR(QSEECOM_TA_SHM_IOC_MAGIC, 0x0, struct qseecom_ta_shm_alloc)
#define QSEECOM_TA_SHM_IOCTL_SYNC \
    _IOW(QSEECOM_TA_SHM_IOC_MAGIC, 0x1, struct qseecom_ta_shm_sync)
#define QSEECOM_TA_SHM_IOCTL_FREE \
    _IO(QSEECOM_TA_SHM_IOC_MAGIC, 0x2)
#endif

#define TA_PART_PATH "/dev/block/bootdevice/by-name/keymaster_a"
#define QSEECOM_TA_SHM_DEV "/dev/qseecom_ta_shm"
#define QSEECOM_TA_ADDR_PREP_FLAGS \
    (QSEECOM_TA_SHM_SYNC_CLEAN)
#define QSEECOM_TA_ADDR_DONE_FLAGS \
    (QSEECOM_TA_SHM_SYNC_INVALIDATE)
#define APPLOADER_OBJECT_ID 3U
#define CKMHAL_OBJECT_ID 0x96U
#define MINK_BUSY_RETRY 5
#define MINK_BUSY_SLEEP_SEC 1
#define MINK_RET_BUSY (-99)

#define DATA_SIZE 0x2000U
#define SB_SIZE 4096U
#define REQ_OFF 0x000U
#define RSP_OFF 0x040U

#define OBJECT_OP_RELEASE 0xFFFFU
#define OBJECT_COUNTS_PACK(bi, bo, oi, oo) \
    (((uint32_t)(bi) & 0xFU) |             \
     (((uint32_t)(bo) & 0xFU) << 4) |      \
     (((uint32_t)(oi) & 0xFU) << 8) |      \
     (((uint32_t)(oo) & 0xFU) << 12))
#define COUNTS_BI_OO OBJECT_COUNTS_PACK(1, 0, 0, 1)
#define COUNTS_OO OBJECT_COUNTS_PACK(0, 0, 0, 1)

#define KM_GET_VERSION 0x200U
#define KM_READ_KM_DEVICE_STATE 0x202U
#define KM_WRITE_KM_DEVICE_STATE 0x203U
#define KM_DISPATCH_OP 0U

#define DEVICE_MAGIC "ANDROID-BOOT!"
#define DEVICE_MAGIC_SIZE 13

typedef int32_t (*invoke_fn_t)(void *ctx, uint32_t op, void *args, uint32_t counts);
typedef struct
{
    invoke_fn_t invoke;
    void *context;
} Object;
typedef struct
{
    void *ptr;
    size_t size;
} ObjectBuf;
typedef union
{
    ObjectBuf b;
    Object o;
} ObjectArg;
typedef struct{
    ObjectBuf b;
    uintptr_t fd;
    uintptr_t padding;
} ObjectArgfd;
typedef int32_t (*get_client_env_fn_t)(Object *out);

typedef struct
{
    void *dl;
    get_client_env_fn_t get_client_env;
} mink_t;

typedef struct
{
    uint8_t *data;
    size_t size;
} blob_t;

typedef struct
{
    int fd;
    void *ptr;
    size_t size;
    uint64_t ta_addr;
} ta_shm_t;

typedef struct
{
    char magic[13];
    uint8_t is_unlocked;
    uint8_t is_unlock_critical;
    uint8_t is_charger_screen_enabled;
    char bootloader_version[64];
    char radio_version[64];
    uint8_t verity_mode;
    uint8_t reserved[3];
    uint32_t user_public_key_length;
    char user_public_key[2048];
    uint64_t rollback_index[32];
    uint8_t persistent_val[752];
    uint64_t golden_snapshot;
    char audio_fw_version[16];
    uint8_t ipc_logging_enabled;
    uint8_t padding[7];
} __attribute__((packed)) DeviceInfo;

typedef struct
{
    uint32_t cmd_id;
} __attribute__((packed)) km_ver_req_t;

typedef struct
{
    int32_t status;
    uint32_t major, minor, app_major, app_minor;
} __attribute__((packed)) km_ver_rsp_t;

// 64 - bit request format, sizeof must be 16
//layout from sub_1A8EC decompile(n0xC == 16 branch):
//cmd_id @offset 0(4 bytes)
//shared_buf @offset 4(8 bytes, read as uint64)
//buf_size @offset 12(4 bytes)
typedef struct
{
    uint32_t cmd_id;
    uint64_t shared_buf_ptr;
    uint32_t buf_size;
} __attribute__((packed)) km_rw_req_t;

typedef struct
{
    int32_t status;
    uint32_t unknown;
    int32_t rsp_status;
} __attribute__((packed)) km_rw_rsp_t;

_Static_assert(sizeof(km_rw_req_t) == 16, "km_rw_req_t must be 16 bytes");
_Static_assert(sizeof(DeviceInfo) == 0xCA8, "DeviceInfo size mismatch");

static int obj_null(Object o) { return o.invoke == NULL; }
static void obj_reset(Object *o)
{
    if (o)
    {
        o->invoke = NULL;
        o->context = NULL;
    }
}

static int32_t obj_invoke(Object o, uint32_t op, ObjectArg *args, uint32_t counts)
{
    if (obj_null(o))
        return -EINVAL;
    return o.invoke(o.context, op, args, counts);
}
static int32_t obj_invokefd(Object o, uint32_t op, ObjectArgfd *args, uint32_t counts)
{
    if (obj_null(o))
        return -EINVAL;
    return o.invoke(o.context, op, args, counts);
}
static void obj_release(Object *o)
{
    if (!o || obj_null(*o))
        return;
    (void)obj_invoke(*o, OBJECT_OP_RELEASE, NULL, 0);
    obj_reset(o);
}

static void blob_free(blob_t *b)
{
    if (!b)
        return;
    free(b->data);
    b->data = NULL;
    b->size = 0;
}

static int fd_size(int fd, uint64_t *out)
{
    struct stat st;
    *out = 0;
    if (ioctl(fd, BLKGETSIZE64, out) == 0 && *out)
        return 0;
    if (fstat(fd, &st) == 0 && st.st_size > 0)
    {
        *out = (uint64_t)st.st_size;
        return 0;
    }
    return -1;
}

static int blob_read_file(const char *path, blob_t *b)
{
    int fd;
    uint64_t total;
    size_t done = 0;
    memset(b, 0, sizeof(*b));
    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
    {
        fprintf(stderr, "open %s: %s\n", path, strerror(errno));
        return -1;
    }
    if (fd_size(fd, &total) < 0 || !total)
    {
        close(fd);
        return -1;
    }
    b->data = malloc((size_t)total);
    if (!b->data)
    {
        close(fd);
        return -1;
    }
    while (done < (size_t)total)
    {
        ssize_t n = read(fd, b->data + done, (size_t)total - done);
        if (n < 0)
        {
            if (errno == EINTR)
                continue;
            blob_free(b);
            close(fd);
            return -1;
        }
        if (!n)
            break;
        done += (size_t)n;
    }
    close(fd);
    if (!done)
    {
        blob_free(b);
        return -1;
    }
    b->size = done;
    return 0;
}

static int ta_shm_sync(ta_shm_t *b, uint32_t flags)
{
    struct qseecom_ta_shm_sync sync;

    if (!b || b->fd < 0)
        return -EINVAL;

    memset(&sync, 0, sizeof(sync));
    sync.flags = flags;
    if (ioctl(b->fd, QSEECOM_TA_SHM_IOCTL_SYNC, &sync) < 0)
    {
        int saved_errno = errno;

        fprintf(stderr, "[dbg] ioctl %s sync flags=0x%x failed: %s\n",
                QSEECOM_TA_SHM_DEV, flags, strerror(saved_errno));
        return -saved_errno;
    }

    fprintf(stderr, "[dbg] ta_shm fd=%d sync flags=0x%x ta_phys=0x%llx\n",
            b->fd, flags, (unsigned long long)b->ta_addr);
    return 0;
}

static int ta_shm_alloc(ta_shm_t *b, size_t sz)
{
    struct qseecom_ta_shm_alloc alloc;
    void *m;
    int fd;

    memset(b, 0, sizeof(*b));
    b->fd = -1;

    fd = open(QSEECOM_TA_SHM_DEV, O_RDWR | O_CLOEXEC);
    if (fd < 0)
    {
        int saved_errno = errno;

        fprintf(stderr, "open %s failed: %s\n",
                QSEECOM_TA_SHM_DEV, strerror(saved_errno));
        return -saved_errno;
    }

    memset(&alloc, 0, sizeof(alloc));
    alloc.size = sz;
    alloc.flags = 0;
    if (ioctl(fd, QSEECOM_TA_SHM_IOCTL_ALLOC, &alloc) < 0)
    {
        int saved_errno = errno;

        fprintf(stderr, "ioctl %s alloc size=0x%zx failed: %s\n",
                QSEECOM_TA_SHM_DEV, sz, strerror(saved_errno));
        close(fd);
        return -saved_errno;
    }

    if (!alloc.phys || alloc.size < sz)
    {
        fprintf(stderr, "bad TA shm alloc phys=0x%llx size=0x%llx requested=0x%zx\n",
                (unsigned long long)alloc.phys,
                (unsigned long long)alloc.size, sz);
        (void)ioctl(fd, QSEECOM_TA_SHM_IOCTL_FREE);
        close(fd);
        return -EINVAL;
    }

    m = mmap(NULL, (size_t)alloc.size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (m == MAP_FAILED)
    {
        int saved_errno = errno;

        fprintf(stderr, "mmap %s size=0x%llx failed: %s\n",
                QSEECOM_TA_SHM_DEV, (unsigned long long)alloc.size,
                strerror(saved_errno));
        (void)ioctl(fd, QSEECOM_TA_SHM_IOCTL_FREE);
        close(fd);
        return -saved_errno;
    }

    b->fd = fd;
    b->ptr = m;
    b->size = (size_t)alloc.size;
    b->ta_addr = alloc.phys;
    memset(b->ptr, 0, b->size);
    if (ta_shm_sync(b, QSEECOM_TA_ADDR_PREP_FLAGS) < 0)
    {
        munmap(b->ptr, b->size);
        (void)ioctl(fd, QSEECOM_TA_SHM_IOCTL_FREE);
        close(fd);
        memset(b, 0, sizeof(*b));
        b->fd = -1;
        return -1;
    }

    printf("[+] ta_shm fd=%d ptr=%p ta_phys=0x%llx size=0x%zx\n",
           b->fd, b->ptr, (unsigned long long)b->ta_addr, b->size);
    return 0;
}

static void ta_shm_free(ta_shm_t *b)
{
    if (!b)
        return;
    if (b->ptr)
    {
        munmap(b->ptr, b->size);
        b->ptr = NULL;
    }
    if (b->fd >= 0)
    {
        (void)ioctl(b->fd, QSEECOM_TA_SHM_IOCTL_FREE);
        close(b->fd);
        b->fd = -1;
    }
    b->size = 0;
    b->ta_addr = 0;
}

static int mink_open(mink_t *m)
{
    memset(m, 0, sizeof(*m));
    m->dl = dlopen("libminkdescriptor.so", RTLD_NOW | RTLD_LOCAL);
    if (!m->dl)
    {
        fprintf(stderr, "dlopen: %s\n", dlerror());
        return -1;
    }
    m->get_client_env = (get_client_env_fn_t)dlsym(m->dl, "TZCom_getClientEnvObject");
    if (!m->get_client_env)
    {
        fprintf(stderr, "dlsym: %s\n", dlerror());
        dlclose(m->dl);
        return -1;
    }
    return 0;
}

static void mink_close(mink_t *m)
{
    if (m && m->dl)
        dlclose(m->dl);
    memset(m, 0, sizeof(*m));
}

static int mink_client_env(mink_t *m, Object *out)
{
    int32_t ret;
    obj_reset(out);
    ret = m->get_client_env(out);
    if (ret || obj_null(*out))
    {
        fprintf(stderr, "TZCom_getClientEnvObject: %d\n", ret);
        obj_reset(out);
        return -1;
    }
    return 0;
}

static int mink_open_by_id(Object env, uint32_t id, Object *out)
{
    ObjectArg args[2];
    int32_t ret;
    int i;
    for (i = 0; i < MINK_BUSY_RETRY; i++)
    {
        memset(args, 0, sizeof(args));
        args[0].b.ptr = &id;
        args[0].b.size = sizeof(id);
        ret = obj_invoke(env, 0, args, COUNTS_BI_OO);
        if (ret == 0 && !obj_null(args[1].o))
        {
            *out = args[1].o;
            return 0;
        }
        if (ret != MINK_RET_BUSY)
            break;
        sleep(MINK_BUSY_SLEEP_SEC);
    }
    fprintf(stderr, "open id=%u: %d\n", id, ret);
    obj_reset(out);
    return -1;
}

static int apploader_load(Object loader, const void *buf, size_t len, Object *out)
{
    ObjectArg args[2];
    int32_t ret;
    memset(args, 0, sizeof(args));
    args[0].b.ptr = (void *)buf;
    args[0].b.size = len;
    ret = obj_invoke(loader, 0, args, COUNTS_BI_OO);
    if (ret || obj_null(args[1].o))
    {
        fprintf(stderr, "loadFromBuffer: %d\n", ret);
        obj_reset(out);
        return -1;
    }
    *out = args[1].o;
    return 0;
}

static int loaded_ta_get_app_obj(Object loaded, Object *out)
{
    ObjectArg args[1];
    int32_t ret;
    memset(args, 0, sizeof(args));
    ret = obj_invoke(loaded, 2, args, COUNTS_OO);
    if (ret || obj_null(args[0].o))
    {
        fprintf(stderr, "getAppObject: %d\n", ret);
        obj_reset(out);
        return -1;
    }
    *out = args[0].o;
    return 0;
}

static int load_keymaster(mink_t *m, Object *app_obj)
{
    int ret = -1;
    blob_t ta = {0};
    Object env = {0}, loader = {0}, loaded = {0};
    obj_reset(app_obj);
    if (blob_read_file(TA_PART_PATH, &ta) < 0)
        goto out;
    printf("[+] read %zu bytes\n", ta.size);
    if (mink_client_env(m, &env) < 0)
        goto out;
    if (mink_open_by_id(env, APPLOADER_OBJECT_ID, &loader) < 0)
        goto out;
    if (apploader_load(loader, ta.data, ta.size, &loaded) < 0)
        goto out;
    if (loaded_ta_get_app_obj(loaded, app_obj) < 0)
        goto out;
    printf("[+] app_obj ok\n");
    ret = 0;
out:
    obj_release(&loaded);
    obj_release(&loader);
    obj_release(&env);
    blob_free(&ta);
    return ret;
}

static int open_ckmhal(Object app_obj, Object *out)
{
    uint32_t id = CKMHAL_OBJECT_ID;
    ObjectArg args[2];
    int32_t ret;
    memset(args, 0, sizeof(args));
    args[0].b.ptr = &id;
    args[0].b.size = sizeof(id);
    ret = obj_invoke(app_obj, 0, args, COUNTS_BI_OO);
    if (ret || obj_null(args[1].o))
    {
        fprintf(stderr, "open CKMHal: %d\n", ret);
        obj_reset(out);
        return -1;
    }
    *out = args[1].o;
    return 0;
}

static int km_get_version(Object obj, km_ver_rsp_t *rsp)
{
    km_ver_req_t req = {KM_GET_VERSION};
    ObjectArg args[2];
    memset(rsp, 0, sizeof(*rsp));
    memset(args, 0, sizeof(args));
    args[0].b.ptr = &req;
    args[0].b.size = sizeof(req);
    args[1].b.ptr = rsp;
    args[1].b.size = sizeof(*rsp);
    return obj_invoke(obj, KM_DISPATCH_OP, args, OBJECT_COUNTS_PACK(1, 1, 0, 0));
}

//READ_KM_DEVICE_STATE
//BI[0].size = 16 triggers n0xC == 16 branch in TA(64 - bit shared_buf_ptr)
//BO[0] = same sb page as req, rsp written at RSP_OFF = 0x40
//shared_buf_ptr = qtee shmbridge physical address from /dev/qseecom_ta_shm
static int km_read_state(Object obj, uint8_t *sb, ta_shm_t *data, km_rw_rsp_t *rsp)
{
    km_rw_req_t *req = (km_rw_req_t *)(sb + REQ_OFF);
    km_rw_rsp_t *r = (km_rw_rsp_t *)(sb + RSP_OFF);
    ObjectArg args[2];
    int32_t ret;

    memset(sb, 0, SB_SIZE);
    memset(data->ptr, 0, data->size);

    if (ta_shm_sync(data, QSEECOM_TA_ADDR_PREP_FLAGS) < 0)
        return -1;

    fprintf(stderr, "[dbg] READ VA=%p TA_PHYS=0x%llx size=%u\n",
            data->ptr, (unsigned long long)data->ta_addr, (uint32_t)data->size);
    
    req->cmd_id = KM_READ_KM_DEVICE_STATE;
    req->shared_buf_ptr = data->ta_addr;
    req->buf_size = (uint32_t)data->size;

    memset(args, 0, sizeof(args));
//BI[0] : req at sb + REQ_OFF, size = 16 exact
    args[0].b.ptr = req;
    args[0].b.size = sizeof(km_rw_req_t);
    
//BO[0] : same sb page, rsp at sb + RSP_OFF = 0x40
    args[1].b.ptr = r;
    args[1].b.size = sizeof(km_rw_rsp_t);

    ret = obj_invoke(obj, KM_DISPATCH_OP, args, OBJECT_COUNTS_PACK(1, 1, 0, 0));
    if (ret == 0 &&
        ta_shm_sync(data, QSEECOM_TA_ADDR_DONE_FLAGS) < 0)
        return -1;
    fprintf(stderr, "READ ret=%d status=%d rsp_status=%d\n",
            ret, r->status, r->rsp_status);

    memcpy(rsp, r, sizeof(*rsp));
    return (ret == 0) ? 0 : -1;
}

static int km_write_state(Object obj, uint8_t *sb, ta_shm_t *data, km_rw_rsp_t *rsp)
{
    km_rw_req_t *req = (km_rw_req_t *)(sb + REQ_OFF);
    km_rw_rsp_t *r = (km_rw_rsp_t *)(sb + RSP_OFF);
    ObjectArg args[2];
    int32_t ret;

    memset(sb, 0, SB_SIZE);

    if (ta_shm_sync(data, QSEECOM_TA_ADDR_PREP_FLAGS) < 0)
        return -1;

    fprintf(stderr, "[dbg] WRITE VA=%p TA_PHYS=0x%llx size=%u\n",
            data->ptr, (unsigned long long)data->ta_addr, (uint32_t)data->size);

    req->cmd_id = KM_WRITE_KM_DEVICE_STATE;
    req->shared_buf_ptr = data->ta_addr;
    req->buf_size = (uint32_t)data->size;

    memset(args, 0, sizeof(args));
    args[0].b.ptr = req;
    args[0].b.size = sizeof(km_rw_req_t);
    args[1].b.ptr = r;
    args[1].b.size = sizeof(km_rw_rsp_t);

    ret = obj_invoke(obj, KM_DISPATCH_OP, args, OBJECT_COUNTS_PACK(1, 1, 0, 0));
    if (ret == 0 &&
        ta_shm_sync(data, QSEECOM_TA_ADDR_DONE_FLAGS) < 0)
        return -1;
    fprintf(stderr, "WRITE ret=%d status=%d rsp_status=%d\n",
            ret, r->status, r->rsp_status);

    memcpy(rsp, r, sizeof(*rsp));
    return (ret == 0) ? 0 : -1;
}

static DeviceInfo *find_devinfo(uint8_t *buf, size_t len)
{
    size_t off;
    if (!buf || len < sizeof(DeviceInfo))
        return NULL;
    for (off = 0; off + sizeof(DeviceInfo) <= len; off += 4)
        if (!memcmp(buf + off, DEVICE_MAGIC, DEVICE_MAGIC_SIZE))
            return (DeviceInfo *)(buf + off);
    return NULL;
}

static int confirm(void)
{
    char line[32];
    printf("Type YES to confirm: ");
    fflush(stdout);
    if (!fgets(line, sizeof(line), stdin))
        return 0;
    line[strcspn(line, "\r\n")] = '\0';
    return !strcmp(line, "YES");
}

int main(int argc, char **argv)
{
    int i, do_write = 0, rc = 1;
    mink_t m;
    Object app_obj = {0}, ckmhal = {0};
    uint8_t *sb = NULL;
    ta_shm_t data_buf = {-1, NULL, 0, 0};
    km_ver_rsp_t ver_rsp;
    km_rw_rsp_t rw_rsp;
    DeviceInfo *di = NULL, di_copy;

    for (i = 1; i < argc; i++)
    {
        if (!strcmp(argv[i], "-w") || !strcmp(argv[i], "--write"))
            do_write = 1;
        else if (!strcmp(argv[i], "-h") || !strcmp(argv[i], "--help"))
        {
            printf("Usage: %s [-w|--write]\n", argv[0]);
            return 0;
        }
    }

    if (mink_open(&m) < 0)
        return 1;

    sb = calloc(1, SB_SIZE);
    if (!sb)
    {
        fprintf(stderr, "calloc sb\n");
        goto out;
    }

    if (ta_shm_alloc(&data_buf, DATA_SIZE) < 0)
        goto out;

    if (load_keymaster(&m, &app_obj) < 0)
        goto out;

    if (open_ckmhal(app_obj, &ckmhal) < 0)
        goto out;
    printf("[+] CKMHal 0x%x ok\n", CKMHAL_OBJECT_ID);

    memset(&ver_rsp, 0, sizeof(ver_rsp));
    if (km_get_version(ckmhal, &ver_rsp) < 0)
        goto out;
    if (ver_rsp.status != 0)
    {
        fprintf(stderr, "GET_VERSION status=%d\n", ver_rsp.status);
        goto out;
    }
    printf("[+] Keymaster %u.%u app %u.%u\n",
           ver_rsp.major, ver_rsp.minor, ver_rsp.app_major, ver_rsp.app_minor);

    if (km_read_state(ckmhal, sb, &data_buf, &rw_rsp) < 0)
        goto out;
    if (rw_rsp.status != 0 || rw_rsp.rsp_status != 0)
    {
        fprintf(stderr, "READ error status=%d rsp_status=%d\n",
                rw_rsp.status, rw_rsp.rsp_status);
        // goto out;
    }

    di = find_devinfo((uint8_t *)data_buf.ptr, data_buf.size);
    if (!di)
    {
        fprintf(stderr, "DeviceInfo not found, dumping first 128 bytes:\n");
        for (i = 0; i < 128; i++)
        {
            printf("%02x ", ((uint8_t *)data_buf.ptr)[i]);
            if ((i + 1) % 16 == 0)
                printf("\n");
        }
        goto out;
    }

    printf("\n[+] current state:\n");
    printf("    unlocked:          %u\n", di->is_unlocked);
    printf("    critical unlocked: %u\n", di->is_unlock_critical);
    printf("    verity mode:       %u\n", di->verity_mode);

    if (!do_write)
    {
        rc = 0;
        goto out;
    }

    if (di->is_unlocked && di->is_unlock_critical)
    {
        printf("[!] already unlocked\n");
        rc = 0;
        goto out;
    }

    printf("\n[!] WARNING: bootloader will be UNLOCKED\n");
    printf("[!] ALL DATA WIPED / WARRANTY VOID\n\n");
    if (!confirm())
    {
        printf("cancelled\n");
        rc = 0;
        goto out;
    }

    memcpy(&di_copy, di, sizeof(di_copy));
    di_copy.is_unlocked = 1;
    di_copy.is_unlock_critical = 1;

    memset(data_buf.ptr, 0, data_buf.size);
    memcpy(data_buf.ptr, &di_copy, sizeof(di_copy));

    if (km_write_state(ckmhal, sb, &data_buf, &rw_rsp) < 0)
        goto out;
    if (rw_rsp.status != 0 || rw_rsp.rsp_status != 0)
    {
        fprintf(stderr, "WRITE error status=%d rsp_status=%d\n",
                rw_rsp.status, rw_rsp.rsp_status);
        goto out;
    }

    printf("\n[+] SUCCESS\n");
    printf("[+] reboot bootloader then: fastboot -w\n");
    rc = 0;

out:
    obj_release(&ckmhal);
    obj_release(&app_obj);
    ta_shm_free(&data_buf);
    free(sb);
    mink_close(&m);
    return rc;
}
