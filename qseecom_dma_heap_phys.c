// SPDX-License-Identifier: GPL-2.0-only
/*
 * Allocate qtee shmbridge memory for legacy QSEE-style TA command buffers.
 *
 * The module returns the TA-visible physical address and lets userspace mmap
 * the same buffer.  It intentionally does not consume dma-buf fds; the backing
 * memory comes from qtee_shmbridge_allocate_shm(), matching smcinvoke's SMC
 * message buffers.
 *
 * For GKI/out-of-tree loading, the qtee_shmbridge helpers are resolved at
 * runtime instead of being linked as module dependencies.  This keeps direct
 * insmod from failing on non-KMI qtee symbols.
 */

#include <linux/capability.h>
#include <linux/fs.h>
#include <linux/io.h>
#include <linux/kernel.h>
#include <linux/kref.h>
#include <linux/limits.h>
#ifdef CONFIG_KPROBES
#include <linux/kprobes.h>
#endif
#include <linux/miscdevice.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/uaccess.h>

#include <uapi/linux/qseecom_dma_heap_phys.h>

/* Local copy of the small qtee_shmbridge ABI, kept to avoid vendor headers. */
struct qtee_shm {
	phys_addr_t paddr;
	void *vaddr;
	size_t size;
};

typedef int32_t (*qtee_shmbridge_allocate_shm_t)(size_t size,
						 struct qtee_shm *shm);
typedef void (*qtee_shmbridge_free_shm_t)(struct qtee_shm *shm);
typedef void (*qtee_shmbridge_flush_shm_buf_t)(struct qtee_shm *shm);
typedef void (*qtee_shmbridge_inv_shm_buf_t)(struct qtee_shm *shm);

#define QTSM_DEVICE_NAME	"qseecom_ta_shm"

struct qtsm_context {
	struct kref refcount;
	struct mutex lock;
	struct qtee_shm raw_shm;
	struct qtee_shm shm;
	size_t requested_size;
	atomic_t mmap_count;
	bool allocated;
	bool file_released;
};

static bool qtsm_verbose = true;
module_param_named(verbose, qtsm_verbose, bool, 0644);
MODULE_PARM_DESC(verbose, "Enable qseecom TA shm allocation logs");

static unsigned long qtsm_qtee_shmbridge_allocate_shm_addr;
module_param_named(qtee_shmbridge_allocate_shm_addr,
		   qtsm_qtee_shmbridge_allocate_shm_addr, ulong, 0400);
MODULE_PARM_DESC(qtee_shmbridge_allocate_shm_addr,
		 "Optional address override for qtee_shmbridge_allocate_shm");

static unsigned long qtsm_qtee_shmbridge_free_shm_addr;
module_param_named(qtee_shmbridge_free_shm_addr,
		   qtsm_qtee_shmbridge_free_shm_addr, ulong, 0400);
MODULE_PARM_DESC(qtee_shmbridge_free_shm_addr,
		 "Optional address override for qtee_shmbridge_free_shm");

static unsigned long qtsm_qtee_shmbridge_flush_shm_buf_addr;
module_param_named(qtee_shmbridge_flush_shm_buf_addr,
		   qtsm_qtee_shmbridge_flush_shm_buf_addr, ulong, 0400);
MODULE_PARM_DESC(qtee_shmbridge_flush_shm_buf_addr,
		 "Optional address override for qtee_shmbridge_flush_shm_buf");

static unsigned long qtsm_qtee_shmbridge_inv_shm_buf_addr;
module_param_named(qtee_shmbridge_inv_shm_buf_addr,
		   qtsm_qtee_shmbridge_inv_shm_buf_addr, ulong, 0400);
MODULE_PARM_DESC(qtee_shmbridge_inv_shm_buf_addr,
		 "Optional address override for qtee_shmbridge_inv_shm_buf");

static qtee_shmbridge_allocate_shm_t qtsm_qtee_shmbridge_allocate_shm;
static qtee_shmbridge_free_shm_t qtsm_qtee_shmbridge_free_shm;
static qtee_shmbridge_flush_shm_buf_t qtsm_qtee_shmbridge_flush_shm_buf;
static qtee_shmbridge_inv_shm_buf_t qtsm_qtee_shmbridge_inv_shm_buf;

static const struct file_operations qtsm_fops;

static struct miscdevice qtsm_miscdev = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = QTSM_DEVICE_NAME,
	.fops = &qtsm_fops,
	.mode = 0600,
};

#define qtsm_info(dev, fmt, ...)					\
	do {								\
		if (qtsm_verbose)					\
			dev_info(dev, fmt, ##__VA_ARGS__);		\
	} while (0)

static void qtsm_context_destroy(struct kref *ref)
{
	struct qtsm_context *ctx = container_of(ref, struct qtsm_context,
					       refcount);

	WARN_ON(ctx->allocated);
	kfree(ctx);
}

static void qtsm_context_get(struct qtsm_context *ctx)
{
	kref_get(&ctx->refcount);
}

static void qtsm_context_put(struct qtsm_context *ctx)
{
	kref_put(&ctx->refcount, qtsm_context_destroy);
}

static bool qtsm_range_fits_u32(phys_addr_t phys, size_t size)
{
	u64 addr = (u64)phys;

	return size && addr <= U32_MAX && (u64)(size - 1) <= U32_MAX - addr;
}

static unsigned long qtsm_lookup_symbol(const char *name)
{
#ifdef CONFIG_KPROBES
	struct kprobe kp = {
		.symbol_name = name,
	};
	unsigned long addr;
	int ret;

	ret = register_kprobe(&kp);
	if (ret)
		return 0;

	addr = (unsigned long)kp.addr;
	unregister_kprobe(&kp);
	return addr;
#else
	(void)name;
	return 0;
#endif
}

static unsigned long qtsm_get_symbol_addr(unsigned long override,
					  const char *name)
{
	if (override)
		return override;

	return qtsm_lookup_symbol(name);
}

static int qtsm_bind_qtee_shmbridge_api(void)
{
	qtsm_qtee_shmbridge_allocate_shm_addr =
		qtsm_get_symbol_addr(qtsm_qtee_shmbridge_allocate_shm_addr,
				     "qtee_shmbridge_allocate_shm");
	qtsm_qtee_shmbridge_free_shm_addr =
		qtsm_get_symbol_addr(qtsm_qtee_shmbridge_free_shm_addr,
				     "qtee_shmbridge_free_shm");
	qtsm_qtee_shmbridge_flush_shm_buf_addr =
		qtsm_get_symbol_addr(qtsm_qtee_shmbridge_flush_shm_buf_addr,
				     "qtee_shmbridge_flush_shm_buf");
	qtsm_qtee_shmbridge_inv_shm_buf_addr =
		qtsm_get_symbol_addr(qtsm_qtee_shmbridge_inv_shm_buf_addr,
				     "qtee_shmbridge_inv_shm_buf");

	if (!qtsm_qtee_shmbridge_allocate_shm_addr ||
	    !qtsm_qtee_shmbridge_free_shm_addr ||
	    !qtsm_qtee_shmbridge_flush_shm_buf_addr ||
	    !qtsm_qtee_shmbridge_inv_shm_buf_addr)
		return -ENOENT;

	qtsm_qtee_shmbridge_allocate_shm =
		(qtee_shmbridge_allocate_shm_t)
		qtsm_qtee_shmbridge_allocate_shm_addr;
	qtsm_qtee_shmbridge_free_shm =
		(qtee_shmbridge_free_shm_t)
		qtsm_qtee_shmbridge_free_shm_addr;
	qtsm_qtee_shmbridge_flush_shm_buf =
		(qtee_shmbridge_flush_shm_buf_t)
		qtsm_qtee_shmbridge_flush_shm_buf_addr;
	qtsm_qtee_shmbridge_inv_shm_buf =
		(qtee_shmbridge_inv_shm_buf_t)
		qtsm_qtee_shmbridge_inv_shm_buf_addr;

	return 0;
}

static void qtsm_reset_allocation(struct qtsm_context *ctx)
{
	if (!ctx->allocated)
		return;

	qtsm_qtee_shmbridge_free_shm(&ctx->raw_shm);
	memset(&ctx->raw_shm, 0, sizeof(ctx->raw_shm));
	memset(&ctx->shm, 0, sizeof(ctx->shm));
	ctx->requested_size = 0;
	ctx->allocated = false;
}

static int qtsm_alloc_locked(struct qtsm_context *ctx,
			     struct qseecom_ta_shm_alloc *req)
{
	struct device *dev = qtsm_miscdev.this_device;
	struct qtee_shm raw = {0};
	size_t size, raw_size;
	phys_addr_t aligned_paddr;
	unsigned long align_delta;
	int ret;

	if (!req->size)
		return -EINVAL;

	if (req->flags & ~QSEECOM_TA_SHM_VALID_ALLOC_FLAGS)
		return -EINVAL;

	if (memchr_inv(req->reserved, 0, sizeof(req->reserved)))
		return -EINVAL;

	if (ctx->allocated)
		return -EBUSY;

	size = PAGE_ALIGN(req->size);
	if (!size || size < req->size)
		return -EOVERFLOW;

	if (size > SIZE_MAX - (PAGE_SIZE - 1))
		return -EOVERFLOW;

	raw_size = size + PAGE_SIZE - 1;
	ret = qtsm_qtee_shmbridge_allocate_shm(raw_size, &raw);
	if (ret)
		return ret;

	aligned_paddr = PAGE_ALIGN(raw.paddr);
	align_delta = (unsigned long)(aligned_paddr - raw.paddr);
	if (align_delta + size > raw.size) {
		ret = -EINVAL;
		goto err_free;
	}

	if ((req->flags & QSEECOM_TA_SHM_FLAG_REQUIRE_32BIT) &&
	    !qtsm_range_fits_u32(aligned_paddr, size)) {
		ret = -ERANGE;
		goto err_free;
	}

	ctx->raw_shm = raw;
	ctx->shm.paddr = aligned_paddr;
	ctx->shm.vaddr = (void *)((u8 *)raw.vaddr + align_delta);
	ctx->shm.size = size;
	ctx->requested_size = req->size;
	ctx->allocated = true;

	memset(ctx->shm.vaddr, 0, ctx->shm.size);
	qtsm_qtee_shmbridge_flush_shm_buf(&ctx->shm);

	req->size = ctx->shm.size;
	req->phys = (u64)ctx->shm.paddr;
	memset(req->reserved, 0, sizeof(req->reserved));

	qtsm_info(dev, "allocated size=0x%zx requested=0x%zx phys=%pa raw_phys=%pa\n",
		  ctx->shm.size, ctx->requested_size, &ctx->shm.paddr,
		  &ctx->raw_shm.paddr);
	return 0;

err_free:
	qtsm_qtee_shmbridge_free_shm(&raw);
	return ret;
}

static int qtsm_sync_locked(struct qtsm_context *ctx,
			    const struct qseecom_ta_shm_sync *sync)
{
	if (!ctx->allocated)
		return -ENODEV;

	if (sync->flags & ~QSEECOM_TA_SHM_VALID_SYNC_FLAGS)
		return -EINVAL;

	if (sync->reserved)
		return -EINVAL;

	if (sync->flags & QSEECOM_TA_SHM_SYNC_CLEAN)
		qtsm_qtee_shmbridge_flush_shm_buf(&ctx->shm);

	if (sync->flags & QSEECOM_TA_SHM_SYNC_INVALIDATE)
		qtsm_qtee_shmbridge_inv_shm_buf(&ctx->shm);

	return 0;
}

static int qtsm_info_locked(struct qtsm_context *ctx,
			    struct qseecom_ta_shm_info *info)
{
	if (!ctx->allocated)
		return -ENODEV;

	memset(info, 0, sizeof(*info));
	info->size = ctx->shm.size;
	info->phys = (u64)ctx->shm.paddr;
	info->mmap_count = atomic_read(&ctx->mmap_count);
	return 0;
}

static long qtsm_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	struct qtsm_context *ctx = file->private_data;
	void __user *argp = (void __user *)arg;
	long ret = 0;

	if (!capable(CAP_SYS_RAWIO))
		return -EPERM;

	if (!ctx)
		return -ENODEV;

	switch (cmd) {
	case QSEECOM_TA_SHM_IOCTL_ALLOC: {
		struct qseecom_ta_shm_alloc req;

		if (_IOC_SIZE(cmd) != sizeof(req))
			return -EINVAL;

		if (copy_from_user(&req, argp, sizeof(req)))
			return -EFAULT;

		mutex_lock(&ctx->lock);
		ret = qtsm_alloc_locked(ctx, &req);
		mutex_unlock(&ctx->lock);
		if (ret)
			return ret;

		if (copy_to_user(argp, &req, sizeof(req))) {
			mutex_lock(&ctx->lock);
			qtsm_reset_allocation(ctx);
			mutex_unlock(&ctx->lock);
			return -EFAULT;
		}
		break;
	}
	case QSEECOM_TA_SHM_IOCTL_SYNC: {
		struct qseecom_ta_shm_sync sync;

		if (_IOC_SIZE(cmd) != sizeof(sync))
			return -EINVAL;

		if (copy_from_user(&sync, argp, sizeof(sync)))
			return -EFAULT;

		mutex_lock(&ctx->lock);
		ret = qtsm_sync_locked(ctx, &sync);
		mutex_unlock(&ctx->lock);
		break;
	}
	case QSEECOM_TA_SHM_IOCTL_FREE:
		mutex_lock(&ctx->lock);
		if (atomic_read(&ctx->mmap_count)) {
			ret = -EBUSY;
		} else if (!ctx->allocated) {
			ret = -ENODEV;
		} else {
			qtsm_reset_allocation(ctx);
		}
		mutex_unlock(&ctx->lock);
		break;
	case QSEECOM_TA_SHM_IOCTL_INFO: {
		struct qseecom_ta_shm_info info;

		if (_IOC_SIZE(cmd) != sizeof(info))
			return -EINVAL;

		mutex_lock(&ctx->lock);
		ret = qtsm_info_locked(ctx, &info);
		mutex_unlock(&ctx->lock);
		if (ret)
			return ret;

		if (copy_to_user(argp, &info, sizeof(info)))
			return -EFAULT;
		break;
	}
	default:
		ret = -ENOTTY;
		break;
	}

	return ret;
}

static void qtsm_vma_open(struct vm_area_struct *vma)
{
	struct qtsm_context *ctx = vma->vm_private_data;

	qtsm_context_get(ctx);
	atomic_inc(&ctx->mmap_count);
}

static void qtsm_vma_close(struct vm_area_struct *vma)
{
	struct qtsm_context *ctx = vma->vm_private_data;

	mutex_lock(&ctx->lock);
	if (atomic_dec_and_test(&ctx->mmap_count) && ctx->file_released)
		qtsm_reset_allocation(ctx);
	mutex_unlock(&ctx->lock);

	qtsm_context_put(ctx);
}

static const struct vm_operations_struct qtsm_vm_ops = {
	.open = qtsm_vma_open,
	.close = qtsm_vma_close,
};

static int qtsm_mmap(struct file *file, struct vm_area_struct *vma)
{
	struct qtsm_context *ctx = file->private_data;
	unsigned long len = vma->vm_end - vma->vm_start;
	unsigned long pfn;
	int ret;

	if (!capable(CAP_SYS_RAWIO))
		return -EPERM;

	if (!ctx)
		return -ENODEV;

	mutex_lock(&ctx->lock);
	if (!ctx->allocated) {
		ret = -ENODEV;
		goto out;
	}

	if (vma->vm_pgoff || !len || len > ctx->shm.size) {
		ret = -EINVAL;
		goto out;
	}

	pfn = (unsigned long)(ctx->shm.paddr >> PAGE_SHIFT);
	vm_flags_set(vma, VM_IO | VM_PFNMAP | VM_DONTEXPAND | VM_DONTDUMP);
	vma->vm_ops = &qtsm_vm_ops;
	vma->vm_private_data = ctx;

	ret = remap_pfn_range(vma, vma->vm_start, pfn, len,
			      vma->vm_page_prot);
	if (ret)
		goto out;

	qtsm_vma_open(vma);
out:
	mutex_unlock(&ctx->lock);
	return ret;
}

static int qtsm_open(struct inode *inode, struct file *file)
{
	struct qtsm_context *ctx;

	if (!capable(CAP_SYS_RAWIO))
		return -EPERM;

	ctx = kzalloc(sizeof(*ctx), GFP_KERNEL);
	if (!ctx)
		return -ENOMEM;

	mutex_init(&ctx->lock);
	kref_init(&ctx->refcount);
	atomic_set(&ctx->mmap_count, 0);
	file->private_data = ctx;
	return 0;
}

static int qtsm_release(struct inode *inode, struct file *file)
{
	struct qtsm_context *ctx = file->private_data;

	if (!ctx)
		return 0;

	mutex_lock(&ctx->lock);
	ctx->file_released = true;
	if (!atomic_read(&ctx->mmap_count))
		qtsm_reset_allocation(ctx);
	mutex_unlock(&ctx->lock);

	file->private_data = NULL;
	qtsm_context_put(ctx);
	return 0;
}

static const struct file_operations qtsm_fops = {
	.owner = THIS_MODULE,
	.open = qtsm_open,
	.release = qtsm_release,
	.unlocked_ioctl = qtsm_ioctl,
#ifdef CONFIG_COMPAT
	.compat_ioctl = compat_ptr_ioctl,
#endif
	.mmap = qtsm_mmap,
};

static int __init qtsm_init(void)
{
	int ret;

	ret = qtsm_bind_qtee_shmbridge_api();
	if (ret) {
		pr_err("qseecom_ta_shm: failed to resolve qtee shmbridge API; pass qtee_shmbridge_*_addr params\n");
		return ret;
	}

	ret = misc_register(&qtsm_miscdev);
	if (ret)
		return ret;

	dev_info(qtsm_miscdev.this_device, "registered %s\n",
		 QTSM_DEVICE_NAME);
	return 0;
}

static void __exit qtsm_exit(void)
{
	misc_deregister(&qtsm_miscdev);
}

module_init(qtsm_init);
module_exit(qtsm_exit);

MODULE_DESCRIPTION("QSEECom qtee shmbridge TA shared buffer helper");
MODULE_LICENSE("GPL");
