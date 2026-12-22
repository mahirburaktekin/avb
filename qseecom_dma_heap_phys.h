/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
#ifndef _UAPI_LINUX_QSEECOM_DMA_HEAP_PHYS_H
#define _UAPI_LINUX_QSEECOM_DMA_HEAP_PHYS_H

#include <linux/ioctl.h>
#include <linux/types.h>

/*
 * This UAPI is intentionally kept in the old qseecom_dma_heap_phys.h path
 * because the helper module used that name during bring-up.  The ABI below no
 * longer accepts dma-buf fds.  It allocates qtee shmbridge memory directly,
 * returns the TA-visible physical address, and lets userspace mmap the same
 * buffer through /dev/qseecom_ta_shm.
 */

#define QSEECOM_TA_SHM_IOC_MAGIC	'Q'

#define QSEECOM_TA_SHM_FLAG_REQUIRE_32BIT	(1U << 0)

#define QSEECOM_TA_SHM_SYNC_CLEAN		(1U << 0)
#define QSEECOM_TA_SHM_SYNC_INVALIDATE		(1U << 1)

#define QSEECOM_TA_SHM_VALID_ALLOC_FLAGS \
	(QSEECOM_TA_SHM_FLAG_REQUIRE_32BIT)

#define QSEECOM_TA_SHM_VALID_SYNC_FLAGS \
	(QSEECOM_TA_SHM_SYNC_CLEAN | QSEECOM_TA_SHM_SYNC_INVALIDATE)

/**
 * struct qseecom_ta_shm_alloc - allocate a qtee shmbridge shared buffer
 * @size: IN: requested size; OUT: page-aligned mmap/usable size
 * @phys: OUT: TA-visible physical address of the shared buffer
 * @flags: IN: QSEECOM_TA_SHM_FLAG_* allocation constraints
 * @reserved: reserved for future use, must be zero
 *
 * After a successful ALLOC, userspace can mmap @size bytes from the device fd.
 * The returned @phys is the value to put into legacy TA request structures that
 * expect a raw shared-buffer pointer.
 */
struct qseecom_ta_shm_alloc {
	__u64 size;
	__u64 phys;
	__u32 flags;
	__u32 reserved[3];
};

/**
 * struct qseecom_ta_shm_sync - cache maintenance for the allocated buffer
 * @flags: IN: QSEECOM_TA_SHM_SYNC_* operations to perform
 * @reserved: reserved for future use, must be zero
 *
 * Use CLEAN after userspace writes and before invoking the TA.  Use INVALIDATE
 * after the TA writes and before userspace reads.
 */
struct qseecom_ta_shm_sync {
	__u32 flags;
	__u32 reserved;
};

/**
 * struct qseecom_ta_shm_info - query the current allocation
 * @size: OUT: page-aligned mmap/usable size
 * @phys: OUT: TA-visible physical address
 * @mmap_count: OUT: active VMAs mapping the buffer
 * @reserved: reserved for future use
 */
struct qseecom_ta_shm_info {
	__u64 size;
	__u64 phys;
	__u32 mmap_count;
	__u32 reserved[3];
};

#define QSEECOM_TA_SHM_IOCTL_ALLOC \
	_IOWR(QSEECOM_TA_SHM_IOC_MAGIC, 0x0, struct qseecom_ta_shm_alloc)

#define QSEECOM_TA_SHM_IOCTL_SYNC \
	_IOW(QSEECOM_TA_SHM_IOC_MAGIC, 0x1, struct qseecom_ta_shm_sync)

#define QSEECOM_TA_SHM_IOCTL_FREE \
	_IO(QSEECOM_TA_SHM_IOC_MAGIC, 0x2)

#define QSEECOM_TA_SHM_IOCTL_INFO \
	_IOR(QSEECOM_TA_SHM_IOC_MAGIC, 0x3, struct qseecom_ta_shm_info)

#endif /* _UAPI_LINUX_QSEECOM_DMA_HEAP_PHYS_H */
