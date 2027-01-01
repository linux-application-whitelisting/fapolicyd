/*
 * mount-events.c - obtain newly attached mounts without a mount-table scan
 * Copyright (c) 2027 Red Hat Inc.
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

/*
 * Theory of operation
 * -------------------
 *
 * With per-mount permission marks, a new mount can become accessible before
 * a userspace daemon installs its mark. Rebuilding /proc/mounts before
 * placing that mark extends the gap. If an executable opens in the gap, its
 * permission event is lost. A later open of its ELF interpreter on an
 * already watched mount can then look like direct invocation of ld.so and
 * trigger the ld_so rule. This module shortens that gap by handling
 * individual mount attachments independently of the complete mount scan.
 *
 * Ownership and startup
 * ---------------------
 * This module owns a notification-only fanotify group and one persistent
 * worker. fapolicyd.c supplies callbacks for attachment marking and recovery
 * scans; notify.c continues to own the permission group. Attachment records
 * carry mount IDs, not permission-event file descriptors, and need no reply.
 * FAN_REPORT_MNT cannot be combined with a permission-event group, so the
 * notification fd is separate from the fd serviced by the main event loop.
 *
 * Configure checks whether the target headers and libraries provide the
 * required interfaces. mount_events_init() also probes the running kernel:
 * statx obtains a unique mount ID, statmount queries that mount, and fanotify
 * subscribes to FAN_MNT_ATTACH on /proc/self/ns/mnt. Header availability does
 * not establish kernel support or vendor backports. Any initialization
 * failure leaves the ordinary scanner in use; older build targets compile
 * stubs that report ENOSYS without needing the optional mount interfaces.
 *
 * main subscribes before reading the initial mount snapshot, so attachments
 * during initial mark installation are queued. Once the permission group
 * and its initial marks exist, mount_events_start() publishes the callbacks
 * and creates the worker. This happens before trust-database construction;
 * the existing daemon startup handling governs permission decisions.
 *
 * From attachment to coverage
 * ---------------------------
 * The normal data flow is:
 *
 *   kernel attachment -> notification fd -> worker poll/read
 *       -> dispatch_mount_events() -> on_attach(mount ID)
 *       -> mount_events_query() -> filesystem/path filters
 *       -> fanotify_mark_mount(path) on the permission group
 *
 * poll returns on readiness as well as timeout; processing begins when the
 * worker is scheduled. It reads one bounded batch, validates metadata and
 * information-record lengths, and extracts the full 64-bit mount ID.
 * Records are copied before inspection so the decoder does not depend on
 * input alignment. Unknown information-record types are skipped by length
 * to allow compatible extensions.
 *
 * The attachment callback in fapolicyd.c queries statmount for that ID's
 * pathname and filesystem type. Querying by ID avoids walking the pathname.
 * Returned masks, string offsets, terminators and buffer sizes are checked
 * before the metadata is used. The callback applies the same watch_fs and
 * ignore_mounts checks as the scanner. Excluded filesystems therefore need
 * no pathname lookup or permission mark. Those filter trees remain immutable
 * until the mount workers have stopped.
 *
 * For an included mount, notify.c marks the returned pathname directly,
 * using the configured mount/filesystem mark mode. An existing filesystem
 * mark may already cover a new bind alias. There is no preliminary O_PATH
 * open or statx identity check. Those extra operations would walk the path
 * and delay marking after an automount wakes its waiters. statmount describes
 * the notified mount at query time, but does not pin what the pathname will
 * resolve to later. If another mount covers that path, the mark covers the
 * currently resolved mount; the later attachment also generates its own
 * notification. This is prompt pathname coverage, not a guarantee that a
 * mount hidden by a later attachment received a mark.
 *
 * Pathname resolution inside fanotify_mark can itself wait for autofs.
 * Keeping that work on a helper lets the main loop continue answering
 * permission events, including events needed by an automount helper. Normal
 * attachment marking does not take the mount-list mutex or wait for a full
 * snapshot. The worker uses the shared signal mask so daemon control signals
 * remain directed to the main/control paths.
 *
 * Scanning, recovery and lifetime
 * -------------------------------
 * /proc/mounts polling remains active. Its existing worker reads a complete
 * snapshot, filters it, reconciles the watched paths using the AVL index,
 * and updates list bookkeeping. Unmounting removes the kernel's mount mark;
 * the scan retires the corresponding list node. The list is keyed by path,
 * not mount identity. Attachment marking does not add or remove list nodes.
 *
 * A zero attachment-callback result means the mount was marked, excluded,
 * or disappeared before its metadata could be obtained. Other lookup/mark
 * failures request recovery. Queue overflow or malformed records likewise
 * request a full snapshot through on_rescan(). Recovery uses handle_mounts()
 * and its existing mutex to serialize with ordinary scans. Fatal read or
 * poll failures stop notification processing after requesting recovery;
 * ordinary mount polling remains available. A later mark cannot recreate
 * an executable event missed before that mark was installed.
 *
 * The notification fd and callbacks are established before thread creation
 * and remain unchanged until the worker joins. The owner manages the thread
 * handle and started flag; failed belongs to the worker while it runs. The
 * owner requests shutdown through the atomic closing flag. The 100 ms poll
 * timeout lets an idle worker observe shutdown without another wakeup fd;
 * it is not a processing delay or a deadline for a blocked pathname lookup.
 * main closes the permission group before waiting for helpers, releasing
 * pending permission waits that could otherwise deadlock shutdown. It then
 * joins the mount workers, closes the notification fd, and finally frees
 * the mount list and filter trees. A failed notification setup has no
 * running worker to join.
 *
 * Remaining race
 * ---------------
 * Attachment notification does not hold an application until marking is
 * complete. With autofs, the marking worker and application can both wait
 * for the automount daemon, then race when it releases them. Direct marking
 * reduces the work after that wakeup but cannot impose an ordering. Seeing
 * the interpreter first can still deny a legitimate dynamic executable.
 * Other executions need not encounter that watched interpreter, so the gap
 * is not universally fail-closed. Policy enforcement remains unchanged;
 * this mechanism reduces the unmarked interval rather than eliminating it.
 */

#include "config.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <string.h>
#include <sys/fanotify.h>
#ifdef HAVE_MOUNT_EVENTS
#include <linux/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#endif
#include <unistd.h>
#include "message.h"
#include "mount-events.h"
#include "worker-signals.h"

static int event_fd = -1;
static pthread_t worker;
static bool started;
static atomic_bool closing;
static bool failed;
static int (*on_attach)(uint64_t id);
static void (*on_rescan)(void);

static int process_mount_events(void) __wur;

#ifdef HAVE_MOUNT_EVENTS
static int copy_mount_string(const struct statmount *info, uint32_t offset,
	char *out, size_t size) __nonnull ((1)) __wur
	__attr_access ((__write_only__, 3, 4));
static int dispatch_mount_events(const void *data, size_t len,
	int (*attached)(uint64_t id)) __nonnull ((3)) __wur
	__attr_access ((__read_only__, 1, 2));

/* Validate an offset and copy a terminated statmount string to its caller. */
static int copy_mount_string(const struct statmount *info, uint32_t offset,
	char *out, size_t size)
{
	size_t available = info->size - offsetof(struct statmount, str);
	size_t len;

	if (offset >= available)
		return -1;
	len = strnlen(info->str + offset, available - offset);
	if (len == available - offset || len >= size)
		return -1;
	memcpy(out, info->str + offset, len + 1);
	return 0;
}

/*
 * mount_events_query - get the notified mount's path and filesystem type.
 * Return 0 on success, or -1 with errno set. Querying by ID avoids a path
 * walk, so callers can filter unwanted mounts before pathname resolution.
 */
int mount_events_query(uint64_t id, struct mount_event_path *path)
{
	union {
		struct statmount info;
		char bytes[sizeof(struct statmount) + PATH_MAX + 256];
	} result;
	struct statmount *info = &result.info;
	struct mnt_id_req req = {
		.size = MNT_ID_REQ_SIZE_VER0,
		.mnt_id = id,
		.param = STATMOUNT_MNT_POINT | STATMOUNT_FS_TYPE,
	};
	if (syscall(SYS_statmount, &req, info, sizeof(result), 0))
		return -1;
	if ((info->mask & req.param) != req.param ||
	    info->size < sizeof(*info) || info->size > sizeof(result) ||
	    copy_mount_string(info, info->mnt_point, path->point,
			      sizeof(path->point)) ||
	    copy_mount_string(info, info->fs_type, path->type,
			      sizeof(path->type)) || path->point[0] != '/') {
		errno = EPROTO;
		return -1;
	}
	return 0;
}

/*
 * Decode complete records and dispatch their mount IDs. Return 1 to request
 * recovery, 0 for a clean batch, or -1 with EPROTO for malformed input.
 */
static int dispatch_mount_events(const void *data, size_t len,
	int (*attached)(uint64_t id))
{
	const char *cursor = data;
	int rescan = 0;

	while (len) {
		struct fanotify_event_metadata event;
		size_t offset;
		bool found = false;
		uint64_t id = 0;

		if (len < sizeof(event))
			goto malformed;
		memcpy(&event, cursor, sizeof(event));
		if (event.vers != FANOTIFY_METADATA_VERSION ||
		    event.metadata_len < sizeof(event) ||
		    event.event_len < event.metadata_len || event.event_len > len)
			goto malformed;
		if (event.mask & FAN_Q_OVERFLOW) {
			msg(LOG_WARNING,
			    "Mount notification overflow; using full mount scan");
			rescan = 1;
		} else if (event.mask & FAN_MNT_ATTACH) {
			offset = event.metadata_len;
			while (offset < event.event_len) {
				struct fanotify_event_info_header header;
				size_t remaining = event.event_len - offset;

				if (remaining < sizeof(header))
					goto malformed;
				memcpy(&header, cursor + offset, sizeof(header));
				if (header.len < sizeof(header) || header.len > remaining)
					goto malformed;
				if (header.info_type == FAN_EVENT_INFO_TYPE_MNT) {
					struct fanotify_event_info_mnt mount;

					if (header.len < sizeof(mount) || found)
						goto malformed;
					memcpy(&mount, cursor + offset, sizeof(mount));
					id = mount.mnt_id;
					found = true;
				}
				offset += header.len;
			}
			if (!found)
				goto malformed;
			if (attached(id))
				rescan = 1;
		}
		cursor += event.event_len;
		len -= event.event_len;
	}
	return rescan;

malformed:
	errno = EPROTO;
	return -1;
}
#else
/* Older build headers retain the existing mount-table implementation. */
int mount_events_query(uint64_t id, struct mount_event_path *path)
{
	(void)id;
	(void)path;
	errno = ENOSYS;
	return -1;
}
#endif

/*
 * mount_events_init - subscribe before taking the initial mount snapshot.
 * Return the notification fd, or -1 to retain the legacy scanner alone.
 * Permission events cannot share a FAN_REPORT_MNT notification group.
 */
int mount_events_init(void)
{
#ifdef HAVE_MOUNT_EVENTS
	struct mount_event_path path;
	struct statx st;
	int saved_errno;

	/* Build headers do not guarantee the deployed kernel has backports. */
	if (statx(AT_FDCWD, "/", AT_NO_AUTOMOUNT, STATX_MNT_ID_UNIQUE, &st))
		return -1;
	if (!(st.stx_mask & STATX_MNT_ID_UNIQUE)) {
		errno = EOPNOTSUPP;
		return -1;
	}
	if (mount_events_query(st.stx_mnt_id, &path))
		return -1;
	event_fd = fanotify_init(FAN_CLOEXEC | FAN_NONBLOCK | FAN_REPORT_MNT,
				O_RDONLY | O_CLOEXEC);
	if (event_fd < 0)
		return -1;
	/* Detach bookkeeping remains with the complete /proc/mounts scan. */
	if (fanotify_mark(event_fd, FAN_MARK_ADD | FAN_MARK_MNTNS,
			  FAN_MNT_ATTACH, AT_FDCWD, "/proc/self/ns/mnt")) {
		saved_errno = errno;
		mount_events_close();
		errno = saved_errno;
		return -1;
	}
	failed = false;
	return event_fd;
#else
	errno = ENOSYS;
	return -1;
#endif
}

/*
 * process_mount_events - dispatch a bounded batch on the notification worker.
 * Return nonzero to request a full scan after overflow or unavailable data.
 */
static int process_mount_events(void)
{
#ifdef HAVE_MOUNT_EVENTS
	char buffer[16384];
	ssize_t len;
	int rc;

	do {
		len = read(event_fd, buffer, sizeof(buffer));
	} while (len < 0 && errno == EINTR);
	if (len < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
		return 0;
	if (len <= 0) {
		msg(LOG_WARNING,
		    "Mount notifications unavailable; using full mount scans");
		failed = true;
		return 1;
	}
	rc = dispatch_mount_events(buffer, len, on_attach);
	if (rc < 0)
		msg(LOG_WARNING,
		    "Invalid mount notification; using full mount scan");
	return rc != 0;
#else
	return 0;
#endif
}

/*
 * mount_events_worker - mark attachments independently of snapshot scans.
 * The timeout lets shutdown join this thread without another wakeup fd.
 * The permission group must be closed before joining a worker in an open.
 */
static void *mount_events_worker(void *unused)
{
	struct pollfd pfd = { .fd = event_fd, .events = POLLIN };

	(void)unused;
	(void)set_worker_signal_mask();
	while (!atomic_load(&closing)) {
		int rc = poll(&pfd, 1, 100);

		if (rc < 0 && errno == EINTR)
			continue;
		if (rc < 0 || (pfd.revents & (POLLERR | POLLHUP | POLLNVAL))) {
			msg(LOG_WARNING,
			    "Mount notification polling failed; using scans");
			on_rescan();
			break;
		}
		if (rc > 0 && process_mount_events())
			on_rescan();
		if (failed)
			break;
	}
	return NULL;
}

/* Start the notification worker, returning 0 or -1 with errno on failure. */
int mount_events_start(int (*attached)(uint64_t id), void (*rescan)(void))
{
	int rc;

	if (event_fd < 0) {
		errno = ENOSYS;
		return -1;
	}
	on_attach = attached;
	on_rescan = rescan;
	atomic_store(&closing, false);
	rc = pthread_create(&worker, NULL, mount_events_worker, NULL);
	if (rc) {
		errno = rc;
		return -1;
	}
	started = true;
	return 0;
}

/* Stop and join after closing the permission group, then release our fd. */
void mount_events_close(void)
{
	if (started) {
		atomic_store(&closing, true);
		pthread_join(worker, NULL);
		started = false;
	}
	if (event_fd >= 0)
		close(event_fd);
	event_fd = -1;
}

#ifdef TEST_MOUNT_EVENTS
/* Exercise packet boundaries without requiring privileged fanotify access. */
int mount_events_test_dispatch(const void *data, size_t len,
	int (*attached)(uint64_t id))
{
#ifdef HAVE_MOUNT_EVENTS
	return dispatch_mount_events(data, len, attached);
#else
	(void)data;
	(void)len;
	(void)attached;
	errno = ENOSYS;
	return -1;
#endif
}
#endif
