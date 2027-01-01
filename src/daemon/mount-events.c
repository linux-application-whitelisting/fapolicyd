/*
 * mount-events.c - obtain newly attached mounts without a mount-table scan
 * Copyright (c) 2027 Red Hat Inc.
 * SPDX-License-Identifier: GPL-2.0-or-later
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

#ifdef HAVE_MOUNT_EVENTS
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
