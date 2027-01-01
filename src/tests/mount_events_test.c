/* Mount notification parsing without privileged kernel access. */
#include "config.h"
#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <sys/fanotify.h>
#include "mount-events.h"

#ifdef HAVE_MOUNT_EVENTS
static unsigned int calls;
static uint64_t received;

/* Record the ID, including its upper bits, without accessing a mount. */
static int attached(uint64_t id)
{
	calls++;
	received = id;
	return 0;
}

/* A metadata lookup or mark failure must request a recovery snapshot. */
static int unavailable(uint64_t id)
{
	(void)id;
	return 1;
}

/* Check malformed input cannot dispatch an incomplete event. */
static void expect_malformed(const void *data, size_t len)
{
	calls = 0;
	errno = 0;
	assert(mount_events_test_dispatch(data, len, attached) == -1);
	assert(errno == EPROTO && calls == 0);
}
#endif

/* Exercise complete, extended, overflowing, and truncated notifications. */
int main(void)
{
#ifdef HAVE_MOUNT_EVENTS
	struct {
		struct fanotify_event_metadata event;
		struct fanotify_event_info_mnt mount;
	} packet = {
		.event = {
			.event_len = sizeof(packet),
			.vers = FANOTIFY_METADATA_VERSION,
			.metadata_len = sizeof(packet.event),
			.mask = FAN_MNT_ATTACH,
			.fd = FAN_NOFD,
		},
		.mount = {
			.hdr.info_type = FAN_EVENT_INFO_TYPE_MNT,
			.hdr.len = sizeof(packet.mount),
			.mnt_id = UINT64_C(0x123456789),
		},
	};
	char extended[sizeof(packet) + sizeof(struct fanotify_event_info_header)];
	struct fanotify_event_info_header unknown = {
		.info_type = 255,
		.len = sizeof(unknown),
	};
	struct fanotify_event_metadata event = packet.event;
	char batch[2 * sizeof(packet)];

	assert(mount_events_test_dispatch(&packet, sizeof(packet), attached) == 0);
	assert(calls == 1 && received == packet.mount.mnt_id);
	assert(mount_events_test_dispatch(&packet, sizeof(packet), unavailable) == 1);
	memcpy(batch, &packet, sizeof(packet));
	packet.mount.mnt_id++;
	memcpy(batch + sizeof(packet), &packet, sizeof(packet));
	calls = 0;
	assert(mount_events_test_dispatch(batch, sizeof(batch), attached) == 0);
	assert(calls == 2 && received == packet.mount.mnt_id);
	calls = 0;
	packet.event.mask = FAN_MNT_DETACH;
	assert(mount_events_test_dispatch(&packet, sizeof(packet), attached) == 0);
	assert(calls == 0);
	packet.event.mask = FAN_Q_OVERFLOW;
	assert(mount_events_test_dispatch(&packet, sizeof(packet), attached) == 1);
	assert(calls == 0);
	packet.event.mask = FAN_MNT_ATTACH;

	/* Unknown information records can precede the mount record. */
	event.event_len = sizeof(extended);
	memcpy(extended, &event, sizeof(event));
	memcpy(extended + sizeof(event), &unknown, sizeof(unknown));
	memcpy(extended + sizeof(event) + sizeof(unknown), &packet.mount,
		sizeof(packet.mount));
	assert(mount_events_test_dispatch(extended, sizeof(extended), attached) == 0);
	assert(calls == 1 && received == packet.mount.mnt_id);

	expect_malformed(&packet, sizeof(packet) - 1);
	expect_malformed(&packet, sizeof(packet.event) - 1);
	packet.event.event_len = 0;
	expect_malformed(&packet, sizeof(packet));
	packet.event.event_len = sizeof(packet.event);
	expect_malformed(&packet, sizeof(packet));
	packet.event.event_len = sizeof(packet);
	packet.event.metadata_len = sizeof(packet.event) - 1;
	expect_malformed(&packet, sizeof(packet));
	packet.event.metadata_len = sizeof(packet.event);
	packet.event.vers++;
	expect_malformed(&packet, sizeof(packet));
	packet.event.vers = FANOTIFY_METADATA_VERSION;
	packet.mount.hdr.len = sizeof(packet.mount) - 1;
	expect_malformed(&packet, sizeof(packet));
	packet.mount.hdr.len = sizeof(packet.mount) + 1;
	expect_malformed(&packet, sizeof(packet));
	packet.mount.hdr.len = 0;
	expect_malformed(&packet, sizeof(packet));
	return 0;
#else
	return 77;
#endif
}
