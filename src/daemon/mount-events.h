/* Mount-attachment notifications used to place marks before a full scan. */
#ifndef MOUNT_EVENTS_HEADER
#define MOUNT_EVENTS_HEADER

#include <limits.h>
#include <stddef.h>
#include <stdint.h>

struct mount_event_path {
	char point[PATH_MAX];
	char type[256];
};

int mount_events_init(void);
int mount_events_start(int (*attached)(uint64_t id), void (*rescan)(void));
int mount_events_query(uint64_t id, struct mount_event_path *path);
void mount_events_close(void);

#ifdef TEST_MOUNT_EVENTS
int mount_events_test_dispatch(const void *data, size_t len,
	int (*attached)(uint64_t id));
#endif

#endif
