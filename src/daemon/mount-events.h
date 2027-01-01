/* Mount-attachment notifications used to place marks before a full scan. */
#ifndef MOUNT_EVENTS_HEADER
#define MOUNT_EVENTS_HEADER

#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include "gcc-attributes.h"

struct mount_event_path {
	char point[PATH_MAX];
	char type[256];
};

int mount_events_init(void) __wur;
int mount_events_start(int (*attached)(uint64_t id), void (*rescan)(void))
	__nonnull ((1, 2)) __wur;
int mount_events_query(uint64_t id, struct mount_event_path *path)
	__nonnull ((2)) __wur __attr_access ((__write_only__, 2));
void mount_events_close(void);

#ifdef TEST_MOUNT_EVENTS
int mount_events_test_dispatch(const void *data, size_t len,
	int (*attached)(uint64_t id)) __nonnull ((3)) __wur
	__attr_access ((__read_only__, 1, 2));
#endif

#endif
