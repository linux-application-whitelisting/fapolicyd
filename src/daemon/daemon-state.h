/*
 * daemon-state.h - daemon lifecycle shared by dispatch and reporting
 * Copyright (c) 2026 Red Hat Inc.
 *
 * This software may be freely redistributed and/or modified under the
 * terms of the GNU General Public License as published by the Free
 * Software Foundation; either version 2, or (at your option) any
 * later version.
 */
#ifndef DAEMON_STATE_H
#define DAEMON_STATE_H

#include <stdatomic.h>

enum daemon_state {
	DAEMON_STARTING,
	DAEMON_OPERATIONAL,
	DAEMON_STOPPING
};

extern atomic_bool stop, daemon_ready;

/*
 * daemon_state - return the current lifecycle phase. The library also uses
 * stop to cancel long operations. A stop during startup must take precedence
 * over readiness, even if the trust database has just finished loading.
 */
static inline enum daemon_state daemon_state(void)
{
	if (stop)
		return DAEMON_STOPPING;
	return daemon_ready ? DAEMON_OPERATIONAL : DAEMON_STARTING;
}

#endif
