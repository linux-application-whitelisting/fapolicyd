/*
 * worker-signals.h - common signal mask for background workers
 * Copyright (c) 2026 Red Hat Inc.
 *
 * This software may be freely redistributed and/or modified under the
 * terms of the GNU General Public License as published by the Free
 * Software Foundation; either version 2, or (at your option) any later
 * version.
 */
#ifndef WORKER_SIGNALS_HEADER
#define WORKER_SIGNALS_HEADER

#include <signal.h>
#include <pthread.h>

/*
 * set_worker_signal_mask - route daemon control signals away from workers.
 * Takes no arguments. Return zero or the pthread_sigmask error number.
 * SIG_SETMASK installs a consistent mask regardless of the creating thread.
 */
static inline int set_worker_signal_mask(void)
{
	sigset_t signals;

	sigemptyset(&signals);
	sigaddset(&signals, SIGTERM);
	sigaddset(&signals, SIGHUP);
	sigaddset(&signals, SIGUSR1);
	sigaddset(&signals, SIGINT);
	sigaddset(&signals, SIGQUIT);
	return pthread_sigmask(SIG_SETMASK, &signals, NULL);
}

#endif
