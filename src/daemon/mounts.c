/*
 * mounts.c - Minimal linked list set of mount points
 * Copyright (c) 2019 Red Hat Inc.
 * All Rights Reserved.
 *
 * This software may be freely redistributed and/or modified under the
 * terms of the GNU General Public License as published by the Free
 * Software Foundation; either version 2, or (at your option) any
 * later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; see the file COPYING. If not, write to the
 * Free Software Foundation, Inc., 51 Franklin Street, Fifth Floor
 * Boston, MA 02110-1335, USA.
 *
 * Authors:
 *   Steve Grubb <sgrubb@redhat.com>
 */

#include "config.h"
#include <stdio.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <errno.h>
#include <sys/stat.h>
#include "mounts.h"

static int compare_mounts(void *a, void *b)
	__nonnull ((1, 2)) __attribute_pure__;
static void ensure_mount_index(mlist *m) __nonnull ((1));

/* Return strcmp ordering for the mount nodes a and b. */
static int compare_mounts(void *a, void *b)
{
	return strcmp(((mnode *)a)->path, ((mnode *)b)->path);
}

/*
 * ensure_mount_index - index the active list once without allocation.
 * The first node for a duplicate path remains the lookup target.
 * Takes the mount list and returns nothing.
 */
static void ensure_mount_index(mlist *m)
{
	mnode *node;

	if (m->indexed)
		return;
	for (node = m->head; node; node = node->next) {
		avl_t *existing = avl_insert(&m->index, &node->avl);
		(void)existing;
	}
	m->indexed = true;
}

/* Initialize an empty list and index. Takes a list and returns nothing. */
void mlist_create(mlist *m)
{
	m->head = NULL;
	m->tail = NULL;
	m->cur = NULL;
	avl_init(&m->index, compare_mounts);
	m->indexed = false;
}

// Returns 0 on success and 1 on error
int mlist_append(mlist *m, const char *p)
{
        mnode* newnode;

	if (m && p) {
		newnode = calloc(1, sizeof(mnode));
		if (newnode == NULL)
			return 1;
		newnode->path = strdup(p);
		if (newnode->path == NULL) {
			free(newnode);
			return 1;
		}
		newnode->status = MNT_ADD;
	} else
		return 1;

	newnode->next = NULL;

	// if we are at top, fix this up
	if (m->head == NULL)
		m->head = newnode;
	else    // Otherwise add pointer to newnode
		m->tail->next = newnode;

	// make newnode current
	m->cur = newnode;
	m->tail = newnode;
	if (m->indexed) {
		avl_t *existing = avl_insert(&m->index, &newnode->avl);
		(void)existing;
	}

	return 0;
}

/*
 * mlist_reconcile - merge a complete replacement list into the active list.
 * @m: active mount list whose status fields drive fanotify updates.
 * @next: fully parsed mount list that transfers new node ownership to @m.
 *
 * Parsing into @next first keeps @m unchanged if reading /proc/mounts or an
 * allocation fails. Matching paths retain their marks, missing paths become
 * deletions, and new nodes are moved without another allocation.
 *
 * Returns nothing.
 */
void mlist_reconcile(mlist *m, mlist *next)
{
	mnode *node;

	if (m == NULL || next == NULL)
		return;

	ensure_mount_index(m);
	/* No staged index is needed after ownership is transferred. */
	avl_init(&next->index, compare_mounts);
	next->indexed = false;
	mlist_mark_all_deleted(m);
	node = next->head;
	while (node) {
		mnode *following = node->next;

		node->next = NULL;
		if (mlist_find(m, node->path)) {
			m->cur->status = MNT_NO_CHANGE;
			free((void *)node->path);
			free(node);
		} else {
			if (m->head == NULL)
				m->head = node;
			else
				m->tail->next = node;
			m->cur = node;
			m->tail = node;
			avl_t *existing = avl_insert(&m->index, &node->avl);
			(void)existing;
		}
		node = following;
	}
	next->head = NULL;
	next->tail = NULL;
	next->cur = NULL;
	m->cur = m->head;
}

const char *mlist_first(mlist *m)
{
	m->cur = m->head;

	if (m->cur == NULL)
		return NULL;
	return m->cur->path;
}

const char *mlist_next(mlist *m)
{
	if (m->cur == NULL)
		return NULL;

	m->cur = m->cur->next;
	if (m->cur == NULL)
		return NULL;
	return m->cur->path;
}

void mlist_mark_all_deleted(mlist *m)
{
	register mnode *n = m->head;
	while (n) {
		n->status = MNT_DELETE;
		n = n->next;
	}
}

int mlist_find(mlist *m, const char *p)
{
	mnode key = { .path = p };
	mnode *found;

	ensure_mount_index(m);
	found = (mnode *)avl_search(&m->index, &key.avl);
	if (found) {
		m->cur = found;
		return 1;
	}
	return 0;
}

/*
 * mlist_remove - unlink and free node, updating the list and active index.
 * Call for a deleted node after reconciliation. prev is its predecessor
 * or NULL for the head. Return the successor.
 */
mnode *mlist_remove(mlist *m, mnode *prev, mnode *node)
{
	mnode *next = node->next;

	if (m->indexed && avl_search(&m->index, &node->avl) == &node->avl) {
		avl_t *removed = avl_remove(&m->index, &node->avl);
		(void)removed;
	}
	if (prev)
		prev->next = next;
	else
		m->head = next;
	if (m->tail == node)
		m->tail = prev;
	free((void *)node->path);
	free(node);
	return next;
}

void mlist_clear(mlist *m)
{
	mnode* nextnode;
	register mnode* current;

	current = m->head;
	while (current) {
		nextnode=current->next;
		free((void *)current->path);
		free((void *)current);
		current=nextnode;
	}
	mlist_create(m);
}
