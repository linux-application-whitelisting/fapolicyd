/*
* filter.c - filter for a trust source
* Copyright (c) 2023 Red Hat Inc.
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
*   Radovan Sroka <rsroka@redhat.com>
*/

/*
 * Overview
 * -------
 *
 * Filters are stored in a tree.  Each node describes a path fragment and
 * whether it should be kept (ADD) or dropped (SUB). Match traversal uses an
 * array-backed stack to track filter nodes and their offsets into the path.
 *
 * Traversal state is kept locally:
 *
 *  - filter_check() walks the tree comparing a path against the filters.
 *  - filter_load_file() tracks ancestors by their indentation level.
 *  - Counting and cleanup use recursion without heap allocations. The loader
 *    checks MAX_FILTER_DEPTH before linking a node, so the bound also applies
 *    when cleaning up a partially loaded tree.
 *
 * filter_check() is intentionally a read-only walk over the compiled filter
 * tree. Trust database imports are serialized today, but the tree is shared
 * library state and future import backends may want to reuse one filter
 * generation. Per-check traversal flags therefore live in stack_item_t, not in
 * filter_t nodes.
 *
 * Assumption: real-world filter nesting is shallow (Fedora default max = 4).
 * MAX_FILTER_DEPTH is set to 64 for safety; raise it if installers add deeper
 * trees.
 */

#include "config.h"
#include <stdio.h>
#include <string.h>
#include <ctype.h>
#include <errno.h>
#include <fnmatch.h>
#include <limits.h>

#include "filter.h"
#include "message.h"
#include "string-util.h"
#include "paths.h"

#pragma GCC optimize("O3")

filter_t *global_filter = NULL;
static FILE *trace = NULL;
#define FILTER_TRACE(fmt, ...) \
do { \
if (trace) \
	fprintf(trace, fmt, ##__VA_ARGS__); \
} while (0)

void filter_set_trace(FILE *stream)
{
	trace = stream;
}


static filter_t *filter_create_obj(void);
static void filter_destroy_obj(filter_t *filter);
static size_t filter_count_nodes(const filter_t *root);

typedef struct {
	int offset;
	int processed;
	int matched;
	filter_t *filter;
} stack_item_t;

struct filter_stack {
	stack_item_t *items;
	size_t count;
	size_t capacity;
};

/*
 * filter_init - initialize module and global filter tree
 * Returns 0 on success and 1 on failure.
 */
int filter_init(void)
{
	global_filter = filter_create_obj();
	if (global_filter == NULL)
		return 1;

	return 0;
}

/*
 * filter_destroy - free global filter tree
 */
void filter_destroy(void)
{
	filter_destroy_obj(global_filter);
	global_filter = NULL;
}

/*
 * filter_create_obj - allocate filter object and fill with defaults
 * Returns pointer to new object or NULL on failure.
 */
static filter_t *filter_create_obj(void)
{
	filter_t *filter = malloc(sizeof(filter_t));
	if (filter) {
		filter->type = NONE;
		filter->path = NULL;
		filter->len = 0;
		filter->line_number = 0;
		filter->matched = 0;
		filter->processed = 0;
		list_init(&filter->list);
	}
	return filter;
}

/*
 * filter_destroy_obj - free the tree rooted at filter without allocating.
 * Recursion is bounded by MAX_FILTER_DEPTH in filter_load_file().
 */
static void filter_destroy_obj(filter_t *filter)
{
	if (filter == NULL)
		return;

	for (list_item_t *item = list_get_first(&filter->list); item;
	     item = item->next) {
		filter_destroy_obj((filter_t *)item->data);
		/* The child has been freed. list_empty() frees its list node. */
		item->data = NULL;
	}
	list_empty(&filter->list);
	free(filter->path);
	free(filter);
}

/*
 * filter_count_nodes - count filter nodes in a tree
 * @root: root node of filter tree
 * Returns the number of nodes reachable from @root without allocating.
 */
static size_t filter_count_nodes(const filter_t *root)
{
	size_t count = 1;

	if (root == NULL)
		return 0;

	for (const list_item_t *item = list_get_first(&root->list); item;
	     item = item->next)
		count += filter_count_nodes((const filter_t *)item->data);
	return count;
}

/*
 * filter_stack_push - save a filter and its path position for traversal.
 * @stack: array of traversal frames, with count and capacity.
 * @filter: filter node to push.
 * @offset: current offset in the matched path.
 * Returns 0 on success and -1 if the capacity would be exceeded.
 */
static int filter_stack_push(struct filter_stack *stack, filter_t *filter,
			     int offset)
{
	if (stack->count >= stack->capacity)
		return -1;

	stack->items[stack->count++] = (stack_item_t) {
		.offset = offset,
		.filter = filter,
	};
	return 0;
}

/*
 * filter_check - compare path against loaded filters
 * @_path: full path of file to test
 * Returns FILTER_ALLOW if file should be kept, FILTER_DENY if it should be
 * dropped, or FILTER_ERR_DEPTH when traversal cannot complete.
 */
__attribute__((hot))
filter_rc_t filter_check(const char *_path)
{
	if (_path == NULL) {
		msg(LOG_ERR, "filter_check: path is NULL, something is wrong!");
		return 0;
	}

	filter_t *filter = global_filter;
	size_t source_len = strnlen(_path, PATH_MAX);
	char *path = alloca(source_len + 1);
	size_t path_len = 0;

	/* Linux treats repeated separators as one. Normalize before matching
	 * so spelling alone cannot bypass directory exclusions or exceptions.
	 * Do not resolve the path: trust imports need not name existing files. */
	for (size_t i = 0; i < source_len; i++) {
		if (_path[i] == '/' && path_len && path[path_len - 1] == '/')
			continue;
		path[path_len++] = _path[i];
	}
	path[path_len] = 0;
	if (path_len != source_len)
		FILTER_TRACE("normalized path: %s\n", path);
	/* Reject paths with parent directory references */
	if ((path[0] == '.' && path[1] == '.' &&
		(path[2] == '/' || path[2] == '\0')) ||
		strstr(path, "/../") != NULL ||
		    (path_len >= 3 && strcmp(path + path_len - 3, "/..") == 0))
		return FILTER_DENY;
	/* offset tracks how much of the path has already matched */
	size_t offset = 0;
	/* The frame array is the stack; no separate linked nodes are needed.
	 * Capacity counts nodes, not depth, because siblings are also pending. */
	struct filter_stack stack = {
		.capacity = filter_count_nodes(global_filter),
	};

	if (stack.capacity == 0)
		return FILTER_DENY;

	stack.items = calloc(stack.capacity, sizeof(*stack.items));
	if (stack.items == NULL) {
		msg(LOG_ERR, "fapolicyd: cannot allocate filter traversal stack");
		FILTER_TRACE("filter traversal failed\n");
		return FILTER_ERR_DEPTH;
	}

	filter_rc_t res = FILTER_DENY;
	const filter_t *deciding = NULL;
	const char *reason = NULL;
	stack_item_t *stack_item;

	/* The nonempty tree always has room for its root frame. */
	stack.items[0].filter = filter;
	stack.count = 1;

	while (stack.count) {
		int matched = 0;
		stack_item = &stack.items[stack.count - 1];
		stack_item->processed = 1;
		filter = stack_item->filter;

		// this is starting branch of the algo
		// assuming that in root filter filter->path is NULL
		if (filter->path == NULL) {
			list_item_t *item = list_get_first(&filter->list);
			// push all the descendants to the stack
			for (; item != NULL ; item = item->next) {
				filter_t *next_filter = (filter_t*)item->data;
				if (filter_stack_push(&stack, next_filter,
						      offset)) {
					msg(LOG_WARNING,
		    "fapolicyd: filter traversal stack exhausted\n");
					res = FILTER_ERR_DEPTH;
					goto end;
				}
			}

		// usual branch, start with processing
		} else {
			// wildcard contition
			char *is_wildcard = strpbrk(filter->path, "?*[");
			if (is_wildcard) {
				int count = 0;
				char *filter_lim, *filter_old_lim;
				filter_lim = filter_old_lim = filter->path;

				char *path_lim = path + offset;
				char *path_old_lim = NULL;

				// there can be wildcard in the dir name as well
				// we need to count how many chars can be eaten
				// by wildcard
				while(1) {
					filter_lim = strchr(filter_lim, '/');
					path_lim = strchr(path_lim, '/');

					if (filter_lim) {
						count++;
						filter_old_lim = filter_lim;
						filter_lim++;
					} else
						break;

					if (path_lim) {
						path_old_lim = path_lim;
						path_lim++;
					} else
						break;

				}
				/* A path with no remaining slash can end at the
				 * alloca boundary after a parent consumes it. */
				int truncate = count && filter_old_lim[1] == '\0' &&
					path_old_lim != NULL;
				// put 0 after the last /
				char tmp = '\0';
				if (truncate) {
					tmp = *(path_old_lim+1);
					*(path_old_lim+1) = '\0';
				}

				// check fnmatch against remaining path
				matched = !fnmatch(filter->path, path+offset,0);

				// restore original path string
				if (truncate)
					*(path_old_lim+1) = tmp;

				/* path_old_lim is absolute within path; a child
				 * begins after it, without adding offset again. */
				if (matched && path_old_lim)
					offset = path_old_lim - path + 1;
			} else {
				/* A parent can consume the entire path. Bound the
				 * literal comparison to its remaining bytes. */
				matched = offset <= path_len &&
					filter->len <= path_len - offset &&
					!strncmp(path+offset, filter->path,
						 filter->len);
				if (matched)
					offset += filter->len;
			}

			if (matched) {
				stack_item->matched = 1;

				// if matched we need ot push descendants
				// to the stack
				list_item_t *item=list_get_first(&filter->list);

				/* A leaf matches after a successful wildcard or
				 * when its literal path was consumed entirely. */
				if (item == NULL &&
				    (is_wildcard || path_len == offset)) {
					const char *rule = (filter->path &&
							*filter->path) ?
							filter->path : "/";
					FILTER_TRACE("%s %s %s\n",
						     filter->type == ADD ?
						     "allow" : "deny",
						     rule, "match");
					// if '+' ret 1 and if '-' ret 0
					res = filter->type == ADD ?
						FILTER_ALLOW : FILTER_DENY;
					deciding = filter;
					reason = "leaf match";
					goto end;
				}

				// push descendants to the stack
				for (; item != NULL ; item = item->next) {
					filter_t *next_filter = (filter_t*)item->data;
					if (filter_stack_push(&stack, next_filter,
							      offset)) {
						msg(LOG_WARNING,
		    "fapolicyd: filter traversal stack exhausted\n");
						res = FILTER_ERR_DEPTH;
						goto end;
					}
				}
			}
		}

		if (filter->type != NONE) {
			const char *rule = (filter->path && *filter->path) ?
				filter->path : "/";
			FILTER_TRACE("%s %s %s\n",
				filter->type == ADD ? "allow" : "deny",
				rule, matched ? "match" : "no match");
		}

		stack_item = NULL;
		// pop already processed filters from the top of the stack
		do {
			if (stack_item) {
				filter = stack_item->filter;

				// assuimg that nothing has matched on the
				// upper level so it's a directory match
				if (stack_item->matched &&
				    filter->path[filter->len-1] == '/') {
					res = filter->type == ADD ?
						FILTER_ALLOW : FILTER_DENY;
					deciding = filter;
					reason = "directory fallback";
					goto end;
				}

				stack.count--;
			}

			stack_item = stack.count ?
				&stack.items[stack.count - 1] : NULL;
		} while(stack_item && stack_item->processed);

		if (!stack_item)
			break;

		offset = stack_item->offset;
	}

end:
	if (deciding)
		FILTER_TRACE("deciding rule: %s %s (%s)\n",
			     deciding->type == ADD ? "allow" : "deny",
			     deciding->path, reason);
	else
		FILTER_TRACE("%s\n", res == FILTER_ERR_DEPTH ?
			     "filter traversal failed" : "default: exclude");
	if (res != FILTER_ERR_DEPTH)
		FILTER_TRACE("decision %s\n",
			res == FILTER_ALLOW ? "include" : "exclude");
	free(stack.items);
	return res;
}

/*
 * filter_prune_list - Remove list entries that do not pass the filter.
 * @list: List of paths to be checked.
 * @path: Optional configuration file path, defaults to FILTER_FILE.
 *
 * Initializes the filter module, loads the configuration, and walks the
 * supplied list. Any entry that is not allowed by the filter is removed.
 * Returns 0 on success and 1 if initialization, loading, or evaluation fails.
 * On failure the caller must discard any entries left in the list.
 */
int filter_prune_list(list_t *list, const char *path)
{
	if (list == NULL)
		return 1;

	if (filter_init())
		return 1;
	if (filter_load_file(path)) {
		filter_destroy();
	return 1;
	}

	list_item_t *lptr = list->first, *prev = NULL;

	while (lptr) {
		list_item_t *next = lptr->next;
		filter_rc_t res = filter_check(lptr->index);
		if (res == FILTER_ALLOW) {
			prev = lptr;
			lptr = next;
			continue;
		}

		if (res == FILTER_ERR_DEPTH) {
			filter_destroy();
			return 1;
		}

		if (prev)
			prev->next = lptr->next;
		else
			list->first = lptr->next;
		if (!lptr->next)
			list->last = prev;
		list_destroy_item(&lptr);
		--list->count;
		lptr = next;
	}

	filter_destroy();
	return 0;
}

/*
 * filter_validate - warn about suspicious refinements in a loaded tree.
 * @path: configuration filename used in warning messages.
 * Returns nothing and never changes rules or their decisions. The loader
 * bounds the depth, so one pending sibling per level needs no allocation.
 */
static void filter_validate(const char *path)
{
	const list_item_t *pending[MAX_FILTER_DEPTH];
	size_t depth = 0;

	pending[0] = list_get_first(&global_filter->list);
	for (;;) {
		const list_item_t *item = pending[depth];
		const filter_t *filter;

		if (item == NULL) {
			if (depth == 0)
				break;
			depth--;
			continue;
		}
		filter = item->data;
		pending[depth] = item->next;
		if (filter->list.count == 0)
			continue;
		/* A file/glob parent can gate children, but cannot supply the
		 * fallback that authors commonly intend for their exceptions. */
		if (filter->len == 0 || filter->path[filter->len - 1] != '/')
			msg(LOG_WARNING,
			    "%s:%ld: rule '%c %s' has child rules but is not a "
			    "directory rule. If no child matches, its %s decision "
			    "does not apply; an enclosing directory rule or the "
			    "default decides.", path, filter->line_number,
			    filter->type == ADD ? '+' : '-', filter->path,
			    filter->type == ADD ? "include" : "exclude");
		pending[++depth] = list_get_first(&filter->list);
	}
}

/*
 * filter_load_file - load filter configuration and build tree
 * @path: optional configuration file path, defaults to FILTER_FILE
 * Returns 0 on success and 1 on error.
 */
int filter_load_file(const char *path)
{
	int res = 0;
	FILE *stream;

	msg(LOG_DEBUG, "Loading filter");
	if (path == NULL) {
		stream = fopen(OLD_FILTER_FILE, "r");

		if (stream == NULL) {

			path = FILTER_FILE;
			stream = fopen(path, "r");
			if (stream == NULL) {
				msg(LOG_ERR,
				    "Cannot open filter file %s", FILTER_FILE);
				return 1;
			}
		} else {
			path = OLD_FILTER_FILE;
			msg(LOG_INFO,
			    "Using old filter file: %s, use the new one: %s",
			    OLD_FILTER_FILE, FILTER_FILE);
			msg(LOG_INFO, "Consider 'mv %s %s'",
			    OLD_FILTER_FILE, FILTER_FILE);
		}
	} else {
		stream = fopen(path, "r");
		if (stream == NULL) {
			msg(LOG_ERR, "Cannot open filter file %s", path);
			return 1;
		}
	}

	size_t capacity = 0;
	char * line = NULL;
	ssize_t line_size;
	long line_number = 0;
	int last_level = 0;

	/* Indentation identifies the parent directly. Keep only the most recent
	 * node at each level; siblings replace that level's previous entry. */
	filter_t *ancestors[MAX_FILTER_DEPTH] = { global_filter };

	while ((line_size = getline(&line, &capacity, stream)) != -1) {
		size_t line_len = (size_t)line_size;
		int level = 1;
		char *rest = NULL;
		filter_type_t type = NONE;

		line_number++;
		if (line_len && line[line_len - 1] == '\n')
			line[--line_len] = '\0';

		/* getline's capacity is not the line length. Reject embedded
		 * NULs so a rule cannot hide trailing bytes from the parser. */
		if (memchr(line, '\0', line_len) != NULL) {
			msg(LOG_ERR, "filter_load_file: NUL in line %ld",
			    line_number);
			free(line);
			line = NULL;
			goto bad;
		}
		if (line_len == 0 || strspn(line, " ") == line_len) {
			free(line);
			line = NULL;
			continue;
		}

		for (size_t i = 0 ; i < line_len ; i++) {
			switch (line[i]) {
				case ' ':
					level++;
					continue;
				case '+':
					type = ADD;
					break;
				case '-':
					type = SUB;
					break;
				case '#':
					type = COMMENT;
					break;
				default:
					type = BAD;
					break;
			}

			/* Rules require a separator and a nonempty path. Check
			 * them before advancing past the marker and its separator. */
			if (type == ADD || type == SUB) {
				if (i + 1 >= line_len ||
				    !isblank((unsigned char)line[i + 1]))
					type = BAD;
				else {
					rest = fapolicyd_strtrim(line + i + 2);
					if (*rest == '\0')
						type = BAD;
				}
			}
			break;
		}

		// ignore comment
		if (type == COMMENT) {
			free(line);
			line = NULL;
			continue;
		}

		// if something bad return error
		if (type != ADD && type != SUB) {
			msg(LOG_ERR,
		       "filter_load_file: cannot parse line number %ld, \"%s\"",
				line_number, line);
			free(line);
			line = NULL;
			goto bad;
		}

		filter_t * filter = filter_create_obj();
		if (!filter) {
			free(line);
			line = NULL;
			goto bad;
		}

		filter->path = strdup(rest);
		if (filter->path == NULL) {
			filter_destroy_obj(filter);
			free(line);
			line = NULL;
			goto bad;
		}
		filter->len = strlen(filter->path);
		filter->type = type;
		filter->line_number = line_number;

		if (level > last_level + 1) {
			msg(LOG_ERR,
			    "filter_load_file: paring error line: %ld, \"%s\"",
			    line_number, line);
			filter_destroy_obj(filter);
			free(line);
			line = NULL;
			goto bad;
		}

		/* Check capacity before linking the node so an excessive depth
		 * cannot leave a freed child attached to the tree. */
		if (level >= MAX_FILTER_DEPTH) {
			msg(LOG_WARNING,
		    "fapolicyd: rule nesting exceeds MAX_FILTER_DEPTH (%d)",
			    MAX_FILTER_DEPTH);
			filter_destroy_obj(filter);
			free(line);
			line = NULL;
			goto bad;
		}

		/* Prepend preserves file order when the checker pushes children
		 * onto its stack and visits the last pushed child first. */
		if (list_prepend(&ancestors[level - 1]->list, NULL,
				 (void *)filter)) {
			/* Do not use an unlinked node as a parent. */
			filter_destroy_obj(filter);
			free(line);
			line = NULL;
			goto bad;
		}
		ancestors[level] = filter;
		last_level = level;
	}

	free(line);
	/* getline can stop on I/O or allocation failure after valid rules. */
	if (ferror(stream) || !feof(stream)) {
		msg(LOG_ERR, "Failed reading filter file %s: %s",
		    path, strerror(errno));
		goto bad;
	}

	goto good;
bad:
	res = 1;

good:
	fclose(stream);
	if (res == 0)
		filter_validate(path);
	if (global_filter->list.count == 0) {
		const char *conf_file = path ? path : FILTER_FILE;
		msg(LOG_ERR, "filter_load_file: no valid filter provided in %s",
		    conf_file);
	}
	return res;
}

/*
 * These are some ideas to improve performance if the number of rules grows
 * or we find this is holding up trustdb restablishment in the future:
 *
 * Speed-up steps from simplest to most involved
 *
 * 1. Compute and cache wildcard metadata at load time
 * Add two fields to filter_t: bool has_wildcard and char last_char.
 * Set them once in filter_load_file().
 * During matching skip strpbrk() and the separator-count loop unless
 * has_wildcard is true; for plain prefixes just use memcmp().
 *
 * 2. Stop copying the path
 * Instead of alloca+strcpy, keep a const char *p = _path; pointer and move
 * it with offsets.
 * If mutability is required only for the “temporarily NUL-terminate”
 * trick, maintain a small struct { size_t pos; char saved; } stack
 * and restore the byte after fnmatch.
 *
 * 3. Group children into two vectors
 * On load, partition each node’s children into
 * • “literal” (no wildcard)
 * • “pattern” (has wildcard)
 * Store literals in a sorted array and binary-search them; patterns stay
 * in a small list evaluated with fnmatch().
 * ROI: most look-ups stop after a logarithmic search without polling
 * wildcard siblings.
 *
 * 4. Build a prefix-trie
 * Instead of a general linked list, compile the filter into a radix tree
 * keyed by path components.
 * Each node then needs at most one comparison per component; backtracking
 * is unnecessary. Memory usage stays modest because rules share prefixes.
 *
 * 5. Pre-compile glob patterns into DFA
 * Libraries like libglob/libtre can compile POSIX globs into a mini-automaton.
 * The matcher then advances the DFA over the path once, rather than
 * calling fnmatch() repeatedly.
 *
 * 6. Batch evaluation / directory memoisation
 * When scanning entire RPM databases the same directory prefix recurs
 * thousands of times (/usr/lib/ vs. every .so).
 * Cache the verdict for each directory path; skip evaluation for children
 *  once an ancestor’s decision is known.
 *
 */
