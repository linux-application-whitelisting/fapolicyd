/*
 * file_filter_test.c - ensure filter_prune_list handles basic lists
 */

#include "config.h"

#include "filter.h"
#include "llist.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define FILTER_CONF TEST_BASE "/src/tests/fixtures/filter-minimal.conf"

static int fail_malloc;
static int fail_calloc;

void *__real_malloc(size_t size);
void *__real_calloc(size_t count, size_t size);

/* Return NULL while testing node counting and cleanup under memory pressure. */
void *__wrap_malloc(size_t size)
{
	return fail_malloc ? NULL : __real_malloc(size);
}

/* Return NULL while testing that a failed matching allocation aborts pruning. */
void *__wrap_calloc(size_t count, size_t size)
{
	return fail_calloc ? NULL : __real_calloc(count, size);
}

static int has_path(list_t *list, const char *path)
{
        for (list_item_t *lptr = list->first; lptr; lptr = lptr->next) {
                if (strcmp(lptr->index, path) == 0)
                        return 1;
        }
        return 0;
}

int main(void)
{
        list_t list;

        list_init(&list);
        if (list_append(&list, strdup("/usr/bin/allowed"), NULL) ||
            list_append(&list, strdup("/usr/bin/skipped"), NULL) ||
            list_append(&list, strdup("/var/log/public/info"), NULL) ||
            list_append(&list, strdup("/var/log/blocked.log"), NULL) ||
            list_append(&list, strdup("/usr/share/example.tmp"), NULL)) {
                fprintf(stderr, "[ERROR:1] unable to build list\n");
                list_empty(&list);
                return 1;
        }

        if (filter_prune_list(&list, FILTER_CONF)) {
                fprintf(stderr, "[ERROR:2] filter_prune_list failed\n");
                list_empty(&list);
                return 2;
        }

        if (list.count != 2) {
                fprintf(stderr, "[ERROR:3] expected 2 entries, got %ld\n",
                        list.count);
                list_empty(&list);
                return 3;
        }

        if (!has_path(&list, "/usr/bin/allowed")) {
                fprintf(stderr, "[ERROR:4] allowed binary missing\n");
                list_empty(&list);
                return 4;
        }

        if (!has_path(&list, "/var/log/public/info")) {
                fprintf(stderr, "[ERROR:5] allowed log entry missing\n");
                list_empty(&list);
                return 5;
        }

	fail_calloc = 1;
	int rc = filter_prune_list(&list, FILTER_CONF);
	fail_calloc = 0;
	if (rc == 0 || list.count != 2) {
		fprintf(stderr, "[ERROR:6] traversal error did not stop pruning\n");
		list_empty(&list);
		return 6;
	}
	list_empty(&list);

	if (filter_init() || filter_load_file(FILTER_CONF)) {
		fprintf(stderr, "[ERROR:7] could not set up filter test\n");
		filter_destroy();
		return 7;
	}
	fail_malloc = 1;
	filter_rc_t decision = filter_check("/usr/bin/allowed");
	filter_destroy();
	fail_malloc = 0;
	if (decision != FILTER_ALLOW) {
		fprintf(stderr, "[ERROR:8] node counting depends on malloc\n");
		return 8;
	}
	return 0;
}
