/* Verify that file_append discards paths from an incomplete walk. */
#include "config.h"

#include <error.h>
#include <stddef.h>

#include "ftw-compat.h"

static int walk_error;
static int error_action;

/* Walk one regular file and then report a simulated traversal error. */
static int simulate_nftw(const char *root,
		int (*visit)(const char *, const struct stat *, int, struct FTW *),
		int max_fds, int flags)
{
	struct stat st = { .st_mode = S_IFREG };

	(void)root;
	(void)max_fds;
	(void)flags;
	if (visit("/visited", &st, FTW_F, NULL) != FTW_CONTINUE)
		error(1, 0, "could not collect the regular file");
	error_action = visit("/unavailable", NULL, walk_error, NULL);
	/* Stop the fake walk before the CLI can use the real trust database. */
	return FTW_STOP;
}

#define nftw simulate_nftw
#include "../cli/file-cli.c"
#undef nftw

/* Return zero when both kinds of walk failures discard the collected path. */
int main(void)
{
	const int failures[] = { FTW_DNR, FTW_NS };

	for (size_t i = 0; i < sizeof(failures) / sizeof(failures[0]); i++) {
		walk_error = failures[i];
		error_action = FTW_CONTINUE;
		if (file_append("/", NULL, false) != CLI_EXIT_IO ||
		    error_action != FTW_STOP || add_list.count != 0)
			error(1, 0, "incomplete walk accepted for status %d",
			      walk_error);
	}
	return 0;
}
