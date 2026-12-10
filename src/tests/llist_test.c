/* Verify that mixed list operations preserve the tail and all entries. */
#include "config.h"

#include <error.h>
#include <stdlib.h>
#include <string.h>

#include "llist.h"

/* Return an owned copy of index, or exit on allocation failure. */
static char *copy_index(const char *index)
{
	char *copy = strdup(index);

	if (!copy)
		error(1, 0, "strdup failed");
	return copy;
}

/* Return zero if prepending, merging and appending preserve list order. */
int main(void)
{
	const char *expected[] = { "first", "second", "third", "fourth" };
	list_t dest, src;
	list_item_t *item;

	list_init(&dest);
	list_init(&src);
	if (list_prepend(&dest, copy_index(expected[0]), NULL) ||
	    dest.last != dest.first)
		error(1, 0, "prepend to an empty list did not set the tail");
	if (list_append(&dest, copy_index(expected[1]), NULL) ||
	    list_append(&src, copy_index(expected[2]), NULL))
		error(1, 0, "list_append failed");

	list_merge(&dest, &src);
	if (src.first || src.last || src.count)
		error(1, 0, "merge did not empty the source list");
	list_merge(&dest, &src);
	if (list_append(&dest, copy_index(expected[3]), NULL))
		error(1, 0, "append after merge failed");

	item = dest.first;
	for (size_t i = 0; i < sizeof(expected) / sizeof(expected[0]); i++) {
		if (!item || strcmp(item->index, expected[i]))
			error(1, 0, "incorrect entry after merge at index %zu", i);
		if (!item->next && dest.last != item)
			error(1, 0, "tail does not point at the last entry");
		item = item->next;
	}
	if (item || dest.count != 4)
		error(1, 0, "incorrect list length after merge");
	list_empty(&dest);
	return 0;
}
