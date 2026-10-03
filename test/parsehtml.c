#include <stdio.h>

#include "testutils/domts.h"

int main(int argc, char **argv)
{
	dom_document *doc = NULL;

	if (argc != 2) {
		fprintf(stderr, "usage: %s inputfile\n", argv[0]);
		return 1;
	}

	doc = load_html(argv[1], false);
	if (doc == NULL) {
		printf("\nFAILED\n");
		return 1;
	}

	dom_node_unref(doc);

	printf("\nPASS\n");
	return 0;
}
