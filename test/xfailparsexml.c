#include <stdio.h>

#include "testutils/domts.h"

int main(int argc, char **argv)
{
	dom_document *doc = NULL;

	if (argc != 2) {
		fprintf(stderr, "usage: %s inputfile\n", argv[0]);
		return 1;
	}

	doc = load_xml(argv[1], false);
	if (doc != NULL) {
		printf("\nFAILED\n");
		dom_node_unref(doc);
		return 1;
	}

	printf("\nPASS\n");
	return 0;
}
