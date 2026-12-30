#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>

#include <dom/dom.h>
#include <parser.h>
#include <errors.h>

#include "utils.h"

#ifndef __AFL_FUZZ_TESTCASE_LEN
ssize_t fuzz_len;
#define __AFL_FUZZ_TESTCASE_LEN fuzz_len
unsigned char fuzz_buf[1024000];
#define __AFL_FUZZ_TESTCASE_BUF fuzz_buf
#define __AFL_FUZZ_INIT() void sync(void)
#define __AFL_LOOP(x) ((fuzz_len = read(fd, fuzz_buf, sizeof(fuzz_buf))) > 0 ? 1 : 0)
#define __AFL_INIT() sync()
#endif

__AFL_FUZZ_INIT();

static dom_document *
load_html_buf(const unsigned char *buf, int len)
{
	dom_hubbub_parser *parser = NULL;
	dom_hubbub_error error;
	dom_document *ret = NULL;
	dom_hubbub_parser_params params;

	params.enc = NULL;
	params.fix_enc = true;
	params.enable_script = false;
	params.msg = mymsg;
	params.script = NULL;
	params.ctx = NULL;
	params.daf = NULL;

	error = dom_hubbub_parser_create(&params, &parser, &ret);
	if (error != DOM_HUBBUB_OK) {
		fprintf(stderr, "Can't create Hubbub Parser\n");
		if (ret != NULL)
			dom_node_unref(ret);
		return NULL;
	}

#define CHUNK_SIZE 16384
	while (len > 0) {
		int toread = len < CHUNK_SIZE ? len : CHUNK_SIZE;
		error = dom_hubbub_parser_parse_chunk(parser, buf, toread);
		if (error != DOM_HUBBUB_OK) {
			dom_hubbub_parser_destroy(parser);
			fprintf(stderr, "Parsing errors occur\n");
			if (ret != NULL)
				dom_node_unref(ret);
			return NULL;
		}
		buf += toread;
		len -= toread;
	}
#undef CHUNK_SIZE

	error = dom_hubbub_parser_completed(parser);
	if (error != DOM_HUBBUB_OK) {
		dom_hubbub_parser_destroy(parser);
		fprintf(stderr, "Parsing error when construct DOM\n");
		if (ret != NULL)
			dom_node_unref(ret);
		return NULL;
	}

	dom_hubbub_parser_destroy(parser);

	return ret;
}

int main(int argc, char **argv)
{
	dom_document *doc = NULL;
	int fd = 0;

	if (argc == 2) {
		fd = open(argv[1], O_RDONLY);
		if (fd == -1) {
			fprintf(stderr, "failed opening input\n");
			return 1;
		}
	}

#ifdef __AFL_HAVE_MANUAL_CONTROL
	__AFL_INIT();
#endif

	unsigned char *buf = __AFL_FUZZ_TESTCASE_BUF;

	while (__AFL_LOOP(1000)) {
		int len = __AFL_FUZZ_TESTCASE_LEN;

		doc = load_html_buf(buf, len);
		if (doc != NULL) {
			dom_node_unref(doc);
		}
	}

	if (fd != 0) {
		close(fd);
	}

	printf("\nPASS\n");
	return 0;
}
