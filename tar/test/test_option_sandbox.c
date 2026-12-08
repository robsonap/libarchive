/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Robson Pereira
 */
#include "test.h"

DEFINE_TEST(test_option_sandbox)
{
	char *outside;
	size_t len;
	int r;

	/* A file that will be archived with an absolute path. */
	len = strlen(testworkdir) + sizeof("/outside");
	outside = malloc(len);
	assert(outside != NULL);
	if (outside == NULL)
		return;
	snprintf(outside, len, "%s/outside", testworkdir);

	assertMakeDir("in", 0755);
	assertMakeDir("in/d", 0755);
	assertMakeFile("in/f", 0644, "file");
	assertMakeHardlink("in/d/h", "in/f");
	assertMakeSymlink("in/d/s", "../f", 0);
	assertMakeFile(outside, 0644, "outside");

	assertEqualInt(0, systemf("%s -cf rel.tar -C in f d", testprog));
	assertEqualInt(0,
	    systemf("%s -cPf abs.tar \"%s\" -C in f", testprog, outside));
	assertEqualInt(0, unlink(outside));

	/* Skip where the sandbox isn't available. */
	r = systemf("%s --sandbox -tf rel.tar >probe.out 2>probe.err",
	    testprog);
	if (r != 0) {
		skipping("--sandbox is not available on this system");
		free(outside);
		return;
	}

	/* --sandbox is only for x and t modes. */
	assert(0 != systemf("%s --sandbox -cf bad.tar in >c.out 2>c.err",
	    testprog));

	/* t mode lists the archive. */
	assertEqualInt(0,
	    systemf("%s --sandbox -tf rel.tar >t.out 2>t.err", testprog));
	assertEmptyFile("t.err");

	/* A normal archive, with a hard link and a symlink, extracts. */
	assertMakeDir("x1", 0755);
	assertEqualInt(0, systemf("%s --sandbox -xf rel.tar -C x1 "
	    ">x1.out 2>x1.err", testprog));
	assertEmptyFile("x1.err");
	assertFileContents("file", 4, "x1/f");
	assertIsHardlink("x1/f", "x1/d/h");
	assertIsSymlink("x1/d/s", "../f", 0);

	/* Extracting the same archive again replaces the files. */
	assertEqualInt(0, systemf("%s --sandbox -xf rel.tar -C x1 "
	    ">x1b.out 2>x1b.err", testprog));
	assertEmptyFile("x1b.err");

	/*
	 * With -P, an entry outside the destination is refused, and
	 * entries inside it are still extracted.
	 */
	assertMakeDir("x2", 0755);
	assert(0 != systemf("%s --sandbox -xPf abs.tar -C x2 "
	    ">x2.out 2>x2.err", testprog));
	assertFileNotExists(outside);
	assertFileContents("file", 4, "x2/f");

	/* Without --sandbox, the same command writes outside. */
	assertMakeDir("x3", 0755);
	assertEqualInt(0, systemf("%s -xPf abs.tar -C x3 "
	    ">x3.out 2>x3.err", testprog));
	assertFileExists(outside);

	free(outside);
}
