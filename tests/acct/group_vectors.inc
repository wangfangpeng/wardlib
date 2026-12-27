/* Linux shadow 4.14.3 observations and independent HOST expectations.
 * See docs/development/reviews/acct-shadow-groups.md for the field legend. */
GROUP("d01", STD, 0, OK, 1000, 0, 0, "", "", "", "", "LGS",
      "groupdel", "aux")
GROUP("d02", STD, 6, NOT_FOUND, 1000, 1002, 0, "a", "a", "", "", "",
      "groupdel", "missing")
GROUP("d03", STD, 8, CONFLICT, 1000, 1002, 0, "a", "a", "", "", "",
      "groupdel", "base")
GROUP("d04", STD, 0, UNSUPPORTED, 0, 1002, 0, "a", "a", "", "", "LGS",
      "groupdel", "-f", "base")
GROUP("d05", STD, 0, UNSUPPORTED, 1000, 0, 0, "", "", "", "", "LGS",
      "groupdel", "--force", "aux")
GROUP("d06", STD, 0, OK, 1000, 1002, 0, "a", "a", "", "", "",
      "groupdel", "--help")
GROUP("d07", SINGLE, 0, OK, 1000, 0, 0, "", "", "", "", "LG",
      "groupdel", "aux")
GROUP("d08", STD, 6, UNSUPPORTED, 1000, 1002, 0, "a", "a", "", "", "",
      "groupdel", "-f", "missing")
GROUP("f01", STD, 0, OK, 1000, 1002, 0, "a", "a", "", "", "",
      "groupadd", "-f", "aux")
GROUP("f02", STD, 0, OK, 1000, 1002, 1003, "a", "a", "", "", "LGS",
      "groupadd", "--force", "extra")
GROUP("f03", STD, 0, OK, 1000, 1002, 1003, "a", "a", "", "", "LGS",
      "groupadd", "-f", "-g", "1002", "extra")
GROUP("f04", STD, 0, OK, 1000, 1002, 1007, "a", "a", "", "", "LGS",
      "groupadd", "--force", "-g", "1007", "extra")
GROUP("f05", STD, 0, OK, 1000, 1002, 0, "a", "a", "", "", "",
      "groupadd", "-f", "-g", "1004", "aux")
GROUP("f06", STD, 4, CONFLICT, 1000, 1002, 0, "a", "a", "", "", "",
      "groupadd", "-g", "1002", "extra")
GROUP("f07", STD, 9, CONFLICT, 1000, 1002, 0, "a", "a", "", "", "",
      "groupadd", "aux")
GROUP("f08", NARROW, 0, OK, 1000, 1002, 1001, "a", "a", "", "", "LGS",
      "groupadd", "-f", "-g", "1002", "extra")
GROUP("f09", SINGLE, 0, OK, 1000, 1002, 1003, "a", "", "", "", "LG",
      "groupadd", "-f", "extra")
GROUP("f10", STD, 0, OK, 1000, 1002, 1003, "a", "a", "b", "", "LGS",
      "groupadd", "-f", "-U", "bob", "extra")
GROUP("f11", STD, 0, OK, 1000, 1002, 0, "a", "a", "", "", "",
      "groupadd", "-f", "-g", "1000", "aux")
GROUP("f12", STD, 0, OK, 1000, 1002, 1001, "a", "a", "", "", "LGS",
      "groupadd", "-f", "-g", "1001", "extra")
GROUP("f13", STD, 2, UNSUPPORTED, 1000, 1002, 0, "a", "a", "", "", "",
      "groupadd", "-N", "-U", "bob", "extra")
GROUP("f14", STD, 0, OK, 1000, 1002, 1003, "a", "a", "ab", "", "LGS",
      "groupadd", "-U", "alice,bob", "extra")
GROUP("f15", STD, 0, OK, 1000, 1002, 0, "a", "a", "", "", "",
      "groupadd", "-f", "-U", "bob", "aux")
GROUP("f16", STD, 0, OK, 1000, 1002, 0, "a", "a", "", "", "",
      "groupadd", "-f", "-U", "unknown", "aux")
GROUP("f17", STD, 10, FORMAT, 1000, 1002, 0, "a", "a", "", "", "L",
      "groupadd", "-f", "-U", "unknown", "extra")
GROUP("f18", STD, 0, OK, 1000, 1002, 1003, "a", "a", "b", "", "LGS",
      "groupadd", "-f", "-g", "1002", "-U", "bob", "extra")
GROUP("f19", STD, 0, FORMAT, 1000, 1002, 1003, "a", "a", "ab", "", "LGS",
      "groupadd", "-f", "-U", "alice,bob,bob", "extra")
GROUP("f20", FULL, 4, LIMIT, 1000, 1002, 0, "a", "a", "", "", "L",
      "groupadd", "-f", "-g", "1002", "extra")
GROUP("f21", STD, 0, OK, 1000, 1002, 1007, "a", "a", "", "", "LGS",
      "groupadd", "-f", "-K", "GID_MIN=1007", "extra")
GROUP("f22", STD, 0, UNSUPPORTED, 1000, 1002, 999, "a", "a", "", "", "LGS",
      "groupadd", "-f", "-r", "extra")
GROUP("f23", STD, 0, UNSUPPORTED, 1000, 1002, 0, "a", "a", "", "", "",
      "groupadd", "-f", "-r", "aux")
GROUP("f24", STD, 0, UNSUPPORTED, 1000, 1002, 1002, "a", "a", "", "", "LGS",
      "groupadd", "-f", "-g", "1002", "-o", "extra")
GROUP("f25", STD, 0, OK, 1000, 1002, 1003, "a", "a", "", "", "LGS",
      "groupadd", "-f", "-U", "", "extra")
GROUP("f26", SINGLE, 0, OK, 1000, 1002, 1003, "a", "", "b", "", "LG",
      "groupadd", "-f", "-U", "bob", "extra")
GROUP("f27", STD, 0, OK, 1000, 1002, 0, "a", "a", "", "", "",
      "groupadd", "-f", "-g", "1002", "-U", "bob", "aux")
GROUP("f28", STD, 0, OK, 1000, 1002, 0, "a", "a", "", "", "",
      "groupadd", "-f", "-g", "1000", "-U", "unknown", "aux")
GROUP("f29", STD, 10, FORMAT, 1000, 1002, 0, "a", "a", "", "", "L",
      "groupadd", "-f", "-g", "1000", "-U", "unknown", "extra")
GROUP("f30", STD, 0, OK, 1000, 1002, 1005, "a", "a", "b", "", "LGS",
      "groupadd", "-f", "-U", "bob", "-K", "GID_MIN=1005", "extra")
GROUP("f31", STD, 0, DENIED, 1000, 1002, 0, "a", "a", "", "", "",
      "groupadd", "-f", "-K", "GID_MIN=1005", "aux")
GROUP("f32", STD, 0, OK, 1000, 1002, 1001, "a", "a", "", "", "LGS",
      "groupadd", "-f", "-K", "GID_MAX=1002", "-g", "1002", "extra")
GROUP("f33", STD, 0, DENIED, 1000, 1002, 1005, "a", "a", "", "", "LGS",
      "groupadd", "-f", "-K", "GID_MIN=1005", "-g", "1002", "extra")
GROUP("f34", STD, 0, OK, 1000, 1002, 1001, "a", "a", "b", "", "LGS",
      "groupadd", "-f", "-K", "GID_MAX=1002", "-g", "1002", "-U", "bob", "extra")
GROUP("f35", STD, 0, OK, 1000, 1002, 0, "a", "a", "", "", "",
      "groupadd", "-f", "-g", "1004", "-U", "bob", "aux")
GROUP("f36", STD, 0, OK, 1000, 1002, 0, "a", "a", "", "", "",
      "groupadd", "-f", "-K", "GID_MIN=1001", "-g", "1002", "-U", "bob", "aux")
GROUP("g01", STD, 0, UNSUPPORTED, 1000, 1002, 0, "a", "a", "", "", "LG",
      "groupmod", "aux")
GROUP("g02", STD, 0, OK, 1004, 1002, 0, "a", "a", "", "", "LPG",
      "groupmod", "-g", "1004", "base")
GROUP("g03", STD, 0, UNSUPPORTED, 1000, 1000, 0, "a", "a", "", "", "LG",
      "groupmod", "-g", "1000", "-o", "aux")
GROUP("g04", STD, 0, OK, 1000, 1002, 0, "a", "a", "", "", "",
      "groupmod", "--help")
GROUP("g05", STD, 0, OK, 1000, 0, 1002, "", "", "a", "a", "LGS",
      "groupmod", "-n", "extra", "aux")
GROUP("g06", STD, 0, OK, 1000, 1002, 0, "a", "a", "", "", "",
      "groupadd", "--help")
GROUP("g07", STD, 0, OK, 1000, 1002, 1003, "a", "a", "", "", "LGS",
      "groupadd", "extra")
GROUP("g08", STD, 0, OK, 1000, 1002, 999, "a", "a", "", "", "LGS",
      "groupadd", "-r", "extra")
GROUP("g09", STD, 0, OK, 1000, 1002, 1001, "a", "a", "", "", "LGS",
      "groupadd", "-K", "GID_MAX=1002", "extra")
GROUP("g10", STD, 0, UNSUPPORTED, 1000, 1002, 1002, "a", "a", "", "", "LGS",
      "groupadd", "-o", "-g", "1002", "extra")
GROUP("m01", STD, 0, OK, 1000, 1002, 0, "ab", "a", "", "", "LG",
      "groupmod", "-a", "-U", "bob", "aux")
GROUP("m02", STD, 0, OK, 1000, 1002, 0, "ab", "a", "", "", "LG",
      "groupmod", "--append", "--users=bob", "aux")
GROUP("m03", STD, 0, OK, 1000, 1002, 0, "ab", "a", "", "", "LG",
      "groupmod", "-U", "bob", "-a", "aux")
GROUP("m04", STD, 2, FORMAT, 1000, 1002, 0, "a", "a", "", "", "",
      "groupmod", "-a", "42", "-U", "bob", "aux")
GROUP("m05", STD, 2, UNSUPPORTED, 1000, 1002, 0, "a", "a", "", "", "",
      "groupmod", "--append=42", "-U", "bob", "aux")
GROUP("m06", STD, 0, FORMAT, 1000, 1002, 0, "a", "a", "", "", "LG",
      "groupmod", "-a", "aux")
GROUP("m07", STD, 0, FORMAT, 1000, 1002, 0, "a", "a", "", "", "LG",
      "groupmod", "-a", "-U", "", "aux")
GROUP("m08", STD, 10, NOT_FOUND, 1000, 1002, 0, "a", "a", "", "", "L",
      "groupmod", "-a", "-U", "bob,unknown", "aux")
GROUP("m09", STD, 0, OK, 1000, 1002, 0, "ab", "a", "", "", "LG",
      "groupmod", "-a", "-U", "alice,bob", "aux")
GROUP("m10", STD, 0, FORMAT, 1000, 1002, 0, "ab", "a", "", "", "LG",
      "groupmod", "-a", "-U", "bob,bob", "aux")
GROUP("m11", REVERSE, 0, OK, 1000, 1002, 0, "cadb", "ac", "", "", "LG",
      "groupmod", "-a", "-U", "dan,bob", "aux")
GROUP("m12", STD, 0, OK, 1000, 1002, 0, "b", "a", "", "", "LG",
      "groupmod", "-U", "bob", "aux")
GROUP("m13", STD, 6, NOT_FOUND, 1000, 1002, 0, "a", "a", "", "", "",
      "groupmod", "-a", "-U", "bob", "missing")
GROUP("m14", STD, 0, OK, 1000, 0, 1004, "", "", "ab", "a", "LGS",
      "groupmod", "-g", "1004", "-a", "-U", "bob", "-n", "extra", "aux")
GROUP("m15", SINGLE, 0, OK, 1000, 1002, 0, "ab", "", "", "", "LG",
      "groupmod", "-a", "-U", "bob", "aux")
GROUP("m16", EMPTY, 0, OK, 1000, 1002, 0, "cb", "", "", "", "LG",
      "groupmod", "-a", "-U", "cara,bob", "aux")
GROUP("m17", STD, 0, OK, 1000, 1002, 0, "a", "a", "", "", "LG",
      "groupmod", "-a", "-U", "alice", "aux")
GROUP("m18", STD, 0, FORMAT, 1000, 1002, 0, "ab", "a", "", "", "LG",
      "groupmod", "-a", "-U", "bob", "-a", "aux")
GROUP("m19", STD, 6, FORMAT, 1000, 1002, 0, "a", "a", "", "", "",
      "groupmod", "-a", "-U", "bob", "42")
GROUP("m20", STD, 0, FORMAT, 1000, 1002, 0, "abc", "a", "", "", "LG",
      "groupmod", "-a", "-U", "bob,,cara", "aux")
GROUP("m21", STD, 2, UNSUPPORTED, 1000, 1002, 0, "a", "a", "", "", "",
      "groupmod", "-a42", "-U", "bob", "aux")
GROUP("m22", STD, 2, FORMAT, 1000, 1002, 0, "a", "a", "", "", "",
      "groupmod", "--append", "42", "--users=bob", "aux")
GROUP("m23", STD, 0, OK, 1000, 1002, 0, "abc", "a", "", "", "LG",
      "groupmod", "-a", "-U", "bob,cara", "aux")
GROUP("m24", STD, 0, FORMAT, 1000, 1002, 0, "ac", "a", "", "", "LG",
      "groupmod", "-a", "-U", "bob", "-U", "cara", "aux")
GROUP("m25", STD, 0, UNSUPPORTED, 1000, 1002, 0, "ab", "a", "", "", "LG",
      "groupmod", "-aU", "bob", "aux")
GROUP("m26", STD, 0, FORMAT, 1000, 1002, 0, "a", "a", "", "", "",
      "groupmod", "-a", "-h")
GROUP("m27", STD, 0, FORMAT, 1000, 1004, 0, "a", "a", "", "", "LG",
      "groupmod", "-a", "-g", "1004", "aux")
GROUP("m28", STD, 0, FORMAT, 1000, 0, 1002, "", "", "a", "a", "LGS",
      "groupmod", "-a", "-n", "extra", "aux")
GROUP("m29", STD, 2, UNSUPPORTED, 1000, 1002, 0, "a", "a", "", "", "",
      "groupmod", "-N", "-U", "bob", "aux")
GROUP("m30", STD, 0, OK, 1000, 1002, 0, "", "a", "", "", "LG",
      "groupmod", "-U", "", "aux")
GROUP("m31", STD, 0, OK, 1000, 1002, 0, "bc", "a", "", "", "LG",
      "groupmod", "--users=bob,cara", "aux")
GROUP("m32", STD, 0, FORMAT, 1000, 1002, 0, "abc", "a", "", "", "LG",
      "groupmod", "-a", "-U", "bob,cara,bob,alice", "aux")
GROUP("m33", STD, 0, FORMAT, 1000, 1002, 0, "ab", "a", "", "", "LG",
      "groupmod", "-a", "-U", "bob,", "aux")
GROUP("m34", STD, 9, CONFLICT, 1000, 1002, 0, "a", "a", "", "", "",
      "groupmod", "-a", "-U", "bob", "-n", "base", "aux")
GROUP("m35", STD, 4, CONFLICT, 1000, 1002, 0, "a", "a", "", "", "",
      "groupmod", "-a", "--users=bob", "-g", "1000", "aux")
GROUP("m36", STD, 10, NOT_FOUND, 1000, 1002, 0, "a", "a", "", "", "L",
      "groupmod", "-Ua", "-a", "aux")
GROUP("m37", STD, 0, OK, 1000, 1002, 0, "ab", "a", "", "", "LG",
      "groupmod", "-a", "-Ubob", "aux")
GROUP("m38", STD, 0, OK, 1000, 1002, 0, "ad", "a", "", "", "LG",
      "groupmod", "-a", "-U", "dan", "aux")
GROUP("m39", STD, 2, UNSUPPORTED, 1000, 1002, 0, "a", "a", "", "", "",
      "groupmod", "-a", "-U", "bob", "-N", "aux")
GROUP("m40", STD, 0, OK, 1000, 1002, 0, "abc", "a", "", "", "LG",
      "groupmod", "--append", "--users=bob,alice,cara", "aux")
