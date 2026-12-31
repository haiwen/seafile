if !WIN32
check_PROGRAMS = test-path-ancestry
TESTS = $(check_PROGRAMS)
test_path_ancestry_SOURCES = test-path-ancestry.c
test_path_ancestry_CPPFLAGS = -I$(top_srcdir)/daemon @GLIB2_CFLAGS@
test_path_ancestry_LDADD = @GLIB2_LIBS@
endif
