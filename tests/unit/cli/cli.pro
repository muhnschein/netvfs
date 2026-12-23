# SPDX-License-Identifier: LGPL-2.1-or-later
include(../../test.pri)
TARGET = tst_cli
DEFINES += NETVFS_TEST_CLI=\\\"$$NETVFS_BUILD/bin/netvfs-cli\\\"
include($$NETVFS_ROOT/src/cli/cli.pri)
SOURCES += tst_cli.cpp
