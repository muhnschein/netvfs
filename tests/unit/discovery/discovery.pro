# SPDX-License-Identifier: LGPL-2.1-or-later
include(../../test.pri)
TARGET = tst_discovery
QT += network
LIBS -= -lnetvfstest
SOURCES = tst_discovery.cpp tst_dnsmessage.cpp
HEADERS = discoverytestutil.h
DEFINES += NETVFS_TEST_RS_LIB=\\\"$$NETVFS_LIB_OUT/netvfs/libnetvfs-rs.so\\\"
