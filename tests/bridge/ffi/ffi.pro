# SPDX-License-Identifier: LGPL-2.1-or-later
include(../../test.pri)
TARGET = tst_bridgeffi
INCLUDEPATH += $$NETVFS_ROOT/src/bridge/ffi $$PWD/../ffifake
QT += network
LIBS += -ldl
DEFINES += NETVFS_TEST_FFI_LIB=\\\"$$NETVFS_LIB_OUT/netvfs/libnetvfs-bridge-ffi.so\\\"
DEFINES += NETVFS_TEST_FFI_FAKE_LIB=\\\"$$NETVFS_LIB_OUT/libnetvfs-bridge-ffi-fake.so\\\"
DEFINES += NETVFS_TEST_RS_LIB=\\\"$$NETVFS_LIB_OUT/netvfs/libnetvfs-rs.so\\\"
DEFINES += NETVFS_TEST_TRANSLATIONS=\\\"$$NETVFS_BUILD/translations\\\"
SOURCES += tst_bridgeffi.cpp $$NETVFS_ROOT/src/bridge/ffi/marshal.cpp
