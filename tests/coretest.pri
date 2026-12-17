# SPDX-License-Identifier: LGPL-2.1-or-later
include(../common.pri)

TEMPLATE = app
QT += testlib
QT -= gui
CONFIG += testcase console
CONFIG -= app_bundle
INCLUDEPATH += $$NETVFS_ROOT/tests/common
LIBS += $$netvfsCoreLibs()
QMAKE_RPATHDIR += $$NETVFS_LIB_OUT
target.path =
