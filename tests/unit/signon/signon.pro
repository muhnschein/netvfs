# SPDX-License-Identifier: LGPL-2.1-or-later
include(../../test.pri)
TARGET = tst_signon
CONFIG += link_pkgconfig
PKGCONFIG += libsignon-qt5
QT += dbus
SOURCES = tst_signon.cpp
