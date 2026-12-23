# SPDX-License-Identifier: LGPL-2.1-or-later
include(../qmltest.pri)
TARGET = tst_qmltranslations
DEFINES += NETVFS_TEST_QT_BINS=\\\"$$[QT_INSTALL_BINS]\\\"
SOURCES += tst_qmltranslations.cpp
