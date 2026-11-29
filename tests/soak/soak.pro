# SPDX-License-Identifier: LGPL-2.1-or-later
include(../../common.pri)

TEMPLATE = app
TARGET = netvfs-soak-secret
QT = core
CONFIG += console link_pkgconfig
CONFIG -= app_bundle
PKGCONFIG += libsignon-qt5
SOURCES = storesecret.cpp
target.path =
