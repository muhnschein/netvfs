# SPDX-License-Identifier: LGPL-2.1-or-later
TEMPLATE = aux

NETVFS_TS_FILE = $$OUT_PWD/netvfs.ts
NETVFS_EE_QM = $$OUT_PWD/netvfs_eng_en.qm
NETVFS_LRELEASE = $$shell_quote($$[QT_INSTALL_BINS]/lrelease) -silent -idbased

netvfs_ts.commands = $$shell_quote($$[QT_INSTALL_BINS]/lupdate) -silent \
    $$shell_quote($$PWD/../src/qml) $$shell_quote($$PWD/../accounts/ui) \
    $$shell_quote($$PWD/../src/bridge/ffi) -ts $$shell_quote($$NETVFS_TS_FILE)
netvfs_ts.target = $$NETVFS_TS_FILE
netvfs_ts.depends = $$files($$PWD/../src/qml/*.qml) $$files($$PWD/../src/qml/*.cpp) $$files($$PWD/../accounts/ui/*.qml) \
    $$files($$PWD/../src/bridge/ffi/*.cpp)

netvfs_qm.commands = $$NETVFS_LRELEASE $$shell_quote($$NETVFS_TS_FILE) -qm $$shell_quote($$NETVFS_EE_QM)
netvfs_qm.target = $$NETVFS_EE_QM
netvfs_qm.depends = $$NETVFS_TS_FILE

QMAKE_EXTRA_TARGETS += netvfs_ts netvfs_qm
PRE_TARGETDEPS += $$NETVFS_EE_QM

NETVFS_LANGUAGE_QMS =
for(ts, $$list($$files($$PWD/netvfs-*.ts))) {
    language = $$replace($$list($$basename(ts)), \\.ts$, )
    qm = $$OUT_PWD/$${language}.qm
    target = netvfs_qm_$$replace(language, -, _)
    $${target}.commands = $$NETVFS_LRELEASE $$shell_quote($$ts) -qm $$shell_quote($$qm)
    $${target}.target = $$qm
    $${target}.depends = $$ts
    QMAKE_EXTRA_TARGETS += $$target
    PRE_TARGETDEPS += $$qm
    NETVFS_LANGUAGE_QMS += $$qm
}

netvfs_qm_install.files = $$NETVFS_EE_QM $$NETVFS_LANGUAGE_QMS
netvfs_qm_install.path = /usr/share/translations
netvfs_qm_install.CONFIG += no_check_exist
INSTALLS += netvfs_qm_install

QMAKE_CLEAN += $$NETVFS_TS_FILE $$NETVFS_EE_QM $$NETVFS_LANGUAGE_QMS
