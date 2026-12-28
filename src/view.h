/* view.h - what the C++ files of the app share (from SensusDoom, without the game parts). */
#pragma once
#include <ihu/ihu.h>
#include "qt_min.h"
#include "plat.h"

inline void *operator new(unsigned int, void *p) { return p; }

extern const QMetaObject *const qobject_meta_import __asm__("__imp_?staticMetaObject@QObject@@2UQMetaObject@@B");
extern "C" wchar_t g_base[260];                              /* the package folder, "\\HDD3\\Qt\\0x000000D5\\" */

/* shell.cpp */
class ProbeShell;
ProbeShell *shell_start(QQuickView *view);                   /* before the QML is loaded */
void shell_qml_loaded(ProbeShell *shell);                    /* after it */
