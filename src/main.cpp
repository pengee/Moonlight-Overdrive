/* main.cpp - Moon Probe (MoonProbe.exe), started by QtArbiter when the tile is opened.
 *
 * It shows qml\main.qml with the unit's own Qt 5.1, answers the HMI (shell.cpp) and lets the window
 * ask the probe for a run (probe.c). The start-up is SensusDoom's, which runs on a car. */
#include "view.h"
#include "args.h"
#include "../ihu/applog.h"

void operator delete(void *) noexcept {}
void operator delete(void *, unsigned int) noexcept {}

wchar_t g_base[260];

static QString qs(const wchar_t *s) { return QString::fromWCharArray((const ushort_t *)s, (int)ihu_wcslen(s)); }

static void on_qt_message(QtMsgType type, const QMessageLogContext &, const QString &text)
{
  ihu_log(L"[qt %d] %s", (int)type, (const wchar_t *)text.utf16());
}

/* ---- the log, copied to a USB stick whenever one is in: the unit shows one as \UH<number> ---- */

static void copy_log(const wchar_t *stick)
{
  static BYTE buf[4096];
  wchar_t from[320], to[320];
  DWORD n, put;
  wsprintfW(from, L"%sdata\\view.log", g_base);
  wsprintfW(to, L"\\%s\\MoonProbe-view.log", stick);
  HANDLE a = CreateFileW(from, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
  if (a == INVALID_HANDLE_VALUE) return;
  HANDLE b = CreateFileW(to, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
  if (b != INVALID_HANDLE_VALUE) {
    while (ReadFile(a, buf, sizeof buf, &n, 0) && n) WriteFile(b, buf, n, &put, 0);
    FlushFileBuffers(b);
    CloseHandle(b);
  }
  CloseHandle(a);
}

static DWORD log_thread(void *)
{
  for (int i = 0; i < 90; i++) {                           /* every ten seconds for a quarter of an hour */
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(L"\\UH*", &fd);
    if (h != INVALID_HANDLE_VALUE) {
      do copy_log(fd.cFileName); while (FindNextFileW(h, &fd));
      FindClose(h);
    }
    Sleep(10000);
  }
  return 0;
}

extern "C" int ihu_main(void)
{
  static prog_args args;
  wchar_t dir[260], path[320], qdir[300];
  int n = (int)GetModuleFileNameW(0, dir, 260);
  while (n > 0 && dir[n - 1] != L'\\') n--;
  dir[n] = 0;                                              /* "\HDD3\Qt\0x000000D5\app\" */
  int b = n - 1;
  while (b > 0 && dir[b - 1] != L'\\') b--;
  for (int i = 0; i < b; i++) g_base[i] = dir[i];
  wsprintfW(path, L"%sdata", g_base);
  CreateDirectoryW(path, 0);
  wsprintfW(path, L"%sdata\\view.log", g_base);
  DeleteFileW(path);
  ihu_log_to_file(path);
  applog_start(L"\\HDD3", L"MoonProbe", L"view");
  ihu_log_also = applog_write;
  args_get(&args);
  ihu_log(L"[view] Moon Probe " PROBE_VERSION L" starting in %s with %d arguments: %s", dir, args.argc - 1,
          ihu_cmdline ? ihu_cmdline : L"(none)");
  DWORD id;
  HANDLE th = CreateThread(0, 0, log_thread, 0, 0, &id);
  if (th) CloseHandle(th);

  wsprintfW(qdir, L"%sqml", dir);
  wsprintfW(path, L"%s\\main.qml", qdir);

  qInstallMessageHandler(on_qt_message);
  new (ihu_alloc(1024)) QGuiApplication(args.argc, args.argv, 0x050100);
  QQuickView *view = new (ihu_alloc(1024)) QQuickView(0);
  ihu_log(L"[view] Qt is up");
  view->setResizeMode(QQuickView::SizeRootObjectToView);
  {                                                        /* the whole screen, see-through, as the unit composes apps */
    QSurfaceFormat f = view->window()->requestedFormat();
    f.setSamples(8);
    view->window()->setFormat(f);
    view->window()->resize(768, 1024);
    view->quickWindow()->setColor(QColor(Qt::transparent));
    view->quickWindow()->setClearBeforeRendering(true);
  }

  ProbeShell *shell = shell_start(view);
  view->setSource(QUrl::fromLocalFile(qs(path)));
  shell_qml_loaded(shell);
  ihu_log(L"[view] entering the event loop");
  int rc = QGuiApplication::exec();
  ihu_log(L"[view] exit %d", rc);
  return rc;
}
