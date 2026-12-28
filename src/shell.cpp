/* shell.cpp - the app's dealings with the unit's HMI: where on the screen it may draw, and when; and the
 * bridge between the QML and the probe. From SensusDoom's shell (which runs on a car), with the game
 * parts taken out and a poll added: every half second the newest status line and the ring of results
 * go into QML properties. The window never touches the probe thread itself.
 *
 * Built with ihu/toolchain.py and no Qt moc: the meta-object below is what moc would generate for a
 * class of six slots without arguments, and its table is kept exactly like SensusDoom's proven one. */
#include "view.h"
#include "probe.h"

/* ---- meta-object of ProbeShell ------------------------------------------------ */

static const struct {
  QByteArrayData data[8];
  char chars[55];                                          /* the texts end at byte 53; C adds a terminator at 54 */
} shell_strings = {
  { /* offset = where the text starts, counted from its own entry; the texts sit at:
       ProbeShell 0, onWill 11, "" 18, onDid 19, onFull 25, onRunAll 32, onFrame 41, noop 49 */
    { -1, 10, 0, 8 * 16 - 0 * 16 + 0 },      /* 0 "ProbeShell" */
    { -1, 6, 0, 8 * 16 - 1 * 16 + 11 },      /* 1 "onWill" */
    { -1, 0, 0, 8 * 16 - 2 * 16 + 18 },      /* 2 "" */
    { -1, 5, 0, 8 * 16 - 3 * 16 + 19 },      /* 3 "onDid" */
    { -1, 6, 0, 8 * 16 - 4 * 16 + 25 },      /* 4 "onFull" */
    { -1, 8, 0, 8 * 16 - 5 * 16 + 32 },      /* 5 "onRunAll" */
    { -1, 7, 0, 8 * 16 - 6 * 16 + 41 },      /* 6 "onFrame" */
    { -1, 4, 0, 8 * 16 - 7 * 16 + 49 },      /* 7 "noop" */
  },
  "ProbeShell\0onWill\0\0onDid\0onFull\0onRunAll\0onFrame\0noop\0"
};

static const unsigned shell_data[] = {
  7,        /* revision */
  0,        /* class name */
  0, 0,     /* class info */
  6, 14,    /* methods: count, offset */
  0, 0,     /* properties */
  0, 0,     /* enums */
  0, 0,     /* constructors */
  0,        /* flags */
  0,        /* signal count */
  /* slots: name, argc, parameters, tag, flags (public slot) */
  1, 0, 44, 2, 0x0a,
  3, 0, 45, 2, 0x0a,
  4, 0, 46, 2, 0x0a,
  5, 0, 47, 2, 0x0a,
  6, 0, 48, 2, 0x0a,
  7, 0, 49, 2, 0x0a,
  /* parameters: return type only (QMetaType::Void) */
  43, 43, 43, 43, 43, 43,
  0
};

class ProbeShell;
static void shell_static_metacall(QObject *o, QMetaObject::Call c, int id, void **a);
static QMetaObject shell_meta = { { 0 /* QObject's, set at start */, &shell_strings, shell_data, shell_static_metacall, 0, 0 } };

/* ---- the tile's face on the home screen ------------------------------------------ */

typedef void (*register_fn)(void *ui, void *name, void *spoken, void *picture, int slider, unsigned, unsigned, unsigned, int);
static register_fn register_app;
static wchar_t tile_picture[320];

static void put_text(void *at, const wchar_t *s) { new (at) QString(QString::fromWCharArray((const ushort_t *)s, (int)ihu_wcslen(s))); }

static void describe(QIVIBuiltInSystemUI *ui, bool collapsed)
{
  void *text[3];
  if (!register_app) return;
  put_text(&text[0], collapsed ? L"Moon Probe" : L"");
  put_text(&text[1], L"");
  put_text(&text[2], collapsed ? tile_picture : L"");
  register_app(ui, &text[0], &text[1], &text[2], 0, 0, 0, 0, 0);
}

/* ---- the handshake and the poll ---------------------------------------------------- */

class ProbeShell : public QObject {
public:
  QQuickView *const view;

  ProbeShell(QQuickView *v, QIVIBuiltInSystemUI *ui)
    : QObject(0), view(v), sysui(ui), timer(0), ticks(0), changing(false), allowed(false), loaded(false),
      frames(0), blank(0), beat(0), poll(0), beats(0), asked(false), described(0), last_status(0), last_log(0), last() {}

  const QMetaObject *metaObject() const override { return &shell_meta; }
  void *qt_metacast(const char *name) override
  {
    const char *mine = "ProbeShell";
    int i = 0;
    while (name && name[i] && name[i] == mine[i]) i++;
    if (name && name[i] == 0 && mine[i] == 0) return this;
    return QObject::qt_metacast(name);
  }
  int qt_metacall(QMetaObject::Call c, int id, void **a) override
  {
    id = QObject::qt_metacall(c, id, a);
    if (id < 0) return id;
    if (c == QMetaObject::InvokeMetaMethod) {
      if (id < 6) shell_static_metacall(this, c, id, a);
      id -= 6;
    }
    return id;
  }

  void onWill()
  {
    changing = true;
    described = 0;
    watch();
    sysui->reportWillSetWidgetStateCompleted(QIVIBuiltInSystemUI::PausingResultNoCapture);
  }

  void onDid()
  {
    changing = false;
    applyLayout();
    sysui->reportDidSetWidgetStateCompleted(QIVIBuiltInSystemUI::DrawingResultFirstDrawCompleted);
    watch();
  }

  void onFrame() { if (!frames++) ihu_log(L"[view] first frame drawn"); }

  void onFull()
  {
    ihu_log(L"[view] full screen asked for");
    if (sysui) sysui->requestFullScreenView();
  }

  void onRunAll()
  {
    if (probe_busy()) return;
    ihu_log(L"[view] the suite is asked for");
    probe_start(1);
  }

  void start()
  {
    loaded = true;
    if (!sysui) {                                      /* no way to ask the unit: just show it (the emulator) */
      last.width = 768; last.height = 1024; last.layoutState = 4;
      place(reinterpret_cast<QObject *>(view->rootObject()), last);
      beat = startTimer(20, Qt::CoarseTimer);
      render(true);
      return;
    }
    applyLayout();
    watch();
    beat = startTimer(20, Qt::CoarseTimer);
    poll = startTimer(500, Qt::CoarseTimer);
  }

  void applyLayout()
  {
    if (!sysui) return;
    SystemUI_LayoutInfo l = sysui->getWidgetAttribute();
    int now = l.layoutState == 2 ? 1 : 2;
    if (described != now) { described = now; describe(sysui, now == 1); }
    if (changing && l.layoutState != 3 && l.layoutState != 4) return;
    if (l.x != last.x || l.y != last.y || l.width != last.width || l.height != last.height ||
        l.secondaryY != last.secondaryY || l.layoutState != last.layoutState) {
      last = l;
      ihu_log(L"[view] layout x=%d y=%d w=%d h=%d state=%u", l.x, l.y, l.width, l.height, l.layoutState);
      place(reinterpret_cast<QObject *>(view->rootObject()), l);
    }
    render(l.layoutState == 3 || l.layoutState == 4);
  }

protected:
  void timerEvent(QTimerEvent *e) override
  {
    if (e->timerId() == poll) { read_results(); return; }
    if (e->timerId() == beat) { onBeat(); return; }
    applyLayout();
    if (allowed && !frames && ++blank % 8 == 0) {          /* the frame that never came: show the window anew */
      view->window()->hide();
      view->window()->show();
      view->window()->requestActivate();
      if (blank < 40) ticks = 24;
    }
    if (--ticks <= 0 && timer) { killTimer(timer); timer = 0; }
  }

private:
  void onBeat()
  {
    /* full screen by itself a second after the start, once: the log wants the whole window */
    if (!asked && sysui && allowed && !changing && beats >= 50) {
      asked = true;
      if (last.layoutState == 3) onFull();
    }
    beats++;
  }

  void read_results()
  {
    QObject *root = reinterpret_cast<QObject *>(view->rootObject());
    if (!root) return;
    unsigned ss = probe_status_seq();
    if (ss != last_status) {
      last_status = ss;
      char t[200];
      if (probe_status(t, sizeof t)) {
        wchar_t w[200];
        int i;
        for (i = 0; t[i] && i < 198; i++) w[i] = (wchar_t)(unsigned char)t[i];
        w[i] = 0;
        root->setProperty("status", QVariant(QString::fromWCharArray((const ushort_t *)w, i)));
      }
    }
    unsigned ls = probe_log_seq();
    if (ls != last_log) {
      last_log = ls;
      static char t[8000];
      static wchar_t w[8000];
      if (probe_log_text(t, sizeof t)) {
        int i;
        for (i = 0; t[i] && i < 7990; i++) w[i] = (wchar_t)(unsigned char)t[i];
        w[i] = 0;
        root->setProperty("logText", QVariant(QString::fromWCharArray((const ushort_t *)w, i)));
      }
    }
  }

  void place(QObject *root, const SystemUI_LayoutInfo &l)
  {
    if (!root) return;
    const struct { const char *name; int value; } set[] = {
      { "safeX", l.x }, { "safeY", l.y }, { "safeWidth", l.width }, { "safeHeight", l.height }, { "layoutState", (int)l.layoutState } };
    for (unsigned i = 0; i < sizeof set / sizeof *set; i++) root->setProperty(set[i].name, QVariant(set[i].value));
  }

  void watch()
  {
    ticks = 24;
    if (!timer) timer = startTimer(250, Qt::CoarseTimer);
  }

  void render(bool on)
  {
    if (on == allowed || (on && !loaded)) return;
    allowed = on;
    ihu_log(on ? L"[view] window shown" : L"[view] window hidden");
    if (!on) { view->window()->hide(); return; }
    view->window()->show();
    view->window()->requestActivate();
  }

  QIVIBuiltInSystemUI *sysui;
  int timer, ticks;
  bool changing, allowed, loaded;
  unsigned frames, blank;
  int beat, poll;
  unsigned beats;
  bool asked;
  int described;
  unsigned last_status, last_log;
  SystemUI_LayoutInfo last;
};

static void shell_static_metacall(QObject *o, QMetaObject::Call c, int id, void **a)
{
  ProbeShell *s = static_cast<ProbeShell *>(o);
  (void)a;
  if (c != QMetaObject::InvokeMetaMethod) return;
  if (id == 0) s->onWill();
  else if (id == 1) s->onDid();
  else if (id == 2) s->onFull();
  else if (id == 3) s->onRunAll();
  else if (id == 4) s->onFrame();
}

static bool link_signal(QObject *sender, const char *signal, QObject *receiver, const char *slot, const wchar_t *what)
{
  QMetaObject::Connection c = QObject::connect(sender, signal, receiver, slot, Qt::AutoConnection);
  ihu_log(L"[view] connect %s: %s", what, c.d_ptr ? L"ok" : L"FAILED");
  return c.d_ptr != 0;
}

/* ---- IVIExtension.dll, loaded while running ------------------------------------------ */

struct LateImport { void **slot; const char *name; };
extern "C" LateImport late_IVIExtension[];                /* made by ihu/toolchain.py from qt.imports */

static bool load_ivi()
{
  HANDLE m = LoadLibraryW(L"IVIExtension.dll");
  if (!m) { ihu_log(L"[view] IVIExtension.dll cannot be loaded, error %u", GetLastError()); return false; }
  for (LateImport *f = late_IVIExtension; f->slot; f++) {
    wchar_t w[200];
    int i = 0;
    for (; f->name[i] && i < 199; i++) w[i] = (wchar_t)f->name[i];
    w[i] = 0;
    *f->slot = GetProcAddressW(m, w);
    if (!*f->slot) { ihu_log(L"[view] IVIExtension.dll has no %s", w); return false; }
  }
  register_app = (register_fn)GetProcAddressW(m, L"?registerAppDescriptions@QIVIBuiltInSystemUI@@QAAXVQString@@00W4SliderType@1@III_N@Z");
  if (!register_app) ihu_log(L"[view] IVIExtension.dll cannot register a name for the tile");
  wsprintfW(tile_picture, L"%sapp\\tile_icon.png", g_base);
  return true;
}

/* ---- setting it up ------------------------------------------------------------------- */

ProbeShell *shell_start(QQuickView *view)
{
  QIVIBuiltInSystemUI *sysui = load_ivi() ? new (ihu_alloc(1024)) QIVIBuiltInSystemUI() : 0;
  shell_meta.d.superdata = qobject_meta_import;
  ProbeShell *shell = new (ihu_alloc(sizeof(ProbeShell) + 64)) ProbeShell(view, sysui);
  link_signal(view->object(), "2frameSwapped()", shell, "1onFrame()", L"frameSwapped");
  if (sysui) {
    link_signal(sysui->object(), "2notifyWillSetWidgetState()", shell, "1onWill()", L"notifyWillSetWidgetState");
    link_signal(sysui->object(), "2notifyDidSetWidgetState()", shell, "1onDid()", L"notifyDidSetWidgetState");
    SystemUI_StartUpInfo st = sysui->requestGetStartUpInformation();
    ihu_log(L"[view] start-up: resume=%u category=%u audio=%u", st.isResume, st.appCategory, st.audioPriority);
    sysui->requestSwitchImageOperationOnTile(true);
  }
  return shell;
}

void shell_qml_loaded(ProbeShell *shell)
{
  QObject *root = reinterpret_cast<QObject *>(shell->view->rootObject());
  if (root) {
    link_signal(root, "2fullScreenAsked()", shell, "1onFull()", L"fullScreenAsked");
    link_signal(root, "2runAll()", shell, "1onRunAll()", L"runAll");
  } else ihu_log(L"[view] the QML did not load");
  shell->start();
}
