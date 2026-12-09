#include "window_dpi_events.h"

class WindowDpiFilter {};

WindowDpiEvents::WindowDpiEvents(QWindow&, QObject&, Callbacks) {}

WindowDpiEvents::~WindowDpiEvents() = default;

bool WindowDpiEvents::InMoveLoop() const { return false; }
