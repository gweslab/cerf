#include "window_system.h"

#include <QGuiApplication>
#include <QLatin1String>

bool WindowSystem::Wayland() { return QGuiApplication::platformName().startsWith(QLatin1String("wayland")); }
