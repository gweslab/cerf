#pragma once

#include <QString>

#include <cstdint>

QString HostErrorText(uint32_t code);
QString PathErrorText(const QString& path, const QString& cause);
QString HostPathErrorText(const QString& path, uint32_t code);
