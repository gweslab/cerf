#pragma once

#include <QString>

#include <cstdint>

bool WaitForProcessExit(uint32_t pid, int timeout_ms, QString& error);
bool ProcessImagePath(uint32_t pid, QString& path);
