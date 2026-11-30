#pragma once

#include <QString>

#include <cstdint>
#include <vector>

bool ProcessesRunningImage(const QString& executable_path, std::vector<uint32_t>& pids, QString& error);
bool ProcessesRunningFrom(const QString& directory, std::vector<uint32_t>& pids, QString& error);
