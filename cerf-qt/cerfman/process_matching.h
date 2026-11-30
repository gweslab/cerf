#pragma once

#include <QString>

#include <cstdint>
#include <functional>
#include <vector>

bool ProcessesMatching(const std::function<bool(const QString& image)>& match, std::vector<uint32_t>& pids,
                       QString& error);
