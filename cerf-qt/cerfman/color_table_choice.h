#pragma once

#include "json_file.h"

#include <cerfcore/core/rgb_colors_json.h>

#include <QString>
#include <QVariant>

#include <cstddef>
#include <span>
#include <string_view>

inline constexpr char kCustomColorTableChoice[] = "custom";

template <class Row>
QVariant ColorTableChoiceOf(std::span<const Row> rows, const Json& colors, size_t max_colors) {
    if (const auto parsed = cerfcore::RgbColorsFromJson(colors, max_colors))
        for (const Row& row : rows)
            if (row.colors == *parsed) return QString::fromStdString(row.id);
    return QString::fromLatin1(kCustomColorTableChoice);
}

template <class Row>
const Row* ColorTableRow(std::span<const Row> rows, std::string_view id) {
    for (const Row& row : rows)
        if (row.id == id) return &row;
    return nullptr;
}

template <class Row>
QString ColorTableLabel(std::span<const Row> rows, const QVariant& choice) {
    const Row* row = ColorTableRow(rows, choice.toString().toStdString());
    return row ? QString::fromStdString(row->name) : QStringLiteral("Custom");
}

template <class Row>
Json ColorTableColors(std::span<const Row> rows, std::string_view id) {
    const Row* row = ColorTableRow(rows, id);
    return row ? cerfcore::RgbColorsToJson<Json>(row->colors) : Json();
}
