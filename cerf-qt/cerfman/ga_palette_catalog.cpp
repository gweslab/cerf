#include "ga_palette_catalog.h"

#include "color_table_choice.h"

#include <cerfcore/core/cerf_emulator.h>
#include <cerfcore/core/ga_palette_database.h>
#include <cerfcore/core/rgb_colors_json.h>
#include <cerfcore/peripherals/cerf_virt/cerf_virt_addr_map.h>

#include <QColor>

#include <vector>

REGISTER_SERVICE(GaPaletteCatalog);

QVariantList GaPaletteCatalog::Choices(uint32_t bpp) const {
    QVariantList out;
    for (const cerfcore::DbGaPalette& palette : emu_.Get<cerfcore::GaPaletteDatabase>().Palettes())
        if (palette.bpp == bpp) out.append(QString::fromStdString(palette.id));
    if (!out.isEmpty()) out.prepend(NullVariant());
    return out;
}

QVariant GaPaletteCatalog::ChoiceOf(const Json& colors) const {
    return ColorTableChoiceOf(emu_.Get<cerfcore::GaPaletteDatabase>().Palettes(), colors,
                              cerfcore::CerfVirt::kPaletteEntries);
}

QString GaPaletteCatalog::Label(const QVariant& choice, uint32_t bpp) const {
    auto& db = emu_.Get<cerfcore::GaPaletteDatabase>();
    if (choice.isNull()) {
        const cerfcore::DbGaPalette* fallback = db.DefaultFor(bpp);
        return fallback ? QStringLiteral("Auto - %1").arg(QString::fromStdString(fallback->name)) : QString();
    }
    return ColorTableLabel(db.Palettes(), choice);
}

Json GaPaletteCatalog::ColorsOf(const QString& id) const {
    return ColorTableColors(emu_.Get<cerfcore::GaPaletteDatabase>().Palettes(), id.toStdString());
}

QVariantList GaPaletteCatalog::Swatches(const Json* colors, uint32_t bpp) const {
    std::vector<uint32_t> shown;
    if (colors) {
        shown = cerfcore::RgbColorsFromJson(*colors, cerfcore::CerfVirt::kPaletteEntries)
                    .value_or(std::vector<uint32_t>());
    } else if (const cerfcore::DbGaPalette* fallback = emu_.Get<cerfcore::GaPaletteDatabase>().DefaultFor(bpp)) {
        shown = fallback->colors;
    }
    QVariantList out;
    for (const uint32_t rgb : shown) out.append(QColor(QRgb(rgb)));
    return out;
}
