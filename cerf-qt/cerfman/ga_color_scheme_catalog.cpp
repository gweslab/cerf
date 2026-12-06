#include "ga_color_scheme_catalog.h"

#include "color_table_choice.h"
#include "json_file.h"

#include <cerfcore/core/cerf_emulator.h>
#include <cerfcore/core/ga_color_scheme_database.h>
#include <cerfcore/peripherals/cerf_virt/cerf_virt_addr_map.h>

REGISTER_SERVICE(GaColorSchemeCatalog);

QVariantList GaColorSchemeCatalog::Choices() const {
    QVariantList out{NullVariant()};
    for (const cerfcore::DbGaColorScheme& scheme : emu_.Get<cerfcore::GaColorSchemeDatabase>().Schemes())
        out.append(QString::fromStdString(scheme.id));
    return out;
}

QVariant GaColorSchemeCatalog::ChoiceOf(const QVariant& colors) const {
    const Json value = VariantToJson(colors);
    if (value.is_null()) return NullVariant();
    return ColorTableChoiceOf(emu_.Get<cerfcore::GaColorSchemeDatabase>().Schemes(), value,
                              cerfcore::CerfVirt::kColorSchemeMax);
}

QString GaColorSchemeCatalog::Label(const QVariant& choice) const {
    if (choice.isNull()) return QStringLiteral("Default");
    return ColorTableLabel(emu_.Get<cerfcore::GaColorSchemeDatabase>().Schemes(), choice);
}

QVariant GaColorSchemeCatalog::ColorsOf(const QVariant& choice) const {
    return JsonToVariant(
        ColorTableColors(emu_.Get<cerfcore::GaColorSchemeDatabase>().Schemes(), choice.toString().toStdString()));
}
