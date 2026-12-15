#include "board_catalog.h"

#include "board_order_text.h"
#include "text_compare.h"

#include <cerfcore/core/cerf_emulator.h>
#include <cerfcore/core/cpu_arch_name.h>

#include <algorithm>
#include <map>
#include <vector>

REGISTER_SERVICE(BoardCatalog);

namespace {

using cerfcore::BoardDatabase;
using cerfcore::DbBoard;
using cerfcore::SupportLevel;

std::pair<int, QString> BoardSortKey(const QString& name) {
    return {BoardCatalog::NameTier(name), SortText(name)};
}

constexpr char kToneGood[]    = "good";
constexpr char kToneCaution[] = "caution";
constexpr char kToneBad[]     = "bad";

struct SupportClause {
    QString     text;
    const char* tone;
};

SupportClause RomClause(SupportLevel level) {
    switch (level) {
        case SupportLevel::BootableFull:
        case SupportLevel::BootablePartial: return {QStringLiteral("ROM is bootable"), kToneGood};
        case SupportLevel::UnknownPartial:  return {QStringLiteral("No ROM ever tested"), kToneCaution};
        case SupportLevel::NoSupport:       return {QStringLiteral("Unbootable"), kToneBad};
    }
    return {};
}

SupportClause HardwareClause(SupportLevel level) {
    switch (level) {
        case SupportLevel::BootableFull:    return {QStringLiteral("Full hardware coverage"), kToneGood};
        case SupportLevel::BootablePartial:
        case SupportLevel::UnknownPartial:  return {QStringLiteral("Only shared hardware support"), kToneCaution};
        case SupportLevel::NoSupport:       return {QStringLiteral("No hardware support"), kToneBad};
    }
    return {};
}

QVariantMap ClauseRow(const SupportClause& clause) {
    return QVariantMap{{QStringLiteral("text"), clause.text},
                       {QStringLiteral("tone"), QString::fromLatin1(clause.tone)}};
}

QVariantList LevelClauses(SupportLevel level) {
    return {ClauseRow(RomClause(level)), ClauseRow(HardwareClause(level))};
}

}

int BoardCatalog::NameTier(const QString& board_name) {
    const QString text = SortText(board_name);
    if (text.isEmpty()) return 0;
    return text.startsWith(QLatin1String(CERF_LAST_BOARD_TIER_PREFIX)) ? 2 : 1;
}

const DbBoard* BoardCatalog::Find(const QString& board_id) const {
    return emu_.Get<BoardDatabase>().FindBoard(board_id.toStdString());
}

std::optional<QSize> BoardCatalog::PanelSize(const QString& board_id) const {
    const DbBoard* board = Find(board_id);
    if (!board || !board->lcd_panel_size) return std::nullopt;
    return QSize(static_cast<int>(board->lcd_panel_size->width),
                 static_cast<int>(board->lcd_panel_size->height));
}

std::optional<cerfcore::CpuArch> BoardCatalog::Arch(const QString& board_id) const {
    const DbBoard* board = Find(board_id);
    if (!board) return std::nullopt;
    return emu_.Get<BoardDatabase>().SocArch(board->soc_id);
}

bool BoardCatalog::Runs(const QString& board_id) const {
    const DbBoard* board = Find(board_id);
    return board && board->runs;
}

std::optional<bool> BoardCatalog::PartSupport(const QString& board_id, std::string_view part_id) const {
    const DbBoard* board = Find(board_id);
    if (!board) return std::nullopt;
    std::optional<bool> supported;
    for (const cerfcore::DbPart* p : board->parts)
        if (p->generic_part_id == part_id) supported = supported.value_or(true) && p->supported;
    for (const cerfcore::DbFeature& f : board->features)
        if (f.generic_part_id == part_id) supported = supported.value_or(true) && f.supported;
    return supported;
}

QString BoardCatalog::PartLabel(const cerfcore::DbPart& part) const {
    const QString generic = QString::fromStdString(emu_.Get<BoardDatabase>().GenericPart(part.generic_part_id).name);
    const QString name    = QString::fromStdString(part.name);
    const QString single  = !part.unknown_name ? name
                            : name.isEmpty()   ? generic
                                               : QStringLiteral("%1 %2").arg(generic, name);
    const QString label   = part.chip_count ? QStringLiteral("%1x %2").arg(*part.chip_count).arg(single) : single;
    if (part.width && part.height) return QStringLiteral("%1 (%2x%3)").arg(label).arg(*part.width).arg(*part.height);
    if (part.size_mb) return QStringLiteral("%1 (%2 MB)").arg(label).arg(*part.size_mb);
    return label;
}

bool BoardCatalog::PartAllowed(const QString& board_id, std::string_view part_id) const {
    return PartSupport(board_id, part_id).value_or(true);
}

std::vector<BoardCatalog::UnsupportedPart> BoardCatalog::UnsupportedParts(const QString& board_id) const {
    std::vector<UnsupportedPart> out;
    const DbBoard*               board = Find(board_id);
    if (!board) return out;
    for (const auto& generic : emu_.Get<BoardDatabase>().GenericParts()) {
        for (const cerfcore::DbPart* p : board->parts)
            if (p->generic_part_id == generic.id && !p->supported)
                out.push_back({generic.icon, generic.symbol, PartLabel(*p)});
        for (const cerfcore::DbFeature& f : board->features)
            if (f.generic_part_id == generic.id && !f.supported)
                out.push_back({generic.icon, generic.symbol, QString::fromStdString(generic.name)});
    }
    return out;
}

QString BoardCatalog::MountPointDefault() const {
    return QString::fromStdString(emu_.Get<BoardDatabase>().GaSharedFolderMountPoint());
}

QString BoardCatalog::DisplayName(const QString& board_id) const {
    const DbBoard* board = Find(board_id);
    return board ? QString::fromStdString(board->name) : QString();
}

QString BoardCatalog::BoardLabel(const QString& board_id, const QString& empty_text) const {
    const QString name = DisplayName(board_id);
    if (!name.isEmpty()) return name;
    return board_id.isEmpty() ? empty_text : board_id;
}

QString BoardCatalog::FamilyName(const QString& board_id) const {
    const DbBoard* board = Find(board_id);
    return board ? QString::fromStdString(emu_.Get<BoardDatabase>().BoardFamily(board->family_id).name) : QString();
}

QString BoardCatalog::SocLabel(const QString& board_id) const {
    const DbBoard* board = Find(board_id);
    if (!board) return QString();
    auto&       db  = emu_.Get<BoardDatabase>();
    const auto& soc = db.Soc(board->soc_id);
    return QStringLiteral("%1 (%2)").arg(QString::fromStdString(soc.name),
                                         QString::fromStdString(db.SocFamily(soc.family_id).name));
}

QString BoardCatalog::ArchName(const QString& board_id) const {
    const std::optional<cerfcore::CpuArch> arch = Arch(board_id);
    return arch ? QString::fromLatin1(cerfcore::CpuArchName(*arch)) : QString();
}

QVariantList BoardCatalog::SupportClauses(const QString& board_id) const {
    if (board_id.isEmpty()) return {};
    const DbBoard* board = Find(board_id);
    if (!board) return {ClauseRow({QStringLiteral("CERF does not know this board."), kToneBad})};
    return LevelClauses(board->support_level);
}

QStringList BoardCatalog::Notes(const QString& board_id) const {
    QStringList out;
    if (const DbBoard* board = Find(board_id))
        for (const auto& note : board->notes) out.append(QString::fromStdString(note));
    return out;
}

bool BoardCatalog::ConfigurableScreen(const QString& board_id) const {
    const DbBoard* board = Find(board_id);
    return board && board->configurable_screen;
}

int BoardCatalog::GaColorDepth(const QString& board_id) const {
    const DbBoard* board = Find(board_id);
    return static_cast<int>(board ? board->ga_color_depth : cerfcore::kDefaultGaColorDepth);
}

uint32_t BoardCatalog::GaWindowSize(const QString& board_id) const {
    const DbBoard* board = Find(board_id);
    return board ? board->ga_window_size : cerfcore::kDefaultGaWindowSize;
}

int BoardCatalog::DeviceYear(const QString& board_id) const {
    const DbBoard* board = Find(board_id);
    return board ? static_cast<int>(board->device_year) : 0;
}

QString BoardCatalog::FirstRunningBoard() const {
    const auto boards = emu_.Get<BoardDatabase>().Boards();
    return QString::fromStdString(
        std::find_if(boards.begin(), boards.end(), [](const DbBoard& board) { return board.runs; })->id);
}

QVariantMap BoardCatalog::GroupHardware(const QStringList& board_ids) const {
    QStringList socs;
    QStringList arches;
    for (const QString& board_id : board_ids) {
        const QString soc  = SocLabel(board_id);
        const QString arch = ArchName(board_id);
        if (!soc.isEmpty() && !socs.contains(soc)) socs.append(soc);
        if (!arch.isEmpty() && !arches.contains(arch)) arches.append(arch);
    }
    return QVariantMap{{QStringLiteral("soc"), socs.join(QStringLiteral(" / "))}, {QStringLiteral("arches"), arches}};
}

QVariantList BoardCatalog::GroupedBoards(bool show_unsupported, bool show_unknown,
                                         const QString& query) const {
    auto& db = emu_.Get<BoardDatabase>();
    std::map<std::string, std::vector<const DbBoard*>> members;
    for (const auto& board : db.Boards()) {
        if (!show_unknown && board.support_level == SupportLevel::UnknownPartial) continue;
        if (!show_unsupported && board.support_level == SupportLevel::NoSupport) continue;
        const QString id = QString::fromStdString(board.id);
        const QStringList fields{QString::fromStdString(board.name), id, FamilyName(id), SocLabel(id),
                                 RomClause(board.support_level).text, HardwareClause(board.support_level).text};
        if (!MatchesQuery(fields, query)) continue;
        members[board.family_id].push_back(&board);
    }
    std::vector<const cerfcore::DbBoardFamily*> families;
    for (const auto& family : db.Families())
        if (members.count(family.id)) families.push_back(&family);
    std::stable_sort(families.begin(), families.end(), [](auto* a, auto* b) {
        return SortTextLess(QString::fromStdString(a->name), QString::fromStdString(b->name));
    });
    QVariantList out;
    for (const auto* family : families) {
        auto& boards = members[family->id];
        std::stable_sort(boards.begin(), boards.end(), [](auto* a, auto* b) {
            return BoardSortKey(QString::fromStdString(a->name)) < BoardSortKey(QString::fromStdString(b->name));
        });
        QVariantList rows;
        QStringList  ids;
        for (const DbBoard* board : boards) {
            const QString id = QString::fromStdString(board->id);
            ids.append(id);
            rows.append(QVariantMap{{QStringLiteral("id"), id},
                                    {QStringLiteral("name"), QString::fromStdString(board->name)},
                                    {QStringLiteral("support"), LevelClauses(board->support_level)}});
        }
        QVariantMap group = GroupHardware(ids);
        group.insert(QStringLiteral("family"), QString::fromStdString(family->name));
        group.insert(QStringLiteral("boards"), rows);
        out.append(group);
    }
    return out;
}
