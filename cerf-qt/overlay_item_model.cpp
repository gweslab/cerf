#include "overlay_item_model.h"

#include <QSet>

#include <utility>

namespace {

constexpr char kKindRole[] = "kind";

}

OverlayItemModel::OverlayItemModel(QList<QByteArray> roles, QObject* parent)
    : QAbstractListModel(parent), roles_(std::move(roles)) {}

OverlayItemModel::OverlayItemModel(QList<QByteArray> roles, QByteArray key_role, QObject* parent)
    : QAbstractListModel(parent), roles_(std::move(roles)), key_role_(std::move(key_role)) {}

int OverlayItemModel::rowCount(const QModelIndex& parent) const {
    return parent.isValid() ? 0 : static_cast<int>(rows_.size());
}

QVariant OverlayItemModel::data(const QModelIndex& index, int role) const {
    if (!index.isValid() || index.row() >= rows_.size() || role < Qt::UserRole || role - Qt::UserRole >= roles_.size())
        return {};
    return rows_[index.row()].value(QString::fromLatin1(roles_[role - Qt::UserRole]));
}

QHash<int, QByteArray> OverlayItemModel::roleNames() const {
    QHash<int, QByteArray> names;
    for (qsizetype i = 0; i < roles_.size(); ++i) names.insert(Qt::UserRole + static_cast<int>(i), roles_[i]);
    return names;
}

bool OverlayItemModel::SameKinds(const QList<QVariantMap>& rows) const {
    if (rows.size() != rows_.size()) return false;
    const QString kind = QString::fromLatin1(kKindRole);
    for (qsizetype i = 0; i < rows.size(); ++i)
        if (rows[i].value(kind) != rows_[i].value(kind)) return false;
    return true;
}

QString OverlayItemModel::KeyOf(const QVariantMap& row) const {
    return row.value(QString::fromLatin1(key_role_)).toString();
}

void OverlayItemModel::UpdateByKey(QList<QVariantMap> rows) {
    QSet<QString> wanted;
    for (const QVariantMap& row : rows) wanted.insert(KeyOf(row));
    for (qsizetype i = rows_.size() - 1; i >= 0; --i) {
        if (wanted.contains(KeyOf(rows_[i]))) continue;
        beginRemoveRows(QModelIndex(), static_cast<int>(i), static_cast<int>(i));
        rows_.removeAt(i);
        endRemoveRows();
    }
    for (qsizetype i = 0; i < rows.size(); ++i) {
        const QString key = KeyOf(rows[i]);
        qsizetype     at  = i;
        while (at < rows_.size() && KeyOf(rows_[at]) != key) ++at;
        if (at == rows_.size()) {
            beginInsertRows(QModelIndex(), static_cast<int>(i), static_cast<int>(i));
            rows_.insert(i, std::move(rows[i]));
            endInsertRows();
            continue;
        }
        if (at != i) {
            beginMoveRows(QModelIndex(), static_cast<int>(at), static_cast<int>(at), QModelIndex(), static_cast<int>(i));
            rows_.move(at, i);
            endMoveRows();
        }
        ReplaceRow(i, std::move(rows[i]));
    }
}

void OverlayItemModel::ReplaceRow(qsizetype i, QVariantMap row) {
    if (rows_[i] == row) return;
    rows_[i]             = std::move(row);
    const QModelIndex at = index(static_cast<int>(i));
    emit dataChanged(at, at);
}

void OverlayItemModel::Update(QList<QVariantMap> rows) {
    if (!key_role_.isEmpty()) {
        UpdateByKey(std::move(rows));
        return;
    }
    if (!SameKinds(rows)) {
        beginResetModel();
        rows_ = std::move(rows);
        endResetModel();
        return;
    }
    for (qsizetype i = 0; i < rows.size(); ++i) ReplaceRow(i, std::move(rows[i]));
}
