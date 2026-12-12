#pragma once

// Единые правила версий AllPass.
//
// Номер текущей версии задаётся только в utils/constants.h (G_VERSION_LABEL);
// CMake читает его оттуда же, поэтому дублировать версию в project(...) не нужно.
//
// Формат хранилища привязан к major-версии:
//   * v3.00 / v3.01 / v3.02 — старые форматы (каждый со своим режимом хэша);
//   * v4.*                  — один и тот же формат для всех минорных версий.
// Поэтому очередной выпуск 4.xx не требует правок в списках совместимости:
// достаточно изменить G_VERSION_LABEL. Новая major-версия (v5.xx) означает
// смену формата и добавляется здесь явно.

#include <QChar>
#include <QString>

#include "constants.h"

namespace version {

/// Текущая метка без префикса '#', например "v4.02".
inline QString current_label()
{
    return QString(G_VERSION_LABEL).remove(G_VERSION_PREFIX);
}

/// Метка вида "v4." + хотя бы одна цифра.
inline bool is_v4_label(const QString &label)
{
    const QLatin1String prefix("v4.");
    if (!label.startsWith(prefix))
        return false;

    const QString minor = label.mid(prefix.size());
    if (minor.isEmpty())
        return false;

    for (const QChar ch : minor) {
        if (ch < QLatin1Char('0') || ch > QLatin1Char('9'))
            return false;
    }
    return true;
}

/// Умеет ли эта сборка читать файл с такой меткой.
inline bool is_supported_label(const QString &label)
{
    return label == QLatin1String("v3.00") || label == QLatin1String("v3.01") || label == QLatin1String("v3.02")
           || is_v4_label(label);
}

} // namespace version
