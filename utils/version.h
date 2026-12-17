#pragma once

// Единые правила версий AllPass.
//
// Номер текущей версии задаётся только в utils/constants.h (G_VERSION_LABEL);
// CMake читает его оттуда же, поэтому дублировать версию в project(...) не нужно.
//
// Формат хранилища привязан к major-версии:
//   * v4.*                  — прежний формат (последний выпуск 4.03), читается
//                             и автоматически конвертируется в v5;
//   * v5.*                  — актуальный формат для всех минорных версий.
// Поэтому очередной выпуск 5.xx не требует правок в списках совместимости:
// достаточно изменить G_VERSION_LABEL. Новая major-версия (v6.xx) означает
// смену формата и добавляется здесь явно. Старые форматы v3.x больше не
// поддерживаются.

#include <QChar>
#include <QString>

#include "constants.h"

namespace version {

/// Текущая метка без префикса '#', например "v5.00".
inline QString current_label()
{
    return QString(G_VERSION_LABEL).remove(G_VERSION_PREFIX);
}

namespace detail {
    /// Метка вида "<major>." + хотя бы одна цифра.
    inline bool is_major_label(const QString &label, const QLatin1String &prefix)
    {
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
} // namespace detail

/// Метка вида "v4." + хотя бы одна цифра.
inline bool is_v4_label(const QString &label)
{
    return detail::is_major_label(label, QLatin1String("v4."));
}

/// Метка вида "v5." + хотя бы одна цифра.
inline bool is_v5_label(const QString &label)
{
    return detail::is_major_label(label, QLatin1String("v5."));
}

/// Умеет ли эта сборка читать файл с такой меткой.
inline bool is_supported_label(const QString &label)
{
    return is_v4_label(label) || is_v5_label(label);
}

} // namespace version
